from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import sqlite3
import stat
import struct
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

import app.rules as rules_mod
import app.webpush as webpush_mod
from app.config import Settings
from app.db import WatchdogDB
from app.main import create_app
from app.rules import evaluate_dns_query, evaluate_new_device
from app.webpush import (
    _b64url_decode,
    _b64url_encode,
    build_alert_push_payload,
    build_alert_push_tag,
    build_push_topic,
    build_vapid_authorization,
    encrypt_webpush_payload,
    load_or_create_vapid_keypair,
    send_push_notifications,
    should_notify_push,
    validate_push_endpoint,
    validate_subscription_keys,
)


def _make_settings(
    tmp_path: Path,
    *,
    admin_token: str = "",
    webhook_url: str = "",
    frontend_dist: Path | None = None,
) -> Settings:
    repo_root = Path(__file__).resolve().parents[2]
    return Settings(
        db_path=tmp_path / "watchdog.db",
        syslog_host="127.0.0.1",
        syslog_port=0,
        enable_syslog=False,
        retention_days=14,
        repo_root=repo_root,
        frontend_dist=frontend_dist or (tmp_path / "nonexistent-dist"),
        api_base_url="http://localhost:8080",
        webhook_url=webhook_url,
        admin_token=admin_token,
        enable_wan_probe=False,
    )


def _make_synthetic_subscription(
    endpoint: str = "https://push.example.test/v1/sub/device-alpha",
) -> tuple[dict[str, Any], ec.EllipticCurvePrivateKey, bytes]:
    ua_priv = ec.generate_private_key(ec.SECP256R1())
    ua_pub_bytes = ua_priv.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    auth_secret = os.urandom(16)
    sub = {
        "endpoint": endpoint,
        "keys": {
            "p256dh": _b64url_encode(ua_pub_bytes),
            "auth": _b64url_encode(auth_secret),
        },
    }
    return sub, ua_priv, auth_secret


def _decrypt_aes128gcm(
    body: bytes,
    ua_priv: ec.EllipticCurvePrivateKey,
    auth_secret: bytes,
) -> bytes:
    """User-agent side RFC 8291 aes128gcm decryption for round-trip verification."""
    salt = body[:16]
    rs = struct.unpack("!I", body[16:20])[0]
    assert rs >= 18
    idlen = body[20]
    assert idlen == 65
    as_pub_bytes = body[21 : 21 + idlen]
    ciphertext = body[21 + idlen :]

    ua_pub_bytes = ua_priv.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    as_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), as_pub_bytes)
    ecdh_secret = ua_priv.exchange(ec.ECDH(), as_pub)

    prk_key = hmac.new(auth_secret, ecdh_secret, hashlib.sha256).digest()
    key_info = b"WebPush: info\x00" + ua_pub_bytes + as_pub_bytes
    ikm = hmac.new(prk_key, key_info + b"\x01", hashlib.sha256).digest()

    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    cek = hmac.new(prk, b"Content-Encoding: aes128gcm\x00\x01", hashlib.sha256).digest()[:16]
    nonce = hmac.new(prk, b"Content-Encoding: nonce\x00\x01", hashlib.sha256).digest()[:12]

    padded = AESGCM(cek).decrypt(nonce, ciphertext, None)
    # Strip trailing 0x00 padding and 0x02 delimiter
    trimmed = padded.rstrip(b"\x00")
    assert trimmed.endswith(b"\x02")
    return trimmed[:-1]


def _install_push_capture(
    monkeypatch: pytest.MonkeyPatch,
    *,
    status_by_endpoint: dict[str, int] | None = None,
) -> list[urllib.request.Request]:
    captured: list[urllib.request.Request] = []
    status_map = status_by_endpoint or {}

    class _FakeResp:
        def __init__(self, status: int) -> None:
            self.status = status

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *_args: Any) -> bool:
            return False

    def _fake_open(req: urllib.request.Request, timeout: float = 5) -> _FakeResp:
        captured.append(req)
        code = status_map.get(req.full_url, 201)
        if code >= 400:
            raise urllib.error.HTTPError(
                req.full_url, code, f"Status {code}", {}, io.BytesIO(b"")
            )
        return _FakeResp(code)

    monkeypatch.setattr(webpush_mod._PUSH_OPENER, "open", _fake_open)
    monkeypatch.setattr(
        webpush_mod._PUSH_EXECUTOR,
        "submit",
        lambda fn, *args, **kwargs: fn(*args, **kwargs),
    )
    return captured


# ---------------------------------------------------------------------------
# 1. VAPID Key Generation, Persistence (0600), and RFC 8292 JWT Signing
# ---------------------------------------------------------------------------


def test_vapid_keypair_persists_with_0600_and_signs_valid_es256_jwt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_path = tmp_path / ".vapid_keys.json"
    kp1 = load_or_create_vapid_keypair(key_path)
    assert key_path.exists()
    mode = stat.S_IMODE(key_path.stat().st_mode)
    assert mode == 0o600

    # Public key must be uncompressed 65-byte P-256 point
    pub_raw = _b64url_decode(kp1.public_key_b64)
    assert len(pub_raw) == 65
    assert pub_raw[0] == 0x04

    # Clearing cache and reloading returns the exact same keypair
    webpush_mod._KEY_CACHE.clear()
    kp2 = load_or_create_vapid_keypair(key_path)
    assert kp2.public_key_b64 == kp1.public_key_b64
    assert kp2.private_key_b64 == kp1.private_key_b64

    # Sign RFC 8292 Authorization header and cryptographically verify ES256 signature
    auth_header = build_vapid_authorization(
        "https://push.example.test/v1/send/abc123",
        kp2,
        ttl_seconds=3600,
        now=1_760_000_000,
    )
    assert auth_header.startswith("vapid t=")
    t_part, k_part = auth_header[len("vapid ") :].split(", ")
    assert k_part == f"k={kp2.public_key_b64}"
    jwt_token = t_part[len("t=") :]
    hdr_b64, claims_b64, sig_b64 = jwt_token.split(".")

    hdr = json.loads(_b64url_decode(hdr_b64))
    claims = json.loads(_b64url_decode(claims_b64))
    assert hdr == {"typ": "JWT", "alg": "ES256"}
    assert claims["aud"] == "https://push.example.test"
    assert claims["exp"] == 1_760_003_600
    assert claims["sub"].startswith("https://")

    raw_sig = _b64url_decode(sig_b64)
    assert len(raw_sig) == 64
    r = int.from_bytes(raw_sig[:32], "big")
    s = int.from_bytes(raw_sig[32:], "big")
    der_sig = encode_dss_signature(r, s)
    pub_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub_raw)
    pub_key.verify(der_sig, f"{hdr_b64}.{claims_b64}".encode("ascii"), ec.ECDSA(hashes.SHA256()))

    # Subject env override
    monkeypatch.setenv("WATCHDOG_VAPID_SUBJECT", "mailto:alerts@example.invalid")
    webpush_mod._KEY_CACHE.clear()
    kp3 = load_or_create_vapid_keypair(key_path)
    assert kp3.subject == "mailto:alerts@example.invalid"


# ---------------------------------------------------------------------------
# 2. RFC 8291 (aes128gcm) Encryption Vector & Round-Trip Decryption
# ---------------------------------------------------------------------------


def test_encrypt_webpush_payload_matches_rfc8291_appendix_a_vector() -> None:
    """Verify exact byte-for-byte conformance against RFC 8291 Section 5."""
    ua_public_b64 = (
        "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
    )
    as_private_b64 = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"
    auth_secret_b64 = "BTBZMqHH6r4Tts7J_aSIgg"
    salt_b64 = "DGv6ra1nlYgDCS1FRnbzlw"
    expected_b64 = (
        "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS"
        "6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qul"
        "cy4a-fN"
    )

    as_priv_val = int.from_bytes(_b64url_decode(as_private_b64), "big")
    as_priv = ec.derive_private_key(as_priv_val, ec.SECP256R1())
    plaintext = b"When I grow up, I want to be a watermelon"

    encrypted = encrypt_webpush_payload(
        plaintext,
        ua_public_b64,
        auth_secret_b64,
        salt=_b64url_decode(salt_b64),
        as_private_key=as_priv,
        record_size=4096,
    )
    assert encrypted == _b64url_decode(expected_b64)

    # Also verify full round-trip encrypt -> decrypt with a generated UA keypair
    sub, ua_priv, auth_secret = _make_synthetic_subscription()
    rt_encrypted = encrypt_webpush_payload(
        plaintext,
        sub["keys"]["p256dh"],
        sub["keys"]["auth"],
    )
    recovered = _decrypt_aes128gcm(rt_encrypted, ua_priv, auth_secret)
    assert recovered == plaintext


def test_validate_push_endpoint_and_keys() -> None:
    sub, _, _ = _make_synthetic_subscription()
    assert validate_push_endpoint(sub["endpoint"]) == sub["endpoint"]
    p256, auth = validate_subscription_keys(sub["keys"]["p256dh"], sub["keys"]["auth"])
    assert len(p256) == 65 and len(auth) == 16

    with pytest.raises(ValueError):
        validate_push_endpoint("http://push.example.test/insecure")
    with pytest.raises(ValueError):
        validate_push_endpoint("https://user:pass@push.example.test/sub")
    with pytest.raises(ValueError):
        validate_subscription_keys("not-a-valid-key", sub["keys"]["auth"])
    with pytest.raises(ValueError):
        validate_subscription_keys(sub["keys"]["p256dh"], _b64url_encode(b"short"))


# ---------------------------------------------------------------------------
# 3. Backwards-Compatible SQLite Schema & Subscription CRUD
# ---------------------------------------------------------------------------


def test_backwards_compatible_schema_and_subscription_crud(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    # Create an existing pre-Web-Push DB lacking push_subscriptions & push_notify_level
    seed_db = WatchdogDB(db_path)
    seed_db.upsert_device(
        mac="aa:bb:cc:dd:ee:99",
        ip="192.168.1.99",
        hostname="existing-host",
        vendor="ExampleCorp",
    )
    seed_db.close()

    conn = sqlite3.connect(str(db_path))
    conn.execute("DROP TABLE push_subscriptions")
    conn.commit()
    conn.close()

    # Re-opening with WatchdogDB must recreate push_subscriptions without losing data
    db = WatchdogDB(db_path)
    try:
        assert db.get_device("aa:bb:cc:dd:ee:99") is not None
        assert db.get_settings()["push_notify_level"] == "urgent"
        sub, _, _ = _make_synthetic_subscription()
        created = db.upsert_push_subscription(
            endpoint=sub["endpoint"],
            p256dh=sub["keys"]["p256dh"],
            auth=sub["keys"]["auth"],
            user_agent="Mozilla/5.0 (iPhone)",
            label="My Phone",
        )
        assert created["id"] >= 1
        assert db.count_push_subscriptions() == 1

        # Upsert on same endpoint updates in place rather than duplicating
        sub2, _, _ = _make_synthetic_subscription(endpoint=sub["endpoint"])
        updated = db.upsert_push_subscription(
            endpoint=sub2["endpoint"],
            p256dh=sub2["keys"]["p256dh"],
            auth=sub2["keys"]["auth"],
            label="Renamed Phone",
        )
        assert updated["id"] == created["id"]
        assert updated["label"] == "Renamed Phone"
        assert db.count_push_subscriptions() == 1

        # Retention pruning must NOT delete active push subscriptions
        db.prune_old_records(1)
        assert db.count_push_subscriptions() == 1

        # Delivery result tracking
        db.record_push_delivery_result(sub["endpoint"], success=False, error="HTTP 503")
        row_err = db.list_push_subscriptions()[0]
        assert row_err["last_error"] == "HTTP 503"
        db.record_push_delivery_result(sub["endpoint"], success=True)
        row_ok = db.list_push_subscriptions()[0]
        assert row_ok["last_error"] == ""
        assert row_ok["last_success_at"] is not None

        assert db.delete_push_subscription(sub["endpoint"]) is True
        assert db.count_push_subscriptions() == 0
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 4. Alert Tag Deduplication, Granularity, 404/410 Cleanup & Rule Integration
# ---------------------------------------------------------------------------


def test_alert_push_tag_deduplication_and_granularity() -> None:
    alert_a1 = {
        "id": 10,
        "severity": "suspicious",
        "rule_id": "suspicious_domain",
        "title": "laptop queried suspicious domain bad.xyz",
        "summary": "Flagged for high-risk TLD.",
        "client_mac": "aa:bb:cc:dd:ee:01",
        "client_ip": "192.168.1.50",
        "hit_count": 1,
        "created_at": "2026-12-22T12:00:00+00:00",
    }
    alert_a2_rollup = {
        **alert_a1,
        "hit_count": 4,
        "title": "laptop queried suspicious domain bad2.xyz",
    }
    alert_other_device = {
        **alert_a1,
        "id": 11,
        "client_mac": "aa:bb:cc:dd:ee:02",
    }

    p1 = build_alert_push_payload(alert_a1)
    p2 = build_alert_push_payload(alert_a2_rollup)
    p_other = build_alert_push_payload(alert_other_device)

    assert p1["tag"] == p2["tag"]
    assert p1["renotify"] is False
    assert "(4 hits)" in p2["body"]
    assert p_other["tag"] != p1["tag"]
    assert len(build_push_topic(p1["tag"])) <= 32

    # Default granularity: suspicious alerts push, worth_a_look / normal do not
    worth = {**alert_a1, "severity": "worth_a_look", "rule_id": "new_device"}
    normal = {**alert_a1, "severity": "normal", "rule_id": "weak_wifi_signal"}
    assert should_notify_push(alert_a1, {}) is True
    assert should_notify_push(worth, {}) is False
    assert should_notify_push(normal, {}) is False

    # Respects category/rule silencing ('none') even for suspicious alerts
    assert should_notify_push(alert_a1, {"notify_categories": {"security": "none"}}) is False
    assert should_notify_push(alert_a1, {"notify_rules": {"suspicious_domain": "none"}}) is False
    assert should_notify_push(alert_a1, {"notify_level": "none"}) is False

    # push_notify_level='all' follows existing notify granularity
    assert should_notify_push(worth, {"push_notify_level": "all", "notify_level": "all"}) is True
    assert should_notify_push(worth, {"push_notify_level": "all", "notify_level": "urgent"}) is False
    assert should_notify_push(alert_a1, {"push_notify_level": "none"}) is False


def test_http_404_and_410_auto_cleanup_preserves_healthy_subscriptions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = WatchdogDB(tmp_path / "cleanup.db")
    try:
        sub_ok, ua_priv_ok, auth_ok = _make_synthetic_subscription(
            "https://push.example.test/sub/healthy"
        )
        sub_410, _, _ = _make_synthetic_subscription(
            "https://push.example.test/sub/gone-410"
        )
        sub_404, _, _ = _make_synthetic_subscription(
            "https://push.example.test/sub/missing-404"
        )
        sub_500, _, _ = _make_synthetic_subscription(
            "https://push.example.test/sub/temp-500"
        )
        for s in (sub_ok, sub_410, sub_404, sub_500):
            db.upsert_push_subscription(
                endpoint=s["endpoint"],
                p256dh=s["keys"]["p256dh"],
                auth=s["keys"]["auth"],
            )
        assert db.count_push_subscriptions() == 4

        captured = _install_push_capture(
            monkeypatch,
            status_by_endpoint={
                sub_ok["endpoint"]: 201,
                sub_410["endpoint"]: 410,
                sub_404["endpoint"]: 404,
                sub_500["endpoint"]: 500,
            },
        )

        payload = build_alert_push_payload(
            {
                "id": 7,
                "severity": "suspicious",
                "rule_id": "wan_down",
                "title": "WAN connectivity down",
                "summary": "All WAN probe targets failed.",
                "client_ip": "wan",
            }
        )
        res = send_push_notifications(db, payload, urgency="high")
        assert res["ok"] is True
        assert res["sent"] == 1
        assert res["failed"] == 3
        assert res["removed"] == 2
        assert len(captured) == 4

        # 404 and 410 were auto-deleted; healthy and transient 500 remain
        remaining_eps = {s["endpoint"] for s in db.list_push_subscriptions()}
        assert remaining_eps == {sub_ok["endpoint"], sub_500["endpoint"]}

        # Decrypt the delivered ciphertext to verify full payload integrity
        ok_req = next(r for r in captured if r.full_url == sub_ok["endpoint"])
        assert ok_req.headers["Content-encoding"] == "aes128gcm"
        assert ok_req.headers["Authorization"].startswith("vapid t=")
        assert ok_req.headers["Urgency"] == "high"
        assert ok_req.headers["Topic"] == build_push_topic(payload["tag"])
        decrypted = json.loads(
            _decrypt_aes128gcm(ok_req.data, ua_priv_ok, auth_ok).decode("utf-8")
        )
        assert decrypted["rule_id"] == "wan_down"
        assert decrypted["tag"] == "watchdog-wan_down-wan"
        assert decrypted["alert_id"] == 7
    finally:
        db.close()


def test_rules_dispatch_webpush_for_suspicious_and_leave_webhooks_intact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = WatchdogDB(tmp_path / "rules_push.db")
    try:
        sub, ua_priv, auth_secret = _make_synthetic_subscription()
        db.upsert_push_subscription(
            endpoint=sub["endpoint"],
            p256dh=sub["keys"]["p256dh"],
            auth=sub["keys"]["auth"],
        )

        push_reqs = _install_push_capture(monkeypatch)
        webhook_reqs: list[urllib.request.Request] = []

        class _FakeWebhookResp:
            status = 200

            def __enter__(self) -> "_FakeWebhookResp":
                return self

            def __exit__(self, *_args: Any) -> bool:
                return False

        monkeypatch.setattr(
            rules_mod._WEBHOOK_OPENER,
            "open",
            lambda req, timeout=3: (webhook_reqs.append(req), _FakeWebhookResp())[1],
        )
        monkeypatch.setattr(
            rules_mod._WEBHOOK_EXECUTOR,
            "submit",
            lambda fn, *args, **kwargs: fn(*args, **kwargs),
        )
        import socket
        import app.security as security_mod

        monkeypatch.setattr(
            security_mod.socket,
            "getaddrinfo",
            lambda host, port, type=0: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", port))
            ],
        )

        wh = "https://hooks.example.test/alerts"
        db.update_settings({"learning_mode_hours": 0})
        now_iso = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc).isoformat()
        dev, _ = db.upsert_device(
            mac="aa:bb:cc:dd:ee:10",
            ip="192.168.1.42",
            hostname="test-laptop",
            vendor="ExampleCorp",
            seen_at=now_iso,
        )

        # 1. worth_a_look alert (new_device): fires webhook (default notify_level=all),
        #    does NOT fire Web Push (default push_notify_level=urgent)
        evaluate_new_device(db, dev, webhook_url=wh)
        assert len(webhook_reqs) == 1
        assert len(push_reqs) == 0

        # 2. suspicious alert (suspicious_domain): fires BOTH webhook and encrypted Web Push
        q_row = {
            "id": 101,
            "timestamp": now_iso,
            "client_ip": "192.168.1.42",
            "client_mac": "aa:bb:cc:dd:ee:10",
            "query_type": "A",
            "domain": "beacon-c2.xyz",
            "action": "query",
            "rcode": "",
            "raw_line": "query[A] beacon-c2.xyz from 192.168.1.42",
        }
        evaluate_dns_query(db, q_row, True, webhook_url=wh)
        assert len(webhook_reqs) == 2
        assert len(push_reqs) == 1

        decrypted = json.loads(
            _decrypt_aes128gcm(push_reqs[0].data, ua_priv, auth_secret).decode("utf-8")
        )
        assert decrypted["severity"] == "suspicious"
        assert decrypted["rule_id"] == "suspicious_domain"
        assert decrypted["tag"] == "watchdog-suspicious_domain-aa-bb-cc-dd-ee-10"
        assert decrypted["renotify"] is False

        # 3. Identical repeated domain rolls up without flooding push or webhook
        evaluate_dns_query(db, q_row, False, webhook_url=wh)
        assert len(webhook_reqs) == 2
        assert len(push_reqs) == 1
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 5. Admin-Guarded Push API Endpoints & Service Worker Headers
# ---------------------------------------------------------------------------


def test_push_api_endpoints_enforce_admin_auth_and_lifecycle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    (dist_dir / "index.html").write_text("<html></html>", encoding="utf-8")
    (dist_dir / "sw.js").write_text("// test sw\n", encoding="utf-8")

    token = "test-admin-secret-token-value"
    cfg = _make_settings(tmp_path, admin_token=token, frontend_dist=dist_dir)
    app = create_app(cfg)
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {token}"}

    sub, _, _ = _make_synthetic_subscription()
    captured = _install_push_capture(monkeypatch)

    # All push endpoints must reject unauthenticated requests with 401
    assert client.get("/api/push/vapid-public-key").status_code == 401
    assert client.get("/api/push/status").status_code == 401
    assert client.post("/api/push/subscribe", json=sub).status_code == 401
    assert client.post("/api/push/unsubscribe", json={"endpoint": sub["endpoint"]}).status_code == 401
    assert client.delete("/api/push/subscribe", params={"id": 1}).status_code == 401
    assert client.delete("/api/push/subscriptions/1").status_code == 401
    assert client.post("/api/push/test").status_code == 401

    # Authenticated: fetch VAPID public key
    r_key = client.get("/api/push/vapid-public-key", headers=headers)
    assert r_key.status_code == 200
    vapid_pub = r_key.json()["public_key"]
    assert len(_b64url_decode(vapid_pub)) == 65

    # Reject invalid subscription payload (http:// endpoint)
    bad_sub = {**sub, "endpoint": "http://insecure.example.test/sub"}
    assert client.post("/api/push/subscribe", json=bad_sub, headers=headers).status_code == 422

    # Subscribe valid device
    r_sub = client.post(
        "/api/push/subscribe",
        json={**sub, "label": "Phone PWA"},
        headers={**headers, "User-Agent": "Mozilla/5.0 (iPhone)"},
    )
    assert r_sub.status_code == 200
    sub_body = r_sub.json()
    assert sub_body["subscribed"] is True
    assert sub_body["subscription_count"] == 1
    sub_id = sub_body["subscription"]["id"]

    # Status must not leak raw endpoint, p256dh, or auth secrets
    r_status = client.get("/api/push/status", headers=headers)
    assert r_status.status_code == 200
    st = r_status.json()
    assert st["vapid_ready"] is True
    assert st["public_key"] == vapid_pub
    assert st["push_notify_level"] == "urgent"
    assert st["subscription_count"] == 1
    item = st["subscriptions"][0]
    assert item["endpoint_host"] == "push.example.test"
    assert len(item["endpoint_hash"]) == 16
    assert "endpoint" not in item
    assert "p256dh" not in item
    assert "auth" not in item

    # Update push_notify_level via /api/settings
    r_patch = client.patch(
        "/api/settings", json={"push_notify_level": "all"}, headers=headers
    )
    assert r_patch.status_code == 200
    assert r_patch.json()["push_notify_level"] == "all"

    # Send test push notification
    r_test = client.post("/api/push/test", headers=headers)
    assert r_test.status_code == 200
    assert r_test.json()["ok"] is True
    assert r_test.json()["sent"] == 1
    assert len(captured) == 1

    # Unsubscribe via POST /api/push/unsubscribe
    r_unsub = client.post(
        "/api/push/unsubscribe",
        json={"endpoint": sub["endpoint"]},
        headers=headers,
    )
    assert r_unsub.status_code == 200
    assert r_unsub.json()["deleted"] is True
    assert r_unsub.json()["subscription_count"] == 0

    # Re-subscribe and remove via DELETE /api/push/subscriptions/{id}
    r_sub2 = client.post("/api/push/subscribe", json=sub, headers=headers)
    sub2_id = r_sub2.json()["subscription"]["id"]
    r_del = client.delete(f"/api/push/subscriptions/{sub2_id}", headers=headers)
    assert r_del.status_code == 200
    assert r_del.json()["deleted"] is True
    assert r_del.json()["subscription_count"] == 0

    # Verify /sw.js headers for PWA Service Worker registration
    r_sw = client.get("/sw.js")
    assert r_sw.status_code == 200
    assert r_sw.headers.get("cache-control") == "no-cache"
    assert r_sw.headers.get("service-worker-allowed") == "/"
    assert "javascript" in r_sw.headers.get("content-type", "")
    assert "worker-src 'self'" in r_sw.headers.get("content-security-policy", "")
