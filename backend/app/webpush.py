from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

if TYPE_CHECKING:
    from app.db import WatchdogDB

logger = logging.getLogger(__name__)

DEFAULT_VAPID_SUBJECT = "https://github.com/tsluder8/openwrt-watchdog"
VAPID_KEY_FILENAME = ".vapid_keys.json"
DEFAULT_VAPID_JWT_TTL_SECONDS = 12 * 3600
DEFAULT_PUSH_TTL_SECONDS = 86400
MAX_PUSH_PAYLOAD_BYTES = 3800
VALID_PUSH_NOTIFY_LEVELS = frozenset({"none", "urgent", "all"})
VALID_URGENCY_VALUES = frozenset({"very-low", "low", "normal", "high"})

_KEY_LOCK = threading.RLock()
_KEY_CACHE: dict[Path, tuple[tuple[int, int] | None, "VapidKeypair"]] = {}
_PUSH_EXECUTOR = ThreadPoolExecutor(
    max_workers=2, thread_name_prefix="watchdog-webpush"
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, f"Web Push redirect blocked ({code})", headers, fp
        )


_PUSH_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    raw = value.strip()
    if not raw:
        raise ValueError("Empty base64url value")
    if not re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", raw):
        raise ValueError("Invalid base64url characters")
    pad_len = (-len(raw)) % 4
    try:
        return base64.urlsafe_b64decode(raw + ("=" * pad_len))
    except Exception as exc:
        raise ValueError(f"Invalid base64url encoding: {exc}") from exc


def _resolve_vapid_subject(configured: str | None = None) -> str:
    env_sub = os.environ.get("WATCHDOG_VAPID_SUBJECT", "").strip()
    for candidate in (env_sub, (configured or "").strip(), DEFAULT_VAPID_SUBJECT):
        if candidate and (
            candidate.startswith("https://") or candidate.startswith("mailto:")
        ):
            return candidate
    return DEFAULT_VAPID_SUBJECT


@dataclass(frozen=True)
class VapidKeypair:
    private_key: ec.EllipticCurvePrivateKey
    private_key_b64: str
    public_key_b64: str
    subject: str


def _keypair_from_private_key(
    private_key: ec.EllipticCurvePrivateKey, *, subject: str
) -> VapidKeypair:
    priv_num = private_key.private_numbers().private_value
    priv_bytes = priv_num.to_bytes(32, "big")
    pub_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    if len(pub_bytes) != 65 or pub_bytes[0] != 0x04:
        raise ValueError("Unexpected P-256 public key encoding")
    return VapidKeypair(
        private_key=private_key,
        private_key_b64=_b64url_encode(priv_bytes),
        public_key_b64=_b64url_encode(pub_bytes),
        subject=_resolve_vapid_subject(subject),
    )


def generate_vapid_keypair(*, subject: str | None = None) -> VapidKeypair:
    """Generate a fresh ECDSA P-256 VAPID keypair (RFC 8292)."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    return _keypair_from_private_key(
        private_key, subject=_resolve_vapid_subject(subject)
    )


def _load_keypair_from_dict(data: dict[str, Any]) -> VapidKeypair:
    priv_b64 = str(data.get("private_key") or "").strip()
    if not priv_b64:
        raise ValueError("Missing private_key in VAPID key file")
    priv_bytes = _b64url_decode(priv_b64)
    if len(priv_bytes) != 32:
        raise ValueError("VAPID private_key must be 32 bytes")
    priv_val = int.from_bytes(priv_bytes, "big")
    if priv_val <= 0:
        raise ValueError("VAPID private_key scalar must be positive")
    private_key = ec.derive_private_key(priv_val, ec.SECP256R1())
    kp = _keypair_from_private_key(
        private_key, subject=str(data.get("subject") or "")
    )
    stored_pub = str(data.get("public_key") or "").strip()
    if stored_pub and stored_pub != kp.public_key_b64:
        raise ValueError("VAPID public_key does not match private_key")
    return kp


def _write_keypair_atomic(key_path: Path, kp: VapidKeypair) -> None:
    key_path.parent.mkdir(parents=True, exist_ok=True)
    payload = (
        json.dumps(
            {
                "public_key": kp.public_key_b64,
                "private_key": kp.private_key_b64,
                "subject": kp.subject,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")
    tmp_path = key_path.parent / (
        f".{key_path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
    )
    fd = os.open(
        str(tmp_path),
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
        0o600,
    )
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        os.write(fd, payload)
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    else:
        os.close(fd)
    os.replace(tmp_path, key_path)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass


def vapid_key_path_for_db(db_path: Path) -> Path:
    return db_path.parent / VAPID_KEY_FILENAME


def load_or_create_vapid_keypair(
    key_path: Path, *, subject: str | None = None
) -> VapidKeypair:
    """Load persistent VAPID keypair from ``key_path`` or generate & save (0600)."""
    resolved = key_path.resolve()
    with _KEY_LOCK:
        if resolved.exists():
            try:
                st = resolved.stat()
                sig = (st.st_ino, st.st_mtime_ns)
            except OSError:
                sig = None
            cached = _KEY_CACHE.get(resolved)
            if cached is not None and sig is not None and cached[0] == sig:
                eff_subject = _resolve_vapid_subject(subject or cached[1].subject)
                if eff_subject == cached[1].subject:
                    return cached[1]
            try:
                os.chmod(resolved, 0o600)
            except OSError:
                pass
            raw = json.loads(resolved.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError("VAPID key file must contain a JSON object")
            kp = _load_keypair_from_dict(raw)
            if subject:
                kp = _keypair_from_private_key(kp.private_key, subject=subject)
            try:
                st = resolved.stat()
                sig = (st.st_ino, st.st_mtime_ns)
            except OSError:
                sig = None
            _KEY_CACHE[resolved] = (sig, kp)
            return kp

        kp = generate_vapid_keypair(subject=subject)
        _write_keypair_atomic(resolved, kp)
        try:
            st = resolved.stat()
            sig = (st.st_ino, st.st_mtime_ns)
        except OSError:
            sig = None
        _KEY_CACHE[resolved] = (sig, kp)
        logger.info("Generated new VAPID keypair at %s (mode 0600)", resolved)
        return kp


def get_vapid_keypair_for_db(db: WatchdogDB) -> VapidKeypair:
    if str(db.db_path) == ":memory:":
        return generate_vapid_keypair()
    return load_or_create_vapid_keypair(vapid_key_path_for_db(db.db_path))


def validate_push_endpoint(endpoint: str) -> str:
    cleaned = (endpoint or "").strip()
    if not cleaned:
        raise ValueError("Push subscription endpoint is required")
    if len(cleaned) > 2048:
        raise ValueError("Push subscription endpoint is too long")
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ValueError("Push subscription endpoint contains invalid whitespace")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError("Push subscription endpoint must be a valid https:// URL")
    if parsed.username or parsed.password:
        raise ValueError("Push subscription endpoint must not include credentials")
    return cleaned


def validate_subscription_keys(p256dh: str, auth: str) -> tuple[bytes, bytes]:
    p256dh_bytes = _b64url_decode(p256dh)
    if len(p256dh_bytes) != 65 or p256dh_bytes[0] != 0x04:
        raise ValueError("Invalid p256dh key: expected 65-byte uncompressed P-256 point")
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), p256dh_bytes)
    except ValueError as exc:
        raise ValueError(f"Invalid p256dh curve point: {exc}") from exc

    auth_bytes = _b64url_decode(auth)
    if len(auth_bytes) != 16:
        raise ValueError("Invalid auth secret: expected 16 bytes")
    return p256dh_bytes, auth_bytes


def endpoint_hash(endpoint: str) -> str:
    return hashlib.sha256(endpoint.encode("utf-8")).hexdigest()[:16]


def endpoint_host(endpoint: str) -> str:
    try:
        return (urllib.parse.urlparse(endpoint).hostname or "").lower()
    except Exception:
        return ""


def infer_subscription_label(user_agent: str) -> str:
    ua = (user_agent or "").strip()
    if not ua:
        return "PWA Device"
    low = ua.lower()
    if "iphone" in low:
        device = "iPhone"
    elif "ipad" in low:
        device = "iPad"
    elif "android" in low:
        device = "Android"
    elif "mac os x" in low or "macintosh" in low:
        device = "macOS"
    elif "windows" in low:
        device = "Windows"
    elif "linux" in low:
        device = "Linux"
    else:
        device = "Browser"

    if "firefox" in low or "fxios" in low:
        browser = "Firefox"
    elif "edg/" in low or "edga/" in low or "edgios/" in low:
        browser = "Edge"
    elif "chrome" in low or "crios" in low:
        browser = "Chrome"
    elif "safari" in low:
        browser = "Safari"
    else:
        browser = "PWA"
    return f"{device} {browser}"


def sanitize_subscription_for_api(sub: dict[str, Any]) -> dict[str, Any]:
    """Return a safe metadata view of a push subscription (omitting secret keys/URL)."""
    ep = str(sub.get("endpoint") or "")
    return {
        "id": sub.get("id"),
        "endpoint_host": endpoint_host(ep),
        "endpoint_hash": endpoint_hash(ep) if ep else "",
        "label": str(sub.get("label") or "") or infer_subscription_label(str(sub.get("user_agent") or "")),
        "user_agent": str(sub.get("user_agent") or ""),
        "created_at": str(sub.get("created_at") or ""),
        "updated_at": str(sub.get("updated_at") or ""),
        "last_success_at": sub.get("last_success_at"),
        "last_error": str(sub.get("last_error") or ""),
    }


def build_vapid_authorization(
    endpoint: str,
    keypair: VapidKeypair,
    *,
    ttl_seconds: int = DEFAULT_VAPID_JWT_TTL_SECONDS,
    now: int | None = None,
) -> str:
    """Build RFC 8292 ``Authorization: vapid t=<jwt>, k=<pub>`` header value."""
    parsed = urllib.parse.urlparse(endpoint)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise ValueError("VAPID audience requires an https:// endpoint")
    aud = f"{parsed.scheme.lower()}://{parsed.netloc}"
    issued_now = int(time.time() if now is None else now)
    exp = issued_now + max(60, min(24 * 3600, int(ttl_seconds)))

    header_b64 = _b64url_encode(
        json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode("ascii")
    )
    claims_b64 = _b64url_encode(
        json.dumps(
            {"aud": aud, "exp": exp, "sub": keypair.subject},
            separators=(",", ":"),
        ).encode("utf-8")
    )
    signing_input = f"{header_b64}.{claims_b64}".encode("ascii")
    der_sig = keypair.private_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    jwt_token = f"{header_b64}.{claims_b64}.{_b64url_encode(raw_sig)}"
    return f"vapid t={jwt_token}, k={keypair.public_key_b64}"


def _hmac_sha256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def encrypt_webpush_payload(
    plaintext: bytes,
    p256dh: str | bytes,
    auth: str | bytes,
    *,
    salt: bytes | None = None,
    as_private_key: ec.EllipticCurvePrivateKey | None = None,
    record_size: int = 4096,
) -> bytes:
    """Encrypt a Web Push message using RFC 8291 / RFC 8188 ``aes128gcm`` content coding."""
    ua_pub_bytes = _b64url_decode(p256dh) if isinstance(p256dh, str) else bytes(p256dh)
    auth_secret = _b64url_decode(auth) if isinstance(auth, str) else bytes(auth)
    if len(ua_pub_bytes) != 65 or ua_pub_bytes[0] != 0x04:
        raise ValueError("p256dh must be a 65-byte uncompressed P-256 public key")
    if len(auth_secret) != 16:
        raise ValueError("auth secret must be 16 bytes")

    ua_public = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), ua_pub_bytes
    )
    ephemeral_priv = as_private_key or ec.generate_private_key(ec.SECP256R1())
    as_pub_bytes = ephemeral_priv.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    msg_salt = os.urandom(16) if salt is None else bytes(salt)
    if len(msg_salt) != 16:
        raise ValueError("salt must be 16 bytes")

    # RFC 8291 Section 3.3: combine ECDH secret with authentication secret
    ecdh_secret = ephemeral_priv.exchange(ec.ECDH(), ua_public)
    prk_key = _hmac_sha256(auth_secret, ecdh_secret)
    key_info = b"WebPush: info\x00" + ua_pub_bytes + as_pub_bytes
    ikm = _hmac_sha256(prk_key, key_info + b"\x01")

    # RFC 8291 Section 3.4 / RFC 8188: derive CEK and nonce
    prk = _hmac_sha256(msg_salt, ikm)
    cek = _hmac_sha256(prk, b"Content-Encoding: aes128gcm\x00\x01")[:16]
    nonce = _hmac_sha256(prk, b"Content-Encoding: nonce\x00\x01")[:12]

    # Single final record: plaintext || 0x02 delimiter
    padded = plaintext + b"\x02"
    if len(padded) + 16 > record_size:
        raise ValueError("Push payload exceeds record_size")
    ciphertext = AESGCM(cek).encrypt(nonce, padded, None)

    header = msg_salt + struct.pack("!I", record_size) + bytes([len(as_pub_bytes)]) + as_pub_bytes
    return header + ciphertext


def build_alert_push_tag(alert: dict[str, Any]) -> str:
    """Stable deduplication tag so rolled-up alerts replace rather than flood notifications."""
    raw_rule = str(alert.get("rule_id") or "alert").strip().lower()
    rule_slug = re.sub(r"[^a-z0-9_-]+", "-", raw_rule).strip("-") or "alert"
    raw_scope = str(alert.get("client_mac") or alert.get("client_ip") or "").strip().lower()
    if raw_scope:
        scope_slug = re.sub(r"[^a-z0-9_-]+", "-", raw_scope).strip("-")
        if scope_slug:
            return f"watchdog-{rule_slug}-{scope_slug}"[:64]
    alert_id = alert.get("id")
    if alert_id is not None:
        return f"watchdog-{rule_slug}-{alert_id}"[:64]
    return f"watchdog-{rule_slug}"[:64]


def build_push_topic(tag: str) -> str:
    """RFC 8030 Topic header value (<=32 URL-safe chars) derived from ``tag``."""
    clean = re.sub(r"[^A-Za-z0-9_-]+", "-", (tag or "").strip()).strip("-")
    if clean and len(clean) <= 32:
        return clean
    digest = hashlib.sha256((tag or "watchdog").encode("utf-8")).hexdigest()[:24]
    return f"wd-{digest}"


def build_alert_push_payload(alert: dict[str, Any]) -> dict[str, Any]:
    severity = str(alert.get("severity") or "suspicious").strip().lower()
    rule_id = str(alert.get("rule_id") or "").strip()
    raw_title = str(alert.get("title") or "OpenWrt Watchdog Alert").strip()
    raw_summary = str(alert.get("summary") or "").strip()
    hit_count = max(1, int(alert.get("hit_count") or 1))
    alert_id = alert.get("id")
    tag = build_alert_push_tag(alert)

    sev_label = severity.replace("_", " ").upper()
    title = f"[{sev_label}] {raw_title}"[:160]
    body = raw_summary[:440]
    if hit_count > 1:
        suffix = f" ({hit_count} hits)"
        body = (body[: 440 - len(suffix)] + suffix) if body else f"{hit_count} hits"

    url = f"/?tab=alerts&alert={alert_id}" if alert_id is not None else "/?tab=alerts"
    payload: dict[str, Any] = {
        "title": title,
        "body": body,
        "tag": tag,
        "renotify": False,
        "severity": severity,
        "rule_id": rule_id,
        "alert_id": alert_id,
        "hit_count": hit_count,
        "url": url,
        "timestamp": str(
            alert.get("last_seen_at") or alert.get("created_at") or ""
        ),
    }

    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_PUSH_PAYLOAD_BYTES:
        payload["body"] = body[:180]
        payload["title"] = title[:100]
    return payload


def build_test_push_payload() -> dict[str, Any]:
    return {
        "title": "[OpenWrt Watchdog] Test Push Notification",
        "body": "Native Web Push notifications are active on this device.",
        "tag": "watchdog-test",
        "renotify": True,
        "severity": "normal",
        "rule_id": "webpush_test",
        "alert_id": None,
        "hit_count": 1,
        "url": "/?tab=alerts",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
    }


def should_notify_push(
    alert: dict[str, Any],
    settings: dict[str, Any] | None = None,
    *,
    resolved_rule_level: str | None = None,
) -> bool:
    """Return True if an alert should dispatch a Web Push notification.

    By default ``push_notify_level`` is ``urgent`` (``suspicious`` alerts only),
    while respecting per-rule/per-category/global ``none`` silencing from
    existing notification granularity settings. When set to ``all``, push
    follows the resolved notification granularity (``all`` / ``urgent`` / ``none``).
    """
    cfg = settings or {}
    push_level = str(cfg.get("push_notify_level") or "urgent").strip().lower()
    if push_level not in VALID_PUSH_NOTIFY_LEVELS:
        push_level = "urgent"
    if push_level == "none":
        return False

    severity = str(alert.get("severity") or "").strip().lower()
    rule_id = str(alert.get("rule_id") or "").strip()

    rule_level = (resolved_rule_level or "").strip().lower()
    if not rule_level:
        from app.rules import resolve_notify_level

        rule_level = resolve_notify_level(rule_id, cfg)

    if rule_level == "none":
        return False
    if push_level == "urgent":
        return severity == "suspicious"
    if rule_level == "urgent":
        return severity == "suspicious"
    return severity in ("normal", "worth_a_look", "suspicious")


def _build_push_request(
    endpoint: str,
    ciphertext: bytes,
    vapid_auth: str,
    *,
    ttl: int = DEFAULT_PUSH_TTL_SECONDS,
    urgency: str = "high",
    topic: str = "",
) -> urllib.request.Request:
    eff_urgency = urgency if urgency in VALID_URGENCY_VALUES else "normal"
    headers = {
        "Authorization": vapid_auth,
        "Content-Encoding": "aes128gcm",
        "Content-Type": "application/octet-stream",
        "TTL": str(max(60, int(ttl))),
        "Urgency": eff_urgency,
    }
    if topic:
        headers["Topic"] = build_push_topic(topic)
    return urllib.request.Request(
        endpoint,
        data=ciphertext,
        headers=headers,
        method="POST",
    )


def deliver_push_to_subscription(
    db: WatchdogDB,
    subscription: dict[str, Any],
    payload: dict[str, Any],
    keypair: VapidKeypair,
    *,
    ttl: int = DEFAULT_PUSH_TTL_SECONDS,
    urgency: str = "high",
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Encrypt and POST a Web Push notification to one subscription.

    Automatically deletes subscriptions returning HTTP 404 or 410.
    """
    ep = str(subscription.get("endpoint") or "")
    sub_id = subscription.get("id")
    host = endpoint_host(ep)
    try:
        valid_ep = validate_push_endpoint(ep)
        plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        ciphertext = encrypt_webpush_payload(
            plaintext,
            str(subscription.get("p256dh") or ""),
            str(subscription.get("auth") or ""),
        )
        vapid_auth = build_vapid_authorization(valid_ep, keypair)
        req = _build_push_request(
            valid_ep,
            ciphertext,
            vapid_auth,
            ttl=ttl,
            urgency=urgency,
            topic=str(payload.get("tag") or ""),
        )
    except Exception as exc:
        err_msg = str(exc)[:240]
        if ep:
            try:
                db.record_push_delivery_result(ep, success=False, error=err_msg)
            except Exception:
                pass
        return {
            "id": sub_id,
            "endpoint_host": host,
            "ok": False,
            "status_code": None,
            "removed": False,
            "error": err_msg,
        }

    try:
        with _PUSH_OPENER.open(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 201))
        db.record_push_delivery_result(valid_ep, success=True, error="")
        return {
            "id": sub_id,
            "endpoint_host": host,
            "ok": True,
            "status_code": status,
            "removed": False,
            "error": "",
        }
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        if code in (404, 410):
            db.delete_push_subscription(valid_ep)
            logger.info(
                "Removed expired Web Push subscription (host=%s, HTTP %d)",
                host,
                code,
            )
            return {
                "id": sub_id,
                "endpoint_host": host,
                "ok": False,
                "status_code": code,
                "removed": True,
                "error": f"HTTP {code}: subscription expired and removed",
            }
        err_msg = f"HTTP {code}: {exc.reason}"[:240]
        db.record_push_delivery_result(valid_ep, success=False, error=err_msg)
        return {
            "id": sub_id,
            "endpoint_host": host,
            "ok": False,
            "status_code": code,
            "removed": False,
            "error": err_msg,
        }
    except Exception as exc:
        err_msg = str(exc)[:240]
        db.record_push_delivery_result(valid_ep, success=False, error=err_msg)
        return {
            "id": sub_id,
            "endpoint_host": host,
            "ok": False,
            "status_code": None,
            "removed": False,
            "error": err_msg,
        }


def send_push_notifications(
    db: WatchdogDB,
    payload: dict[str, Any],
    *,
    endpoint_filter: str | None = None,
    urgency: str = "high",
    ttl: int = DEFAULT_PUSH_TTL_SECONDS,
    timeout: float = 5.0,
) -> dict[str, Any]:
    subs = db.list_push_subscriptions()
    if endpoint_filter:
        clean_filter = endpoint_filter.strip()
        subs = [s for s in subs if str(s.get("endpoint") or "") == clean_filter]
    if not subs:
        return {
            "ok": False,
            "sent": 0,
            "failed": 0,
            "removed": 0,
            "results": [],
            "error": "No push subscriptions registered",
        }

    keypair = get_vapid_keypair_for_db(db)
    results: list[dict[str, Any]] = []
    sent = 0
    failed = 0
    removed = 0
    for sub in subs:
        res = deliver_push_to_subscription(
            db,
            sub,
            payload,
            keypair,
            ttl=ttl,
            urgency=urgency,
            timeout=timeout,
        )
        results.append(res)
        if res["ok"]:
            sent += 1
        else:
            failed += 1
            if res["removed"]:
                removed += 1
    return {
        "ok": sent > 0,
        "sent": sent,
        "failed": failed,
        "removed": removed,
        "results": results,
    }


def _send_push_background(
    db: WatchdogDB, payload: dict[str, Any], urgency: str
) -> None:
    try:
        send_push_notifications(db, payload, urgency=urgency, timeout=5.0)
    except Exception:
        logger.debug("Background Web Push delivery failed", exc_info=True)


def maybe_notify_webpush(
    db: WatchdogDB,
    alert: dict[str, Any],
    *,
    settings: dict[str, Any] | None = None,
    resolved_rule_level: str | None = None,
) -> bool:
    """Enqueue async Web Push delivery for eligible alerts when subscriptions exist."""
    if not should_notify_push(
        alert, settings, resolved_rule_level=resolved_rule_level
    ):
        return False
    try:
        if db.count_push_subscriptions() <= 0:
            return False
    except Exception:
        return False

    payload = build_alert_push_payload(alert)
    severity = str(alert.get("severity") or "").strip().lower()
    urgency = "high" if severity == "suspicious" else "normal"
    try:
        _PUSH_EXECUTOR.submit(_send_push_background, db, payload, urgency)
        return True
    except Exception:
        logger.debug("Failed to enqueue Web Push notification", exc_info=True)
        return False
