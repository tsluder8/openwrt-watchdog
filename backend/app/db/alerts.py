"""Alerts roll-up, triage, mute rules, settings, learning mode, and Web Push subscriptions."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any

from app.db.schema import (
    DEFAULT_ALERT_ROLLUP_WINDOW_MINUTES,
    DEFAULT_APP_SETTINGS,
    _parse_iso_dt,
    utc_now,
    utc_now_iso,
)


class AlertsMixin:
    """Repository methods for alerts, mute rules, app settings, learning mode, and push subscriptions."""

    def get_installed_at(self) -> str:
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT value_json FROM app_settings WHERE key = 'installed_at'"
            ).fetchone()
            if row is not None:
                try:
                    val = json.loads(row["value_json"])
                    if isinstance(val, str) and _parse_iso_dt(val) is not None:
                        return val
                except json.JSONDecodeError:
                    pass
        with self._lock:
            self._ensure_installed_at()
            row = self._conn.execute(
                "SELECT value_json FROM app_settings WHERE key = 'installed_at'"
            ).fetchone()
            if row is not None:
                try:
                    val = json.loads(row["value_json"])
                    if isinstance(val, str):
                        return val
                except json.JSONDecodeError:
                    pass
            return utc_now_iso()

    def set_installed_at(self, ts_iso: str) -> str:
        dt = _parse_iso_dt(ts_iso)
        if dt is None:
            raise ValueError(f"Invalid ISO timestamp for installed_at: {ts_iso}")
        norm = dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()
        now_iso = utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO app_settings (key, value_json, updated_at)
                VALUES ('installed_at', ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value_json = excluded.value_json,
                    updated_at = excluded.updated_at
                """,
                (json.dumps(norm), now_iso),
            )
        return norm

    def get_learning_mode_status(
        self,
        *,
        now: datetime | str | None = None,
        settings: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        cfg = settings if settings is not None else self.get_settings()
        try:
            hours = max(
                0,
                int(
                    cfg.get(
                        "learning_mode_hours",
                        DEFAULT_APP_SETTINGS["learning_mode_hours"],
                    )
                ),
            )
        except (TypeError, ValueError):
            hours = int(DEFAULT_APP_SETTINGS["learning_mode_hours"])
        installed_at = self.get_installed_at()
        installed_dt = _parse_iso_dt(installed_at)
        if hours <= 0 or installed_dt is None:
            return {
                "learning_mode_active": False,
                "learning_mode_until": None,
                "installed_at": installed_at,
                "learning_mode_hours": hours,
            }
        until_dt = (
            (installed_dt + timedelta(hours=hours))
            .astimezone(timezone.utc)
            .replace(microsecond=0)
        )
        if isinstance(now, datetime):
            now_dt = now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
        elif isinstance(now, str):
            now_dt = _parse_iso_dt(now) or utc_now()
        else:
            now_dt = utc_now()
        active = now_dt < until_dt
        return {
            "learning_mode_active": active,
            "learning_mode_until": until_dt.isoformat() if active else None,
            "installed_at": installed_at,
            "learning_mode_hours": hours,
        }

    def is_learning_mode_active(
        self,
        *,
        now: datetime | str | None = None,
        settings: dict[str, Any] | None = None,
    ) -> bool:
        return bool(
            self.get_learning_mode_status(now=now, settings=settings)[
                "learning_mode_active"
            ]
        )

    def list_mute_rules(self, include_expired: bool = False) -> list[dict[str, Any]]:
        now_iso = utc_now_iso()
        with self._read_connection() as conn:
            if include_expired:
                rows = conn.execute(
                    "SELECT * FROM mute_rules ORDER BY id DESC"
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM mute_rules
                    WHERE expires_at IS NULL OR expires_at > ?
                    ORDER BY id DESC
                    """,
                    (now_iso,),
                ).fetchall()
            return [dict(r) for r in rows]

    def create_mute_rule(
        self,
        *,
        rule_id: str,
        client_mac: str = "*",
        domain_suffix: str = "*",
        expires_hours: int | None = None,
        reason: str = "",
    ) -> dict[str, Any]:
        now = utc_now()
        expires_at = (
            (now + timedelta(hours=expires_hours)).isoformat()
            if expires_hours is not None and expires_hours > 0
            else None
        )
        mac_val = "*" if not client_mac or client_mac == "*" else client_mac.strip().lower()
        dom_val = (
            "*"
            if not domain_suffix or domain_suffix == "*"
            else domain_suffix.strip().lower().lstrip("*.")
        )
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO mute_rules (rule_id, client_mac, domain_suffix, expires_at, reason, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (rule_id.strip(), mac_val, dom_val, expires_at, reason.strip(), now.isoformat()),
            )
            row = self._conn.execute(
                "SELECT * FROM mute_rules WHERE id = ?", (int(cur.lastrowid),)
            ).fetchone()
            return dict(row)

    def delete_mute_rule(self, mute_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM mute_rules WHERE id = ?", (mute_id,))
            return cur.rowcount > 0

    def is_muted(
        self, *, rule_id: str, client_mac: str | None = None, domain: str | None = None
    ) -> bool:
        now_iso = utc_now_iso()
        mac_norm = (client_mac or "").strip().lower()
        dom_norm = (domain or "").strip().lower().rstrip(".")
        with self._read_connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM mute_rules
                WHERE (rule_id = ? OR rule_id = '*')
                  AND (expires_at IS NULL OR expires_at > ?)
                """,
                (rule_id, now_iso),
            ).fetchall()
            for r in rows:
                mac_ok = r["client_mac"] == "*" or (
                    mac_norm and r["client_mac"] == mac_norm
                )
                dom_suffix = r["domain_suffix"]
                dom_ok = dom_suffix == "*" or (
                    dom_norm
                    and (dom_norm == dom_suffix or dom_norm.endswith("." + dom_suffix))
                )
                if mac_ok and dom_ok:
                    return True
            return False

    def _configured_rollup_window_minutes(self) -> int:
        """Read configured ``alert_rollup_window_hours`` while holding ``self._lock``."""
        row = self._conn.execute(
            "SELECT value_json FROM app_settings WHERE key = 'alert_rollup_window_hours'"
        ).fetchone()
        if row is not None:
            try:
                hours = int(json.loads(row["value_json"]))
                if hours >= 1:
                    return hours * 60
            except (json.JSONDecodeError, TypeError, ValueError):
                pass
        return DEFAULT_ALERT_ROLLUP_WINDOW_MINUTES

    def create_or_rollup_alert(
        self,
        *,
        severity: str,
        rule_id: str,
        title: str,
        summary: str,
        client_mac: str | None = None,
        client_ip: str | None = None,
        evidence: dict[str, Any] | None = None,
        created_at: str | None = None,
        rollup_window_minutes: int | None = None,
        window_minutes: int | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Creates a new alert or rolls up into an existing open alert within the window.
        Returns (alert_dict, is_new).
        """
        ts = created_at or utc_now_iso()
        try:
            dt = datetime.fromisoformat(ts)
        except ValueError:
            dt = utc_now()
        evidence_str = json.dumps(evidence or {}, sort_keys=True)

        with self._lock:
            if rollup_window_minutes is not None:
                eff_window_minutes = max(0, int(rollup_window_minutes))
            elif window_minutes is not None:
                eff_window_minutes = max(0, int(window_minutes))
            else:
                eff_window_minutes = self._configured_rollup_window_minutes()
            window_since = (dt - timedelta(minutes=eff_window_minutes)).isoformat()

            if client_mac:
                existing = self._conn.execute(
                    """
                    SELECT * FROM alerts
                    WHERE status = 'open' AND rule_id = ? AND client_mac = ? AND last_seen_at >= ?
                    ORDER BY id DESC LIMIT 1
                    """,
                    (rule_id, client_mac, window_since),
                ).fetchone()
            elif client_ip is not None:
                existing = self._conn.execute(
                    """
                    SELECT * FROM alerts
                    WHERE status = 'open' AND rule_id = ? AND client_ip = ? AND last_seen_at >= ?
                    ORDER BY id DESC LIMIT 1
                    """,
                    (rule_id, client_ip, window_since),
                ).fetchone()
            else:
                existing = self._conn.execute(
                    """
                    SELECT * FROM alerts
                    WHERE status = 'open' AND rule_id = ? AND client_mac IS NULL AND client_ip IS NULL AND last_seen_at >= ?
                    ORDER BY id DESC LIMIT 1
                    """,
                    (rule_id, window_since),
                ).fetchone()

            if existing is not None:
                try:
                    prev_evidence = json.loads(existing["evidence_json"] or "{}")
                except json.JSONDecodeError:
                    prev_evidence = {}
                if not isinstance(prev_evidence, dict):
                    prev_evidence = {}

                seen_domains: list[str] = []
                for cand in prev_evidence.get("seen_domains") or []:
                    if isinstance(cand, str) and cand and cand not in seen_domains:
                        seen_domains.append(cand)
                for key in ("first_domain", "domain", "latest_domain"):
                    val = prev_evidence.get(key)
                    if isinstance(val, str) and val and val not in seen_domains:
                        seen_domains.append(val)

                new_ev = dict(evidence or {})
                has_unseen_domain = False
                for key in ("domain", "latest_domain"):
                    val = new_ev.get(key)
                    if isinstance(val, str) and val and val not in seen_domains:
                        has_unseen_domain = True
                        if len(seen_domains) < 25:
                            seen_domains.append(val)

                if seen_domains:
                    new_ev["seen_domains"] = seen_domains
                    new_ev.setdefault("first_domain", seen_domains[0])

                sev_rank = {"normal": 0, "worth_a_look": 1, "suspicious": 2}
                prev_severity = str(existing["severity"])
                merged_severity = (
                    severity
                    if sev_rank.get(severity, 0) > sev_rank.get(prev_severity, 0)
                    else prev_severity
                )
                escalated = sev_rank.get(merged_severity, 0) > sev_rank.get(
                    prev_severity, 0
                )
                merged_title = title if escalated else existing["title"]
                merged_evidence_str = json.dumps(new_ev, sort_keys=True)

                self._conn.execute(
                    """
                    UPDATE alerts
                    SET hit_count = hit_count + 1,
                        last_seen_at = MAX(last_seen_at, ?),
                        severity = ?,
                        title = ?,
                        summary = ?,
                        evidence_json = ?
                    WHERE id = ?
                    """,
                    (
                        ts,
                        merged_severity,
                        merged_title,
                        summary,
                        merged_evidence_str,
                        existing["id"],
                    ),
                )
                row = self._conn.execute(
                    "SELECT * FROM alerts WHERE id = ?", (existing["id"],)
                ).fetchone()
                should_notify = (
                    (rule_id == "suspicious_domain" and has_unseen_domain)
                    or (escalated and merged_severity == "suspicious")
                )
                return self._hydrate_alert(row), should_notify

            cur = self._conn.execute(
                """
                INSERT INTO alerts (
                    created_at, last_seen_at, hit_count, severity, rule_id,
                    title, summary, client_mac, client_ip, evidence_json, status
                ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, 'open')
                """,
                (
                    ts,
                    ts,
                    severity,
                    rule_id,
                    title,
                    summary,
                    client_mac,
                    client_ip,
                    evidence_str,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM alerts WHERE id = ?", (int(cur.lastrowid),)
            ).fetchone()
            return self._hydrate_alert(row), True

    @staticmethod
    def _hydrate_alert(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        try:
            d["evidence"] = json.loads(d.get("evidence_json") or "{}")
        except json.JSONDecodeError:
            d["evidence"] = {}
        return d

    def get_alert(self, alert_id: int) -> dict[str, Any] | None:
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT * FROM alerts WHERE id = ?", (alert_id,)
            ).fetchone()
            return self._hydrate_alert(row) if row else None

    def get_latest_alert_for_rule(
        self,
        *,
        rule_id: str,
        client_mac: str | None = None,
        client_ip: str | None = None,
        since_iso: str | None = None,
        time_column: str = "created_at",
    ) -> dict[str, Any] | None:
        col = "last_seen_at" if time_column == "last_seen_at" else "created_at"
        clauses = ["rule_id = ?"]
        params: list[Any] = [rule_id]
        if client_mac:
            clauses.append("client_mac = ?")
            params.append(client_mac.strip().lower())
        elif client_ip:
            clauses.append("client_ip = ?")
            params.append(client_ip)
        if since_iso:
            clauses.append(f"{col} >= ?")
            params.append(since_iso)
        where = " AND ".join(clauses)
        with self._read_connection() as conn:
            row = conn.execute(
                f"SELECT * FROM alerts WHERE {where} ORDER BY {col} DESC, id DESC LIMIT 1",
                params,
            ).fetchone()
            return self._hydrate_alert(row) if row else None

    def list_alerts(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        client_mac: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status and status != "all":
            clauses.append("status = ?")
            params.append(status)
        if severity and severity != "all":
            clauses.append("severity = ?")
            params.append(severity)
        if client_mac:
            clauses.append("client_mac = ?")
            params.append(client_mac.strip().lower())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._read_connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM alerts {where} ORDER BY last_seen_at DESC, id DESC LIMIT ?",
                params,
            ).fetchall()
            return [self._hydrate_alert(r) for r in rows]

    def set_alert_status(self, alert_id: int, status: str) -> dict[str, Any] | None:
        with self._lock:
            self._conn.execute(
                "UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id)
            )
            row = self._conn.execute(
                "SELECT * FROM alerts WHERE id = ?", (alert_id,)
            ).fetchone()
            return self._hydrate_alert(row) if row else None

    def ack_all_alerts(
        self,
        severity: str | None = None,
        *,
        rule_id: str | None = None,
        client_mac: str | None = None,
        older_than_hours: float | None = None,
    ) -> int:
        clauses: list[str] = ["status = 'open'"]
        params: list[Any] = []
        if severity:
            sev = severity.strip().lower()
            if sev and sev != "all":
                clauses.append("severity = ?")
                params.append(sev)
        if rule_id:
            rid = rule_id.strip()
            if rid:
                clauses.append("rule_id = ?")
                params.append(rid)
        if client_mac:
            mac = client_mac.strip().lower()
            if mac:
                clauses.append("LOWER(client_mac) = ?")
                params.append(mac)
        if older_than_hours is not None:
            hours = float(older_than_hours)
            if hours <= 0:
                raise ValueError("older_than_hours must be greater than 0")
            cutoff_iso = (utc_now() - timedelta(hours=hours)).isoformat()
            clauses.append(
                "julianday(COALESCE(NULLIF(last_seen_at, ''), created_at)) < julianday(?)"
            )
            params.append(cutoff_iso)
        where = " AND ".join(clauses)
        with self._lock:
            cur = self._conn.execute(
                f"UPDATE alerts SET status = 'acknowledged' WHERE {where}",
                params,
            )
            return int(cur.rowcount)

    def get_settings(self) -> dict[str, Any]:
        merged: dict[str, Any] = {
            k: (dict(v) if isinstance(v, dict) else v)
            for k, v in DEFAULT_APP_SETTINGS.items()
        }
        with self._read_connection() as conn:
            rows = conn.execute("SELECT key, value_json FROM app_settings").fetchall()
        for r in rows:
            key = str(r["key"])
            if key not in DEFAULT_APP_SETTINGS:
                continue
            try:
                val = json.loads(r["value_json"])
            except json.JSONDecodeError:
                continue
            if isinstance(DEFAULT_APP_SETTINGS[key], dict) and not isinstance(val, dict):
                continue
            if isinstance(DEFAULT_APP_SETTINGS[key], bool):
                val = bool(val)
            merged[key] = val
        return merged

    def update_settings(self, patch: dict[str, Any]) -> dict[str, Any]:
        now_iso = utc_now_iso()
        with self._lock:
            for key, val in patch.items():
                if key not in DEFAULT_APP_SETTINGS or val is None:
                    continue
                self._conn.execute(
                    """
                    INSERT INTO app_settings (key, value_json, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET
                        value_json = excluded.value_json,
                        updated_at = excluded.updated_at
                    """,
                    (key, json.dumps(val), now_iso),
                )
        return self.get_settings()

    def upsert_push_subscription(
        self,
        *,
        endpoint: str,
        p256dh: str,
        auth: str,
        user_agent: str = "",
        label: str = "",
    ) -> dict[str, Any]:
        now_iso = utc_now_iso()
        clean_ep = endpoint.strip()
        clean_p256dh = p256dh.strip()
        clean_auth = auth.strip()
        clean_ua = user_agent.strip()[:256]
        clean_label = label.strip()[:120]
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO push_subscriptions (
                    endpoint, p256dh, auth, user_agent, label,
                    created_at, updated_at, last_success_at, last_error
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, '')
                ON CONFLICT(endpoint) DO UPDATE SET
                    p256dh = excluded.p256dh,
                    auth = excluded.auth,
                    user_agent = CASE
                        WHEN excluded.user_agent != '' THEN excluded.user_agent
                        ELSE push_subscriptions.user_agent
                    END,
                    label = CASE
                        WHEN excluded.label != '' THEN excluded.label
                        ELSE push_subscriptions.label
                    END,
                    updated_at = excluded.updated_at,
                    last_error = ''
                """,
                (
                    clean_ep,
                    clean_p256dh,
                    clean_auth,
                    clean_ua,
                    clean_label,
                    now_iso,
                    now_iso,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM push_subscriptions WHERE endpoint = ?",
                (clean_ep,),
            ).fetchone()
            return dict(row)

    def delete_push_subscription(self, endpoint: str) -> bool:
        clean_ep = endpoint.strip()
        if not clean_ep:
            return False
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM push_subscriptions WHERE endpoint = ?",
                (clean_ep,),
            )
            return cur.rowcount > 0

    def delete_push_subscription_by_id(self, sub_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM push_subscriptions WHERE id = ?",
                (int(sub_id),),
            )
            return cur.rowcount > 0

    def list_push_subscriptions(self) -> list[dict[str, Any]]:
        with self._read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM push_subscriptions ORDER BY id DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def count_push_subscriptions(self) -> int:
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM push_subscriptions"
            ).fetchone()
        return int(row["cnt"]) if row else 0

    def record_push_delivery_result(
        self,
        endpoint: str,
        *,
        success: bool,
        error: str = "",
    ) -> None:
        clean_ep = endpoint.strip()
        if not clean_ep:
            return
        now_iso = utc_now_iso()
        clean_err = (error or "").strip()[:240]
        with self._lock:
            if success:
                self._conn.execute(
                    """
                    UPDATE push_subscriptions
                    SET last_success_at = ?, last_error = '', updated_at = ?
                    WHERE endpoint = ?
                    """,
                    (now_iso, now_iso, clean_ep),
                )
            else:
                self._conn.execute(
                    """
                    UPDATE push_subscriptions
                    SET last_error = ?, updated_at = ?
                    WHERE endpoint = ?
                    """,
                    (clean_err, now_iso, clean_ep),
                )
