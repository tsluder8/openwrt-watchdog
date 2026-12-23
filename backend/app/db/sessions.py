"""Persistence for "stay signed in" dashboard sessions (hashes only)."""

from __future__ import annotations

from typing import Any


class SessionsMixin:
    """Row access for ``admin_sessions``. All policy lives in ``AdminSessionStore``."""

    def list_admin_sessions(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id_hash, token_binding, created_at, last_used_at
                FROM admin_sessions
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def insert_admin_session(
        self, *, id_hash: str, token_binding: str, created_at: str
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO admin_sessions (
                    id_hash, token_binding, created_at, last_used_at
                ) VALUES (?, ?, ?, ?)
                """,
                (id_hash, token_binding, created_at, created_at),
            )

    def touch_admin_session(self, id_hash: str, last_used_at: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE admin_sessions SET last_used_at = ? WHERE id_hash = ?",
                (last_used_at, id_hash),
            )

    def delete_admin_sessions(self, id_hashes: list[str]) -> None:
        if not id_hashes:
            return
        with self._lock:
            self._conn.executemany(
                "DELETE FROM admin_sessions WHERE id_hash = ?",
                [(h,) for h in id_hashes],
            )

    def delete_all_admin_sessions(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM admin_sessions")
