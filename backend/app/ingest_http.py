"""Shared request handling for every router upload route (``/api/ingest/*``).

FastAPI reads the whole request body before it runs dependencies, so an access check in
``Depends()`` runs too late: a client without a token could make the server wait for, and
buffer, any amount of data. Routes on an ``ingest_router()`` check access first, then read
the body with a size and time limit, and only then run FastAPI's normal validation.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Coroutine
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from fastapi.routing import APIRoute
from starlette.requests import ClientDisconnect

# Total time for one body. The router script gives up after about 5 seconds itself.
BODY_READ_TIMEOUT_SECONDS = 30.0

# Sent when refusing with the body unread, so that the client cannot keep uploading.
_CLOSE = {"Connection": "close"}


def _declared_length(request: Request) -> int | None:
    """Return Content-Length if it is a plain number, otherwise None.

    It is only a hint for refusing early. The limit is enforced on the bytes received.
    """
    raw = request.headers.get("content-length", "").strip()
    if not (raw.isascii() and raw.isdigit()):
        return None
    try:
        return int(raw)
    except ValueError:  # More digits than Python converts
        return None


async def read_limited_body(request: Request, *, max_bytes: int, label: str) -> bytes:
    """Read the body in chunks, stopping with 413 or 408 when it is too large or slow."""
    too_large = HTTPException(
        status_code=413,
        detail=f"{label} payload exceeds {max_bytes // 1_048_576} MB limit",
        headers=_CLOSE,
    )
    declared = _declared_length(request)
    if declared is not None and declared > max_bytes:
        raise too_large

    body = bytearray()
    try:
        async with asyncio.timeout(BODY_READ_TIMEOUT_SECONDS):
            async for chunk in request.stream():
                if len(body) + len(chunk) > max_bytes:
                    raise too_large
                body += chunk
    except TimeoutError as exc:
        raise HTTPException(
            status_code=408, detail="Timed out reading request body", headers=_CLOSE
        ) from exc
    except ClientDisconnect as exc:
        # Nobody is left to read this; it only avoids logging a server error.
        raise HTTPException(status_code=400, detail="Client disconnected") from exc
    return bytes(body)


def ingest_router(
    guard: Callable[[Request], None], *, max_body_bytes: int, label: str
) -> APIRouter:
    """Create a router whose routes run ``guard`` and then read at most ``max_body_bytes``.

    ``guard`` must raise HTTPException to refuse a request, and must not read the body.
    """

    class IngestRoute(APIRoute):
        def get_route_handler(
            self,
        ) -> Callable[[Request], Coroutine[Any, Any, Response]]:
            handler = super().get_route_handler()

            async def guarded_handler(request: Request) -> Response:
                try:
                    guard(request)
                except HTTPException as exc:
                    exc.headers = {**(exc.headers or {}), **_CLOSE}
                    raise
                body = await read_limited_body(
                    request, max_bytes=max_body_bytes, label=label
                )

                async def replay_body() -> dict[str, Any]:
                    return {"type": "http.request", "body": body, "more_body": False}

                return await handler(Request(request.scope, replay_body))

            return guarded_handler

    return APIRouter(route_class=IngestRoute)
