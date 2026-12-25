"""How the dashboard's files and larger responses travel: compression and caching.

Compression is opt-in per path. A compressed body's length reveals how much of it
repeats, so text an outsider can influence can be used to guess a secret in the same
body (BREACH). Never add a path here whose response holds a credential, a code, or a
nonce. That rules out ``/api/auth/*``, ``/api/settings`` (webhook URL), ``/api/push/*``,
every ``explain`` response, and ``/mcp``. ``/api/stream`` must not be buffered.
"""

from __future__ import annotations

import os
import re

from fastapi.staticfiles import StaticFiles
from starlette.datastructures import Headers, MutableHeaders
from starlette.middleware.gzip import GZipMiddleware
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

# Smaller bodies fit in one network packet either way.
GZIP_MINIMUM_SIZE = 1024
# Nearly as small as level 9 for a fraction of the CPU time.
GZIP_LEVEL = 6

COMPRESSED_API_PATHS = frozenset(
    {
        "/api/alerts",
        "/api/analytics",
        "/api/context",
        "/api/devices",
        "/api/logs",
        "/api/logs/export",
        "/api/logs/paged",
        "/api/logs/uploads",
        "/api/overview",
        "/api/router/status",
        "/api/timeline",
        "/api/wifi",
        "/api/wireguard/history",
    }
)
_DEVICE_DETAIL_PATH = re.compile(r"/api/devices/[^/]+")

IMMUTABLE_CACHE_CONTROL = "public, max-age=31536000, immutable"
# Vite's ``name-<8 base64url characters>.ext``. An all-lowercase ending is more likely
# a plain word ("my-filename.js"), and missing a rare real hash only costs a revalidation.
_HASHED_NAME = re.compile(r".+-(?=[\w-]*[A-Z0-9])[A-Za-z0-9_-]{8}\.[A-Za-z0-9]+")


def _may_compress(scope: Scope) -> bool:
    if scope["type"] != "http" or scope["method"] not in ("GET", "HEAD"):
        return False
    path = scope["path"]
    if path.split("/", 2)[1:2] in (["api"], ["mcp"]):
        return path in COMPRESSED_API_PATHS or bool(_DEVICE_DETAIL_PATH.fullmatch(path))
    return True  # Dashboard files, which are the same for everyone.


def _accepts_gzip(scope: Scope) -> bool:
    for item in ",".join(Headers(scope=scope).getlist("accept-encoding")).split(","):
        coding, *params = (part.strip().lower() for part in item.split(";"))
        if coding == "gzip":
            return not any(re.fullmatch(r"q\s*=\s*0(\.0*)?", param) for param in params)
    return False


class SelectiveGZipMiddleware:
    """Gzip for the paths above. Must be the innermost middleware.

    ``@app.middleware("http")`` turns every response into a stream, which would hide its
    size and make GZipMiddleware compress even tiny ones.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self.gzip = GZipMiddleware(
            app, minimum_size=GZIP_MINIMUM_SIZE, compresslevel=GZIP_LEVEL
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if not _may_compress(scope):
            await self.app(scope, receive, send)
            return

        accepts_gzip = _accepts_gzip(scope)
        if accepts_gzip:
            # GZipMiddleware reads only the first of these headers, and only in lowercase.
            others = [h for h in scope["headers"] if h[0].lower() != b"accept-encoding"]
            scope["headers"] = [*others, (b"accept-encoding", b"gzip")]

        async def send_adjusted(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(raw=message["headers"])
                # Also on uncompressed, 206 and 304 responses, so a cache never hands
                # one client's encoding to another. GZipMiddleware may have set it.
                if "accept-encoding" not in headers.get("vary", "").lower():
                    headers.add_vary_header("Accept-Encoding")
                if headers.get("content-encoding") == "gzip":
                    del headers["accept-ranges"]
                etag = headers.get("etag")
                weak = accepts_gzip and message["status"] != 206
                if weak and etag and not etag.startswith("W/"):
                    # Byte ranges are served from the uncompressed file. A weak ETag
                    # still revalidates, but cannot be used to resume a download by
                    # joining the two. Not only on compressed responses: a browser
                    # replaces its stored ETag with the one from a 304. A 206 is always
                    # plain and keeps its strong ETag, which fetching more parts needs.
                    headers["etag"] = f"W/{etag}"
            await send(message)

        app = self.gzip if accepts_gzip else self.app
        await app(scope, receive, send_adjusted)


class HashedAssetFiles(StaticFiles):
    """Static files whose hashed names change with their content, so browsers can keep them."""

    def file_response(
        self,
        full_path: str | os.PathLike[str],
        stat_result: os.stat_result,
        scope: Scope,
        status_code: int = 200,
    ) -> Response:
        response = super().file_response(full_path, stat_result, scope, status_code)
        if _HASHED_NAME.fullmatch(os.path.basename(full_path)):
            response.headers["Cache-Control"] = IMMUTABLE_CACHE_CONTROL
        return response
