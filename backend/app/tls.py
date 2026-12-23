"""HTTPS for router uploads: the pinned certificate and the port that uses it.

The router trusts exactly one certificate, which the user copies to it. So the files here
are created once and never replaced: any state that would need a different certificate is
reported, and only the encrypted port stays off.
"""

from __future__ import annotations

import asyncio
import contextlib
import datetime as dt
import errno
import hashlib
import logging
import os
import socket
import ssl
import tempfile
import time
from collections import Counter
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import uvicorn
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from uvicorn.protocols.http.h11_impl import H11Protocol

logger = logging.getLogger(__name__)

CERT_HOSTNAME = "openwrt-watchdog.internal"
KEY_FILENAME = "ingest-tls.key"
CERT_FILENAME = "ingest-tls.crt"
MAX_PEM_BYTES = 65_536

# Every open connection counts, whether or not it finished the handshake. TLS buffers can
# take a few hundred KB each, and the container has 512 MB.
MAX_CONNECTIONS = 64
MAX_CONNECTIONS_PER_ADDRESS = 8
HANDSHAKE_TIMEOUT_SECONDS = 10.0
# After this, a connection may only finish the request it is working on.
CONNECTION_LIFETIME_SECONDS = 60.0
# Longer than one upload may take (BODY_READ_TIMEOUT_SECONDS in ingest_http.py).
CONNECTION_FINISH_SECONDS = 40.0
# How long to wait for a client to confirm that the connection is closing.
CLOSE_TIMEOUT_SECONDS = 2.0
SHUTDOWN_TIMEOUT_SECONDS = 3


class TLSSetupError(Exception):
    """The certificate or key cannot be used. The message is safe to log."""


# --- Certificate files ---


def _build_certificate(key: ec.EllipticCurvePrivateKey) -> bytes:
    """Return the certificate for this key, always with exactly the same bytes.

    That makes a lost certificate file recoverable: routers keep trusting the restored
    one. Changing any field here would break that for existing installs.
    """
    public_key = key.public_key()
    public_der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    serial = int.from_bytes(hashlib.sha256(public_der).digest()[:16]) >> 1 | 1
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CERT_HOSTNAME)])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(public_key)
        .serial_number(serial)
        # Early, for routers without a battery-backed clock. X.509 encodes years up to
        # 2049 as UTCTime and later ones differently.
        .not_valid_before(dt.datetime(2020, 1, 1, tzinfo=dt.UTC))
        .not_valid_after(dt.datetime(2049, 12, 31, 23, 59, 59, tzinfo=dt.UTC))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(CERT_HOSTNAME)]), critical=False
        )
        # Not a CA: a router that trusts this file trusts this one server only.
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False
        )
        .sign(key, hashes.SHA256(), ecdsa_deterministic=True)
    )
    return certificate.public_bytes(serialization.Encoding.PEM)


def _create_file(path: Path, content: bytes, mode: int) -> bool:
    """Create ``path`` with its full content, or return False if it already exists.

    Linking a finished temporary file is atomic and, unlike a rename, never replaces a
    file that another process created in the meantime.
    """
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)  # 0600
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temp_name, path)
        except FileExistsError:
            return False
    finally:
        os.unlink(temp_name)
    dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    return True


@contextlib.contextmanager
def _file_errors(action: str, path: Path) -> Iterator[None]:
    try:
        yield
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise TLSSetupError(f"Could not {action} {path.name}: {reason}.") from exc


def _read_pem(path: Path) -> bytes:
    with _file_errors("read", path):
        # O_NONBLOCK, so that a named pipe in place of the file cannot hang startup.
        with open(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as stream:
            return stream.read(MAX_PEM_BYTES) or b""  # None from an empty pipe


def _load_key(path: Path) -> PrivateKeyTypes:
    pem = _read_pem(path)
    with _file_errors("restrict access to", path):
        if path.stat().st_mode & 0o077:
            path.chmod(0o600)
            logger.warning("%s was readable by others; set it to mode 600.", path.name)
    try:
        return serialization.load_pem_private_key(pem, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm):  # TypeError: has a password
        raise TLSSetupError(
            f"{path.name} is damaged or not an unencrypted PEM private key. Restore it "
            f"from a backup. Without one, delete {KEY_FILENAME} and {CERT_FILENAME} and "
            "restart to create new ones; a router that trusts the old certificate then "
            "needs the new one."
        ) from None


def _load_certificate(path: Path) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(_read_pem(path))
    except ValueError:
        raise TLSSetupError(
            f"{path.name} is damaged or not a PEM certificate. Delete only this file and "
            f"restart: the same certificate is created again from {KEY_FILENAME}."
        ) from None


def ensure_certificate(data_dir: Path) -> tuple[Path, Path]:
    """Return the certificate and key paths, creating the files if there are none.

    Raises TLSSetupError instead of replacing anything. Safe when two processes start at
    once: the first key wins, and both build the same certificate from it.
    """
    key_path = data_dir / KEY_FILENAME
    cert_path = data_dir / CERT_FILENAME

    # The key is always written first, so a certificate seen here means the key was there.
    # lexists: a dangling link is something to report, not a missing file.
    cert_exists = os.path.lexists(cert_path)
    if not os.path.lexists(key_path):
        if cert_exists:
            raise TLSSetupError(
                f"{KEY_FILENAME} is missing, but {CERT_FILENAME} exists and a router may "
                "already trust it. Restore the key from a backup. Without one, delete "
                f"{CERT_FILENAME} and restart to create both files; a router that trusts "
                "the old certificate then needs the new one."
            )
        new_key = ec.generate_private_key(ec.SECP256R1())
        with _file_errors("create", key_path):
            _create_file(
                key_path,
                new_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                ),
                0o600,
            )
    key = _load_key(key_path)

    if not cert_exists:
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise TLSSetupError(
                f"{CERT_FILENAME} is missing and cannot be created, because "
                f"{KEY_FILENAME} is not a key that Watchdog created."
            )
        with _file_errors("create", cert_path):
            if _create_file(cert_path, _build_certificate(key), 0o644):
                logger.info("Created %s from %s", CERT_FILENAME, KEY_FILENAME)

    if _load_certificate(cert_path).public_key() != key.public_key():
        raise TLSSetupError(
            f"{KEY_FILENAME} and {CERT_FILENAME} do not belong together. Restore the "
            "matching file from a backup. To keep the key, delete only "
            f"{CERT_FILENAME} and restart. A router that trusts a different certificate "
            "then needs the new one."
        )
    return cert_path, key_path


def create_server_context(data_dir: Path) -> ssl.SSLContext:
    cert_path, key_path = ensure_certificate(data_dir)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.options |= ssl.OP_NO_RENEGOTIATION
    # Session tickets only help clients that reconnect with saved state, which the router
    # tools do not, and some mbedTLS clients mistake a TLS 1.3 ticket for a read error.
    context.num_tickets = 0
    context.options |= ssl.OP_NO_TICKET
    try:
        context.load_cert_chain(cert_path, key_path)
    except (OSError, ValueError) as exc:  # ssl.SSLError is an OSError
        raise TLSSetupError(
            f"{CERT_FILENAME} and {KEY_FILENAME} cannot be used for TLS "
            f"({getattr(exc, 'reason', None) or type(exc).__name__})."
        ) from exc
    return context


# --- Server ---


class _RequestServer(uvicorn.Server):
    """Runs requests. Connections come from IngestTLSServer, signals go to the main server."""

    @contextlib.contextmanager
    def capture_signals(self) -> Iterator[None]:
        yield


class _Connection:
    def __init__(self, address: str) -> None:
        self.address = address
        # Set by the factory: uvloop returns its TLS wrapper instead of this protocol.
        self.protocol: _Protocol | None = None
        self.abort: Callable[[], None] | None = None
        self.timer: asyncio.TimerHandle | None = None
        self.closed = False


class _Protocol(H11Protocol):
    def __init__(self, on_lost: Callable[[], None], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._on_lost = on_lost

    def connection_lost(self, exc: Exception | None) -> None:
        try:
            super().connection_lost(exc)
        finally:
            self._on_lost()


class IngestTLSServer:
    """Serves the ingest app over HTTPS. ``start()`` and ``stop()`` never raise.

    uvicorn's own TLS listener has a fixed 60-second handshake timeout, no limit on open
    connections, and exits the whole process when the port is taken. So this accepts the
    connections itself and hands them to uvicorn once they are encrypted.
    """

    def __init__(
        self,
        host: str,
        port: int,
        data_dir: Path,
        on_reject: Callable[[str], None] = lambda reason: None,
    ) -> None:
        self.host = host
        self.port = port
        self.data_dir = data_dir
        self._on_reject = on_reject  # Gets a reason from upload_ports.py
        self.status = "off"  # "off", "on" or "error"; shown in /api/health
        self._listener: socket.socket | None = None
        self._context: ssl.SSLContext | None = None
        self._server: _RequestServer | None = None
        self._tasks: list[asyncio.Task[None]] = []
        self._handshakes: set[asyncio.Task[None]] = set()
        self._connections: set[_Connection] = set()
        self._per_address: Counter[str] = Counter()
        self._last_limit_warning = float("-inf")

    async def start(self, app: Any) -> None:
        try:
            self._context = await asyncio.to_thread(create_server_context, self.data_dir)
            self._listener = socket.create_server(
                (self.host, self.port),
                family=socket.AF_INET6 if ":" in self.host else socket.AF_INET,
            )
            self._listener.setblocking(False)
            self._server = _RequestServer(
                uvicorn.Config(
                    app,
                    # h11 limits the size of unfinished headers; httptools does not.
                    http="h11",
                    ws="none",
                    lifespan="off",
                    log_config=None,
                    access_log=False,
                    timeout_graceful_shutdown=SHUTDOWN_TIMEOUT_SECONDS,
                )
            )
            self._tasks = [asyncio.create_task(self._server.serve(sockets=[]))]
            while not self._server.started and not self._tasks[0].done():
                await asyncio.sleep(0.01)
            self._tasks.append(asyncio.create_task(self._accept()))
            self.status = "on"
            for task in self._tasks:
                task.add_done_callback(self._task_ended)
        except Exception as exc:
            await self.stop()
            self.status = "error"
            reason = str(exc)
            if isinstance(exc, OSError) and exc.errno == errno.EADDRINUSE:
                reason = f"Port {self.port} is already in use."
            logger.error(
                "The encrypted upload port is off. Everything else keeps running. %s",
                reason,
                exc_info=None if isinstance(exc, (TLSSetupError, OSError)) else exc,
            )
        else:
            logger.info(
                "Listening for authenticated OpenWrt HTTPS ingest on %s:%s",
                self.host,
                self.port,
            )

    async def stop(self) -> None:
        if self.status == "on":
            self.status = "off"
        if self._server is not None:
            self._server.should_exit = True
        for task in (*self._tasks[1:], *self._handshakes):  # [0] is uvicorn, told above
            task.cancel()
        if self._tasks:
            await asyncio.wait(
                [*self._tasks, *self._handshakes], timeout=SHUTDOWN_TIMEOUT_SECONDS + 2
            )
        if self._listener is not None:
            self._listener.close()
            self._listener = None
        for connection in list(self._connections):
            if connection.abort is not None:
                connection.abort()
        self._tasks = []

    def _task_ended(self, task: asyncio.Task[None]) -> None:
        if self.status != "on":  # Stopping
            return
        self.status = "error"
        logger.error(
            "The encrypted upload port stopped unexpectedly",
            exc_info=None if task.cancelled() else task.exception(),
        )

    async def _accept(self) -> None:
        assert self._listener is not None
        loop = asyncio.get_running_loop()
        while True:
            try:
                sock, peer = await loop.sock_accept(self._listener)
            except OSError as exc:  # For example, too many open files
                logger.warning("Could not accept an encrypted connection: %s", exc)
                await asyncio.sleep(1)
                continue
            address = peer[0]
            if (
                len(self._connections) >= MAX_CONNECTIONS
                or self._per_address[address] >= MAX_CONNECTIONS_PER_ADDRESS
            ):
                sock.close()
                self._on_reject("rate_limited")
                self._warn_limit(address)
                continue
            connection = _Connection(address)
            self._connections.add(connection)
            self._per_address[address] += 1
            task = asyncio.create_task(self._open(sock, connection))
            self._handshakes.add(task)
            task.add_done_callback(self._handshakes.discard)

    def _warn_limit(self, address: str) -> None:
        now = time.monotonic()
        if now - self._last_limit_warning >= 60:
            self._last_limit_warning = now
            logger.warning(
                "Too many open connections to the encrypted upload port; refused one "
                "from %s",
                address,
            )

    def _release(self, connection: _Connection) -> None:
        if connection.closed:
            return
        connection.closed = True
        if connection.timer is not None:
            connection.timer.cancel()
        self._connections.discard(connection)
        self._per_address[connection.address] -= 1
        if self._per_address[connection.address] <= 0:
            del self._per_address[connection.address]

    async def _open(self, sock: socket.socket, connection: _Connection) -> None:
        assert self._server is not None
        loop = asyncio.get_running_loop()
        server = self._server

        def create_protocol() -> _Protocol:
            connection.protocol = _Protocol(
                lambda: self._release(connection),
                config=server.config,
                server_state=server.server_state,
                app_state={},
            )
            return connection.protocol

        try:
            transport, _ = await loop.connect_accepted_socket(
                create_protocol,
                sock,
                ssl=self._context,
                ssl_handshake_timeout=HANDSHAKE_TIMEOUT_SECONDS,
                ssl_shutdown_timeout=CLOSE_TIMEOUT_SECONDS,
            )
        except BaseException as exc:
            self._release(connection)
            if not isinstance(exc, Exception):
                raise
            self._on_reject("handshake")
            logger.debug("TLS handshake with %s failed: %s", connection.address, exc)
            return
        if connection.closed or connection.protocol is None:
            return
        protocol = connection.protocol
        connection.abort = transport.abort

        def expire() -> None:
            connection.timer = loop.call_later(
                CONNECTION_FINISH_SECONDS, transport.abort
            )
            protocol.shutdown()  # Closes now, or after the response being worked on

        connection.timer = loop.call_later(CONNECTION_LIFETIME_SECONDS, expire)
