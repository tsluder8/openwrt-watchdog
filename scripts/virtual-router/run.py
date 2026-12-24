#!/usr/bin/env python3
"""Test log uploads end to end: real OpenWrt containers against a real, scratch Watchdog.

    cd backend && uv run python ../scripts/virtual-router/run.py

Each OpenWrt version gets its own Watchdog with an empty database and random ports on
127.0.0.1. Every log line has a number, so that each one must be stored exactly once or be
listed as missing. A second container per version boots OpenWrt fully and follows the README's
quick start, with the real openwrt-shipper.sh. Needs Podman 5 or newer. Does not touch a running Watchdog or a router.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from collections import Counter
from contextlib import closing
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BACKEND = ROOT / "backend"
IMAGE = "docker.io/openwrt/rootfs"
VERSIONS = {"24.10": "x86-64-openwrt-24.10", "25.12": "x86-64-v25.12.0"}
HOSTNAME = "openwrt-watchdog.internal"
TOKEN = "virtual-router-test-token"
DAY = 86_400


def check(condition: object, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def wait_for(condition, what: str, seconds: float = 20) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        check(time.monotonic() < deadline, f"Timed out waiting for {what}")
        time.sleep(0.01)


def free_port(kind: int = socket.SOCK_STREAM) -> int:
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Watchdog:
    """The real server process, with an empty data folder."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.db = folder / "watchdog.db"
        self.cert = folder / "ingest-tls.crt"
        self.http, self.tls, self.udp = free_port(), free_port(), free_port(socket.SOCK_DGRAM)
        self.process: subprocess.Popen | None = None

    def start(self) -> None:
        # Nothing from the caller's WATCHDOG_* settings, such as a webhook, may leak in.
        env = {k: v for k, v in os.environ.items() if not k.startswith("WATCHDOG_")}
        env |= {
            "WATCHDOG_DB_PATH": str(self.db),
            "WATCHDOG_REPO_ROOT": str(self.folder),
            "WATCHDOG_INGEST_HOST": "127.0.0.1",
            "WATCHDOG_INGEST_TLS_PORT": str(self.tls),
            "WATCHDOG_INGEST_TOKEN": TOKEN,
            "WATCHDOG_ALLOWED_INGEST_IPS": "127.0.0.1",
            "WATCHDOG_SYSLOG_HOST": "127.0.0.1",
            "WATCHDOG_SYSLOG_PORT": str(self.udp),
            "WATCHDOG_ENABLE_WAN_PROBE": "0",
            "WATCHDOG_ENABLE_SIMULATOR": "0",
        }
        with open(self.folder / "server.log", "ab") as log:
            self.process = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
                 "--port", str(self.http)],
                cwd=BACKEND, env=env, stdout=log, stderr=log,
            )  # fmt: skip
        wait_for(self._ready, "Watchdog to start", 30)

    def _ready(self) -> bool:
        check(self.process.poll() is None, "Watchdog stopped; see server.log")
        try:
            context = ssl.create_default_context(cafile=str(self.cert))
            with socket.create_connection(("127.0.0.1", self.tls), timeout=1) as sock:
                context.wrap_socket(sock, server_hostname=HOSTNAME).close()
            return True
        except OSError:
            return False

    def stop(self, how: int = signal.SIGTERM) -> None:
        if self.process and self.process.poll() is None:
            self.process.send_signal(how)
            try:
                self.process.wait(20)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()

    def query(self, sql: str, *values: object) -> list[tuple]:
        with closing(sqlite3.connect(f"{self.db.as_uri()}?mode=ro", uri=True)) as conn:
            return conn.execute(sql, values).fetchall()

    def count(self) -> int:
        return self.query("SELECT COUNT(*) FROM dns_queries")[0][0]


class Proxy:
    """Passes connections on to Watchdog, and can lose its replies."""

    def __init__(self, target: int) -> None:
        self.target = target
        self.lose_replies = False
        self.lost = 0
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(client,), daemon=True).start()

    def _serve(self, client: socket.socket) -> None:
        try:
            server = socket.create_connection(("127.0.0.1", self.target), timeout=20)
        except OSError:
            client.close()
            return
        sent = [0]

        def upload() -> None:
            try:
                while data := client.recv(65536):
                    server.sendall(data)
                    sent[0] += len(data)
                server.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        threading.Thread(target=upload, daemon=True).start()
        try:
            while data := server.recv(65536):
                # The handshake needs less than this; what follows the upload is the reply.
                if self.lose_replies and sent[0] > 4000:
                    self.lost += 1
                    break
                client.sendall(data)
        except OSError:
            pass
        for sock in (client, server):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()


class Router:
    """An OpenWrt container with the real ubusd and logd."""

    # The loop also collects ended processes, and ends if this script cannot.
    COMMAND = (
        "sh", "-c",
        "mkdir -p /var/run/ubus /var/lock; ubusd &"
        "i=0; while [ $i -lt 600 ]; do sleep 1; i=$((i + 1)); done",
    )  # fmt: skip
    HOSTS = ("--add-host", f"{HOSTNAME}:127.0.0.1")

    def __init__(self, tag: str, name: str, watchdog: Watchdog, proxy: Proxy) -> None:
        self.name = name
        self.upload = {
            "URL": f"https://{HOSTNAME}:{proxy.port}/api/ingest/logs",
            "TOKEN": TOKEN,
            "CERT": "/watchdog.crt",
        }
        self.run = 0
        # "pasta" connects only these ports, from the container's 127.0.0.1 to the host's.
        subprocess.run(
            ["podman", "run", "-d", "--rm", "--name", name,
             "--network", f"pasta:-T,{proxy.port},-U,{watchdog.udp}",
             *self.HOSTS, f"{IMAGE}:{tag}", *self.COMMAND],
            check=True, capture_output=True, text=True,
        )  # fmt: skip
        self.copy(HERE / "sender.sh", "/sender.sh")
        self.copy(watchdog.cert, "/watchdog.crt")

    def copy(self, source: Path, target: str) -> None:
        subprocess.run(["podman", "cp", str(source), f"{self.name}:{target}"], check=True)

    def sh(self, command: str, *, text: str = "", env: dict | None = None, ok: bool = True):
        options = [f"--env={k}={v}" for k, v in (env or {}).items()]
        result = subprocess.run(
            ["podman", "exec", "-i", *options, self.name, "sh", "-c", command],
            input=text, capture_output=True, text=True, timeout=30,
        )  # fmt: skip
        if ok:
            check(result.returncode == 0, f"{command!r} failed: {result.stderr[-500:]}")
        return result

    def restart_logd(self, buffer_kb: int = 4096) -> None:
        self.run += 1
        self.sh(
            "killall logd 2>/dev/null; while pidof logd >/dev/null; do :; done;"
            f"logd -S {buffer_kb} >/dev/null 2>&1 &"
        )
        wait_for(lambda: self.sh("ubus list log", ok=False).returncode == 0, "logd")

    def write(self, lines: list[str]) -> None:
        self.sh("logger -t 'dnsmasq[1]' -p daemon.info", text="\n".join(lines) + "\n")

    def poll(self, *, ok: bool = True, folder: str = "/tmp/a", **env: object) -> list[dict]:
        """Run the sender once and return the server's replies."""
        result = self.sh(f"sh /sender.sh {folder}", env=self.upload | env, ok=ok)
        if not ok:
            check(result.returncode == 2, "The upload was expected to fail, but did not")
        return [json.loads(line) for line in result.stdout.splitlines() if line]

    def remove(self) -> None:
        subprocess.run(["podman", "rm", "-f", "-t", "0", self.name], capture_output=True)


class BootedRouter(Router):
    """The same, but booted with OpenWrt's own init, so that its services are real too."""

    COMMAND = ("/sbin/init",)
    HOSTS = ()  # --setup must add the name


class Test:
    ROUTER = Router

    def __init__(self, version: str, folder: Path) -> None:
        self.version = version
        self.name = version
        self.watchdog = Watchdog(folder)
        self.router: Router | None = None
        self.next = 1
        # Per logd run: the number and time of each line. The position is its log ID.
        self.runs: list[list[tuple[int, float]]] = []
        self.numbered_by_us: list[bool] = []

    def log(self, message: str) -> None:
        print(f"[{self.name}] {message}", flush=True)

    def write(self, count: int) -> None:
        numbers = range(self.next, self.next + count)
        self.next += count
        ip = "192.168.1.50"
        before = time.time()
        self.router.write(
            [f"{n} {ip}/40000 query[A] h{n}.example.com from {ip}" for n in numbers]
        )
        middle = (before + time.time()) / 2
        self.runs[-1] += [(n, middle) for n in numbers]

    def new_run(self, buffer_kb: int = 4096) -> None:
        self.router.restart_logd(buffer_kb)
        self.runs.append([])
        self.numbered_by_us.append(True)

    def verify(self) -> int:
        """Compare every line ever written with the database. Returns how many are missing."""
        rows = self.watchdog.query("SELECT query_id, timestamp FROM dns_queries")
        stored = Counter(int(number) for number, _ in rows)
        twice = [n for n, count in stored.items() if count > 1]
        check(not twice, f"{len(twice)} lines stored twice, such as {twice[:5]}")
        at = {int(n): datetime.fromisoformat(t).timestamp() for n, t in rows}
        sources = self.watchdog.query(
            "SELECT boot_id, logd_id FROM log_sources ORDER BY rowid"
        )
        check(len(sources) == len(self.runs), f"{len(sources)} log runs, not {len(self.runs)}")
        total_missing = 0
        for key, lines, by_us in zip(sources, self.runs, self.numbered_by_us):
            missing: list[int] = []
            for low, high in self.watchdog.query(
                "SELECT first_seq, last_seq FROM log_gaps WHERE boot_id=? AND logd_id=?", *key
            ):
                check(by_us, "Unexpected gap")
                missing += [lines[i][0] for i in range(low, high + 1)]
            expected = {n for n, _ in lines} - set(missing)
            found = {n for n, _ in lines if n in stored}
            check(
                found == expected,
                f"{len(expected - found)} lines neither stored nor listed as missing, "
                f"{len(found - expected)} listed but stored",
            )
            late = [n for n, t in lines if n in at and abs(at[n] - t) > 4]
            check(not late, f"{len(late)} lines have a wrong time, such as {late[:5]}")
            total_missing += len(missing)
        check(sum(stored.values()) == self.next - 1 - total_missing, "Unexpected lines")
        return total_missing

    # --- Scenarios ---

    def full_batch(self) -> str:
        self.new_run()
        self.write(4000)
        started = time.monotonic()
        replies = self.router.poll()
        took = time.monotonic() - started
        check([r["new"] for r in replies] == [500] * 8, "Expected 8 full uploads")
        self.write(20)
        [reply] = self.router.poll()
        check((reply["new"], reply["repeated"]) == (20, 5), f"Wrong overlap: {reply}")
        return f"4,000 lines in {took:.1f} s, in 8 uploads"

    def lost_reply(self) -> str:
        self.write(1200)
        self.proxy.lose_replies = True
        before = self.watchdog.count()
        check(self.router.poll(ok=False) == [], "A reply arrived")
        wait_for(lambda: self.watchdog.count() == before + 495, "the upload to be stored")
        self.proxy.lose_replies = False
        check(self.proxy.lost == 1, "No reply was lost")
        replies = self.router.poll()
        check(replies[0]["new"] == 0, "Already stored lines were stored again")
        return "resent lines were skipped"

    def killed_during_batch(self) -> str:
        self.write(3500)
        before = self.watchdog.count()
        sender = threading.Thread(
            target=lambda: self.router.sh(
                "sh /sender.sh /tmp/a", env=self.router.upload | {"PART": 4000}, ok=False
            )
        )
        sender.start()
        wait_for(lambda: self.watchdog.count() >= before + 300, "a partly stored batch")
        self.watchdog.stop(signal.SIGKILL)
        sender.join()
        partial = self.watchdog.count() - before
        check(partial < 3500, "The batch was already complete; nothing was tested")
        self.watchdog.start()
        replies = self.router.poll(PART=4000)
        check(replies[0]["new"] == 3500 - partial, f"Continued at the wrong line: {replies}")
        return f"killed after {partial:,} of 3,500 lines, then continued there"

    def simultaneous(self) -> str:
        self.write(1500)
        results: list[object] = []

        def send(folder: str) -> None:
            try:
                results.append(self.router.poll(folder=folder))
            except Exception as exc:
                results.append(exc)

        # The second one has no saved position, so it sends the whole log.
        threads = [threading.Thread(target=send, args=(f"/tmp/{f}",)) for f in "ab"]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        errors = [r for r in results if isinstance(r, Exception)]
        check(not errors, f"An upload failed: {errors}")
        return "two senders at once"

    def restart(self) -> str:
        self.new_run()
        self.write(50)
        [reply] = self.router.poll()
        check((reply["last_id"], reply["missing"]) == (49, 0), f"Wrong reply: {reply}")
        return "IDs start at 0 again, nothing taken for a repeat"

    def outage(self) -> str:
        self.new_run(buffer_kb=64)
        self.write(100)
        self.router.poll()
        self.watchdog.stop()
        self.write(3000)
        check(self.router.poll(ok=False) == [], "Uploaded to a stopped Watchdog")
        self.watchdog.start()
        missing = sum(reply["missing"] for reply in self.router.poll())
        check(0 < missing < 3000, f"{missing} lines missing; nothing was tested")
        check(self.verify() == missing, "The gap has the wrong size")
        return f"{missing:,} of 3,000 lines no longer in the log, all listed as missing"

    def reboot_with_wrong_clock(self) -> str:
        """The clock is 40 days behind until NTP sets it, between two polls."""
        self.new_run()
        boot = {
            "BOOT": "00000000-0000-4000-8000-000000000080",
            "UPTIME": 120,
            "CLOCK_OFFSET": -40 * DAY,
        }
        self.write(30)
        time.sleep(3)
        self.write(30)
        self.router.poll(**boot)
        time.sleep(3)
        self.write(30)  # Still the old clock, but uploaded after it was set
        time.sleep(3)
        self.write(30)
        [reply] = self.router.poll(**boot, CLOCK_SET_ID=90)
        check(reply["new"] == 60, f"Wrong reply: {reply}")
        return "new boot ID; times corrected to within 4 s"

    def udp_and_batches(self) -> str:
        self.new_run()
        self.numbered_by_us[-1] = False  # logread logs a line of its own
        self.router.sh(f"logread -f -u -r 127.0.0.1 {self.watchdog.udp} >/dev/null 2>&1 &")
        time.sleep(1)
        before = self.watchdog.count()
        self.write(100)
        wait_for(lambda: self.watchdog.count() == before + 100, "100 lines over UDP")
        copies = sum(reply["udp_copies"] for reply in self.router.poll())
        check(copies == 100, f"Only {copies} of 100 lines recognized")
        self.router.sh("killall logread")
        return "100 lines sent both ways, stored once"

    def scenarios(self) -> tuple:
        return (
            self.full_batch, self.lost_reply, self.killed_during_batch,
            self.simultaneous, self.restart, self.outage,
            self.reboot_with_wrong_clock, self.udp_and_batches,
        )  # fmt: skip

    def summary(self) -> str:
        missing = self.verify()
        return (
            f"All {self.next - 1:,} lines accounted for: "
            f"{self.watchdog.count():,} stored once, {missing:,} listed as missing"
        )

    def execute(self) -> bool:
        name = f"watchdog-virtual-router-{self.name}-{os.getpid()}"
        passed = False
        try:
            self.watchdog.start()
            self.proxy = Proxy(self.watchdog.tls)
            self.router = self.ROUTER(VERSIONS[self.version], name, self.watchdog, self.proxy)
            for scenario in self.scenarios():
                label = scenario.__name__.replace("_", " ")
                try:
                    detail = scenario()
                    self.verify()
                except Exception:
                    self.log(f"FAILED {label}")
                    raise
                self.log(f"ok     {label}: {detail}")
            self.log(self.summary())
            passed = True
        except Exception:
            self.log(traceback.format_exc())
        finally:
            if self.router:
                self.router.remove()
            else:
                subprocess.run(["podman", "rm", "-f", "-i", "-t", "0", name], capture_output=True)
            self.watchdog.stop()
        return passed


class QuickStart(Test):
    """Steps 2 and 3 of the README's quick start, taken from the README itself."""

    ROUTER = BootedRouter

    def __init__(self, version: str, folder: Path) -> None:
        super().__init__(version, folder)
        self.name = f"{version}-quick-start"

    def scenarios(self) -> tuple:
        return self.boot, self.copy_files, self.set_up, self.cron_jobs

    def verify(self) -> int:
        """Every line is stored once. The log also has other lines, so gaps are not compared."""
        rows = self.watchdog.query("SELECT query_id FROM dns_queries")
        check(sorted(int(n) for (n,) in rows) == list(range(1, self.next)), f"Stored: {rows}")
        return 0

    def summary(self) -> str:
        return "The documented new install works, encrypted"

    def write(self, count: int) -> None:
        self.runs.append([])
        super().write(count)

    def boot(self) -> str:
        # The last service that OpenWrt starts here, and the log.
        ready = "pidof uhttpd && ubus list log && [ -f /etc/config/system ]"
        wait_for(lambda: self.router.sh(ready, ok=False).returncode == 0, "OpenWrt to boot", 60)
        check(not self.router.sh("pidof crond", ok=False).stdout, "cron already runs")
        self.router.sh(": > /tmp/dhcp.leases")
        return "OpenWrt's own init, no jobs for cron yet"

    def copy_files(self) -> str:
        guide = (ROOT / "README.md").read_text(encoding="utf-8")
        guide = guide[guide.index("## Quick start") : guide.index("## What you get")]
        copies = re.findall(r"^scp -O (\S+) root@192\.168\.1\.1:(\S+)$", guide, re.M)
        check(len(copies) == 2, f"Expected two files to copy, not {copies}")
        for source, target in copies:
            in_data = source.startswith("data/")
            folder = self.watchdog.folder if in_data else ROOT
            self.router.copy(folder / source.removeprefix("data/"), target)
        [self.commands] = [b for b in re.findall(r"```sh\n(.*?)```", guide, re.S) if "--setup" in b]
        return " and ".join(target for _, target in copies)

    def set_up(self) -> str:
        self.write(5)
        commands = self.commands
        for old, new in (
            ("=192.168.1.20\n", "=127.0.0.1\n"),
            ("<token from data/.ingest_token>\n", f"{TOKEN}\n"),
            ("=encrypted\n", f"=encrypted\nWATCHDOG_INGEST_TLS_PORT={self.proxy.port}\n"),
        ):
            check(commands.count(old) == 1, f"The README's commands do not have {old!r} once")
            commands = commands.replace(old, new)
        result = self.router.sh(commands)
        output = result.stdout + result.stderr
        check("now go to Watchdog encrypted" in output, output)
        check("ERROR" not in output and "WARNING" not in output, output)
        check(self.watchdog.count() == 5, "--setup did not send the log")
        for table in ("router_snapshots", "log_sources"):
            [(rows,)] = self.watchdog.query(f"SELECT COUNT(*) FROM {table}")
            check(rows == 1, f"{rows} rows in {table}")
        log_ip = self.router.sh("uci -q get system.@system[0].log_ip", ok=False).stdout
        check(not log_ip, f"The log also goes to {log_ip} over UDP")
        mode = self.router.sh("ls -l /root/.watchdog-env").stdout
        check(mode.startswith("-rw------- "), f"Others can read the token: {mode}")
        return "log, leases and status arrived"

    def cron_jobs(self) -> str:
        jobs = self.router.sh("cat /etc/crontabs/root").stdout.splitlines()
        check(len(jobs) == 2, f"Expected two jobs: {jobs}")
        check(self.router.sh("pidof crond").stdout, "cron does not run")
        [logs] = [job for job in jobs if "--push-logs" in job]
        [status] = [job for job in jobs if "--push-all" in job]
        self.write(20)
        # What cron would run at the next minute, without waiting for it.
        self.router.sh(logs.split(maxsplit=5)[5])
        wait_for(lambda: self.watchdog.count() == 25, "new lines")
        self.write(20)
        wait_for(lambda: self.watchdog.count() == 45, "lines from a later poll")
        self.router.sh(status.split(maxsplit=5)[5])
        return "both added and working, cron runs"


def pull(tag: str) -> bool:
    """Return True if the image was not there before."""
    image = f"{IMAGE}:{tag}"
    if subprocess.run(["podman", "image", "exists", image]).returncode == 0:
        return False
    print(f"Downloading {image}", flush=True)
    subprocess.run(["podman", "pull", "-q", image], check=True, stdout=subprocess.DEVNULL)
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("versions", nargs="*", metavar="version", help=", ".join(VERSIONS))
    parser.add_argument("--keep-images", action="store_true", help="keep downloaded images")
    options = parser.parse_args()
    versions = options.versions or list(VERSIONS)
    if unknown := set(versions) - set(VERSIONS):
        parser.error(f"unknown version {', '.join(unknown)}; choose from {', '.join(VERSIONS)}")
    # So that "finally" also cleans up when this is stopped.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))

    folder = Path(tempfile.mkdtemp(prefix="watchdog-virtual-router-"))
    pulled: list[str] = []
    results: dict[str, bool] = {}
    tests = []
    try:
        for version in versions:
            if pull(VERSIONS[version]):
                pulled.append(VERSIONS[version])
            for kind in (Test, QuickStart):
                data = folder / f"{version}-{kind.__name__}"
                data.mkdir()
                tests.append(kind(version, data))
        threads = [
            threading.Thread(target=lambda t=t: results.update({t.name: t.execute()}))
            for t in tests
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    finally:
        for test in tests:
            if test.router:
                test.router.remove()
            test.watchdog.stop()
        if not options.keep_images:
            for tag in pulled:
                subprocess.run(["podman", "rmi", f"{IMAGE}:{tag}"], capture_output=True)
    passed = len(results) == len(tests) and all(results.values())
    if passed:
        shutil.rmtree(folder)
    else:
        print(f"Databases and server logs are in {folder}")
    print("PASSED" if passed else "FAILED")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
