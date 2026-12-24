"""Issue #80: openwrt-shipper.sh in encrypted mode, and what must not change without it.

The script runs with its system paths rewritten to a fake root and with stubbed router
commands. ``sleep`` only moves the fake clock, so a run of --push-logs takes no time.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SHIPPER_SCRIPT = REPO_ROOT / "scripts" / "openwrt-shipper.sh"

NAME = "openwrt-watchdog.internal"
HOST = "192.168.1.20"
TOKEN = "test-token"
BOOT = "11111111-2222-3333-4444-555555555555"
CERTIFICATE = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
HOSTS = "127.0.0.1\tlocalhost\n\n# mine\n192.168.1.30 nas nas.lan # openwrt-watchdog.internal\n"
SYSTEM = "system.@system[0]."
PLAIN_LOG = {
    SYSTEM + "log_ip": HOST,
    SYSTEM + "log_port": "5514",
    SYSTEM + "log_proto": "udp",
}

STUB = '''
import json, os, re, sys
from pathlib import Path
state = Path({state!r})
args = sys.argv[1:]

def load(name, default):
    path = state / name
    return json.loads(path.read_text()) if path.exists() else default

def save(name, value):
    (state / name).write_text(json.dumps(value))

def record(kind, **values):
    with open(state / "calls", "a") as stream:
        stream.write(json.dumps(dict(kind=kind, **values)) + "\\n")
'''

UCI = '''
if args[0] == "-q":
    args = args[1:]
values = load("uci", {})
if args[0] == "get":
    if args[1] not in values:
        sys.exit(1)
    print(values[args[1]])
elif args[0] == "set":
    key, value = args[1].split("=", 1)
    values[key] = value
    record("uci", change=args[1])
elif args[0] == "delete":
    if values.pop(args[1], None) is None:
        sys.exit(1)
    record("uci", change="-" + args[1])
save("uci", values)
'''

UBUS = '''
if "log" not in args:
    sys.exit(4)
lines = json.loads(args[-1])["lines"]
record("read", lines=lines)
log = load("log", {"first": 0, "count": 0, "limit": 4000})
if lines > log["limit"]:
    sys.exit(249)
count = min(lines, log["count"])
start = log["first"] + log["count"] - count
entries = []
for number in range(start, start + count):
    number = (number + 2**31) % 2**32 - 2**31
    entries.append({"msg": 'dnsmasq[1]: "id": 5, line %d' % number, "id": number,
                    "priority": 30, "source": 1, "time": 1800000000000})
if not entries:  # What the real logd returns for an empty log
    entries = [{"msg": "", "id": 0, "priority": 0, "source": 0, "time": 0}]
text = json.dumps({"log": entries}, indent="\\t") + "\\n"
sys.stdout.write(text[:-9] if log.get("cut") else text)
'''

# Behaves like Watchdog: remembers the last entry per logd and replies with it.
CLIENT = '''
name = Path(sys.argv[0]).name
if "--help" in args:
    sys.stderr.write("--post-file=FILE" + load("help", " --header=X"))
    sys.exit(1)
url = args[-1]
file = next(a.split("@", 1)[1] if a.startswith("@") else a.split("=", 1)[1]
            for a in args if a.startswith(("@", "--post-file=")))
body = Path(file).read_text()
ids = [int(i) for i in re.findall(r'^\\t\\t\\t"id": (-?\\d+)', body, re.M)]
uptime = open({uptime!r}).read().split()[0]
hosts = open({hosts!r}).read()
record("post", client=name, args=args, url=url, ids=ids, body=body, uptime=uptime,
       hosts=hosts, stdin=sys.stdin.read() if "-K" in args else "")
problems = load("problems", [])
problem = problems.pop(0) if problems else None
save("problems", problems)
if problem and not problem.get("stored"):
    sys.stderr.write(problem["text"] + "\\n")
    sys.exit(problem["code"])
if "/logs?" in url:
    logd = re.search("logd=([^&]*)", url).group(1)
    last = load("last", {})
    if ids:
        last[logd] = ids[-1]
        save("last", last)
        save("stored", load("stored", []) + [[logd, i] for i in ids])
    if problem:
        sys.stderr.write(problem["text"] + "\\n")
        sys.exit(problem["code"])
    print(load("reply", None) or json.dumps({"last_id": last.get(logd), "new": len(ids)}))
else:
    print('{"ok":true}')
'''.replace("{", "{{").replace("}", "}}").replace("{{uptime!r}}", "{uptime!r}").replace(
    "{{hosts!r}}", "{hosts!r}"
)

SLEEP = '''
path = Path({uptime!r})
path.write_text("%.2f 1.00\\n" % (float(path.read_text().split()[0]) + float(args[0])))
steps = load("steps", [])
if steps:
    for name, value in steps.pop(0).items():
        if name == "logd":
            old = Path({proc!r}) / load("logd", "")
            (old / "stat").unlink()
            new = Path({proc!r}) / value
            new.mkdir(exist_ok=True)
            (new / "stat").write_text(value + " (logd) S " + "0 " * 18 + "999 0 0\\n")
        if name == "unlock":
            Path(value).rmdir()
        save(name, value)
save("steps", steps)
'''


class Router:
    def __init__(self, base: Path) -> None:
        self.root = base.resolve() / "router"
        self.state = base / "state"
        self.bin = base / "bin"
        self.state.mkdir()
        self.bin.mkdir()
        for name in ("etc/init.d", "etc/crontabs", "root", "tmp", "var/run", "proc"):
            (self.root / name).mkdir(parents=True)
        self.hosts = self.root / "etc/hosts"
        self.hosts.write_text(HOSTS)
        self.crontab = self.root / "etc/crontabs/root"
        self.crontab.write_text("*/2 * * * * sh /root/openwrt-shipper.sh --push-all\n")
        self.sysupgrade = self.root / "etc/sysupgrade.conf"
        self.sysupgrade.write_text("# mine\n")
        self.certificate = self.root / "root/ingest-tls.crt"
        self.certificate.write_text(CERTIFICATE)
        self.run_dir = self.root / "var/run/watchdog"

        proc = self.root / "proc"
        self.uptime = proc / "uptime"
        self.uptime.write_text("1000.00 1.00\n")
        boot_id = proc / "sys/kernel/random/boot_id"
        boot_id.parent.mkdir(parents=True)
        boot_id.write_text(BOOT + "\n")
        (proc / "424").mkdir()
        # A space and a parenthesis in the name must not shift the fields.
        (proc / "424/stat").write_text("424 (logd) S " + "0 " * 18 + "777 0 0\n")
        self.save("logd", "424")

        paths = {"uptime": str(self.uptime), "hosts": str(self.hosts), "proc": str(proc)}
        self.stub("uci", UCI)
        self.stub("ubus", UBUS)
        self.stub("sleep", SLEEP.format(**paths))
        self.client = CLIENT.format(**paths)
        self.stub("curl", self.client)
        self.stub("wget", 'record("wget")\n')
        self.stub(
            "pidof",
            'value = load(args[-1], "")\nprint(value)\nsys.exit(0 if value else 1)\n',
        )
        self.save("crond", "55")
        self.stub(
            "pgrep",
            """
found = [p for p, line in load("processes", {}).items()
         if re.search(args[-1], line) and Path("/proc", p).exists()]
print("\\n".join(found))
sys.exit(not found)
""",
        )
        for name in ("log", "dnsmasq", "cron"):
            service = self.root / "etc/init.d" / name
            service.write_text(f'#!/bin/sh\necho "{{\\"kind\\":\\"{name}\\",'
                               f'\\"action\\":\\"$1\\"}}" >> {self.state}/calls\n')
            service.chmod(0o755)

        self.script = self.install("root")
        self.settings()

    def stub(self, name: str, body: str) -> None:
        path = self.bin / name
        code = STUB.replace("{state!r}", repr(str(self.state))) + body
        path.write_text(f"#!{sys.executable} -IS\n{code}")
        path.chmod(0o755)

    def use_uclient_fetch(self) -> None:
        """Leave no curl, not even the one of this computer."""
        self.stub("uclient-fetch", self.client)
        (self.bin / "curl").unlink()
        text = self.script.read_text()
        self.script.write_text(text.replace("command -v curl", "command -v no-curl"))

    def install(self, directory: str) -> Path:
        text = re.sub(
            r"/(etc|root|tmp|var|proc)/",
            lambda m: f"{self.root}{m.group(0)}",
            SHIPPER_SCRIPT.read_text(encoding="utf-8"),
        )
        script = self.root / directory / "openwrt-shipper.sh"
        script.write_text(text, encoding="utf-8")
        return script

    def save(self, name: str, value: Any) -> None:
        (self.state / name).write_text(json.dumps(value))

    def load(self, name: str, default: Any = None) -> Any:
        path = self.state / name
        return json.loads(path.read_text()) if path.exists() else default

    def settings(self, mode: str | None = "encrypted", **values: str) -> None:
        values = {"HOST": HOST, "INGEST_TOKEN": TOKEN} | values
        if mode is not None:
            values["INGEST_MODE"] = mode
        text = "".join(f"WATCHDOG_{k}='{v}'\n" for k, v in values.items())
        (self.root / "root/.watchdog-env").write_text(text)

    def map_host(self) -> None:
        self.hosts.write_text(f"{HOSTS}{HOST} {NAME}\n")

    def run(self, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["sh", str(self.script), *args],
            env={"PATH": f"{self.bin}:{os.environ['PATH']}", **env},
            capture_output=True,
            text=True,
            timeout=60,
        )

    def ok(self, *args: str) -> subprocess.CompletedProcess[str]:
        res = self.run(*args)
        assert res.returncode == 0, res.stdout + res.stderr
        return res

    def calls(self, kind: str | None = None) -> list[dict[str, Any]]:
        path = self.state / "calls"
        lines = path.read_text().splitlines() if path.exists() else []
        calls = [json.loads(line) for line in lines]
        return [c for c in calls if kind in (None, c["kind"])]

    def forget_calls(self) -> None:
        (self.state / "calls").unlink(missing_ok=True)

    def snapshot(self) -> tuple[Any, ...]:
        files = [self.hosts, self.crontab, self.sysupgrade]
        return self.load("uci", {}), [f.read_bytes() for f in files]

    def stored(self) -> list[int]:
        return [entry for _, entry in self.load("stored", [])]


@pytest.fixture
def router(tmp_path: Path) -> Router:
    return Router(tmp_path)


def _curl(code: int, text: str, **values: Any) -> dict[str, Any]:
    return {"code": code, "text": f"curl: ({code}) {text}", **values}


def _http(status: int) -> dict[str, Any]:
    return _curl(22, f"The requested URL returned error: {status}")


# --- Setup ---


def test_setup_tests_first_and_then_replaces_udp(router: Router) -> None:
    router.save("uci", PLAIN_LOG)
    router.save("log", {"first": 0, "count": 30, "limit": 4000})
    res = router.ok("--setup")

    kinds = [c["kind"] for c in router.calls()]
    assert kinds.index("post") < kinds.index("uci")
    assert router.stored() == list(range(30))  # Really reads and sends the log
    first_change = kinds.index("uci")
    assert "read" in kinds[:first_change] and "log" not in kinds[:first_change]

    uci = router.load("uci")
    assert not {k for k in uci if "log_ip" in k or "log_p" in k}
    assert uci["dhcp.@dnsmasq[0].logqueries"] == "1"
    job = f"* * * * * sh {router.script} --push-logs >/dev/null 2>&1 &\n"
    assert router.crontab.read_text().endswith(job)
    assert router.crontab.read_text().count("\n") == 2
    assert router.hosts.read_text() == (
        f"{HOSTS}{HOST} {NAME} # added by openwrt-shipper.sh\n"
    )
    listed = router.sysupgrade.read_text().splitlines()
    assert str(router.certificate) in listed and str(router.script) in listed
    assert "replace the ingest token" in res.stdout
    assert "Add the cron job" not in res.stdout  # --push-all is already there
    assert "plain mode:" not in res.stdout and "WATCHDOG_INGEST_SCHEME" not in res.stdout
    assert {c["action"] for c in router.calls("cron")} == {"enable", "restart"}

    posts = router.calls("post")
    assert all(p["url"].startswith(f"https://{NAME}:8443/api/ingest/") for p in posts)
    assert not list(router.run_dir.glob("*.*"))

    # Again: the same result, and no second job or needless restart of cron.
    before = router.snapshot()
    router.forget_calls()
    router.ok("--setup")
    assert router.snapshot() == before
    assert not router.calls("uci") and not router.calls("cron")


FAILURES = {
    "token": (_http(401), "wrong token"),
    "address": (_http(403), "does not allow this router's address"),
    "old-server": (_http(404), "too old"),
    "busy": (_http(503), "busy"),
    "other-http": (_http(413), "error: 413"),
    "certificate": (
        _curl(60, "mbedTLS: The certificate is not correctly signed by the trusted CA"),
        "is not the certificate",
    ),
    "name": (
        _curl(60, "mbedTLS: The certificate Common Name (CN) does not match with the expected CN"),
        "for another name",
    ),
    "firewall": (_curl(28, "Connection timed out after 5002 milliseconds"), "firewall"),
    "closed": (_curl(7, "Failed to connect"), "cannot connect"),
    "uclient-token": ({"code": 8, "text": "HTTP error 401"}, "wrong token"),
    "uclient-name": (
        {"code": 5, "text": "Connection error: Server hostname does not match SSL certificate"},
        "for another name",
    ),
    "uclient-certificate": (
        {"code": 5, "text": "Connection error: Invalid SSL certificate"},
        "is not the certificate",
    ),
    "uclient-firewall": (
        {"code": 4, "text": "Connection error: Connection timed out"},
        "firewall",
    ),
}


@pytest.mark.parametrize("name", FAILURES)
def test_failed_test_upload_changes_nothing(router: Router, name: str) -> None:
    problem, reason = FAILURES[name]
    if name.startswith("uclient"):
        router.use_uclient_fetch()
    router.save("uci", PLAIN_LOG)
    router.save("problems", [problem])
    before = router.snapshot()
    res = router.run("--setup")
    assert res.returncode == 1
    assert reason in res.stderr
    assert "The log settings did not change" in res.stderr
    assert router.snapshot() == before
    assert not [c for c in router.calls() if c["kind"] not in ("post", "read")]
    assert len(router.calls("post")) == 1
    assert not list(router.run_dir.glob("*.*"))


def test_wrong_router_clock_is_named(router: Router) -> None:
    router.stub("date", 'print("1970" if args == ["+%Y"] else "5")\n')
    router.save("problems", [FAILURES["certificate"][0]])
    assert "clock is wrong" in router.run("--setup").stderr


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (None, "is missing"),
        ("", "is missing"),
        ("not a certificate\n", "not exactly one complete certificate"),
        (CERTIFICATE * 2, "not exactly one complete certificate"),
        (CERTIFICATE[:40], "not exactly one complete certificate"),
        ("stand-in for a PRIVATE KEY file\n", "holds a private key"),
    ],
)
def test_unusable_certificate_is_refused_before_connecting(
    router: Router, content: str | None, reason: str
) -> None:
    router.certificate.unlink()
    if content is not None:
        router.certificate.write_text(content)
    before = router.snapshot()
    res = router.run("--setup")
    assert res.returncode == 1 and reason in res.stderr
    assert router.snapshot() == before
    assert not router.calls()


def test_settings_must_be_where_cron_finds_them(router: Router) -> None:
    router.settings(mode=None)
    res = router.run("--setup", WATCHDOG_INGEST_MODE="encrypted")
    assert res.returncode == 1 and "cron only reads that file" in res.stderr
    router.settings(HOST="nas.lan")
    assert "needs an IP address" in router.run("--setup").stderr
    router.settings()
    router.script = router.install("tmp")
    assert "copy this script to /root" in router.run("--setup").stderr.replace(
        str(router.root), ""
    )
    assert not router.calls()


def test_udp_stays_on_when_cron_does_not_run(router: Router) -> None:
    router.save("uci", PLAIN_LOG)
    router.save("crond", "")
    before = router.hosts.read_text(), router.crontab.read_text()
    res = router.run("--setup")
    assert res.returncode == 1 and "cron is not running" in res.stderr
    assert router.load("uci") == PLAIN_LOG
    assert (router.hosts.read_text(), router.crontab.read_text()) == before


@pytest.mark.parametrize(
    ("ip", "port"), [("192.168.1.50", "514"), (HOST, "514"), (HOST, None)]
)
def test_other_log_server_is_kept(router: Router, ip: str, port: str | None) -> None:
    values = {SYSTEM + "log_ip": ip, SYSTEM + "log_proto": "tcp"}
    if port:
        values[SYSTEM + "log_port"] = port
    router.save("uci", values)
    res = router.ok("--setup")
    assert router.load("uci").items() >= values.items()
    assert f"unencrypted to {ip}:514" in res.stdout


def test_hosts_entry_follows_the_host(router: Router) -> None:
    old = f"192.168.1.9 {NAME}\n"
    router.hosts.write_text(f"{old}{HOSTS}  192.168.1.8\t{NAME} # added\n192.168.1.7 last")
    router.ok("--setup")
    entry = f"{HOST} {NAME} # added by openwrt-shipper.sh\n"
    assert router.hosts.read_text() == f"{HOSTS}192.168.1.7 last\n{entry}"

    # Changed again, but the new host does not answer: the old entry stays.
    router.settings(HOST="192.168.1.21")
    router.save("problems", [FAILURES["firewall"][0]])
    before = router.hosts.read_bytes()
    router.forget_calls()
    assert router.run("--setup").returncode == 1
    assert f"192.168.1.21 {NAME}" in router.calls("post")[0]["hosts"]
    assert router.hosts.read_bytes() == before
    # And uploads say what to do, instead of going to the old host.
    router.forget_calls()
    res = router.run("--push-telemetry")
    assert res.returncode != 0 and "Run --setup again" in res.stderr
    assert not router.calls("post")


def test_hosts_line_with_several_names_is_never_changed(router: Router) -> None:
    router.hosts.write_text(f"{HOSTS}192.168.1.9 other {NAME}\n")
    before = router.snapshot()
    res = router.run("--setup")
    assert res.returncode == 1 and "together with other names" in res.stderr
    assert router.snapshot() == before and not router.calls()


def test_crontab_keeps_other_jobs(router: Router) -> None:
    others = f"0 3 * * * reboot\n# * * * * * sh {router.script} --push-logs"
    moved = "* * * * * sh /old/openwrt-shipper.sh --push-logs\n"
    router.crontab.write_text(moved + others)
    router.ok("--setup")
    job = f"* * * * * sh {router.script} --push-logs >/dev/null 2>&1 &\n"
    assert router.crontab.read_text() == f"{others}\n{job}"

    router.crontab.unlink()
    res = router.ok("--setup")
    assert router.crontab.read_text() == job
    assert "--push-all" in res.stdout  # Missing, so shown


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("* * * * * sh {} --push-logs >/dev/null 2>&1", " &"),
        ("* * * * * sh {} --push-logs >/dev/null 2>&1  ", None),
        ("*/5 * * * * nice sh {} --push-logs", " &"),  # Chosen by the user
        ("* * * * * sh {} --push-logs >/dev/null 2>&1 &", ""),
        ("* * * * * sh {} --push-logs >/dev/null 2>&1&", ""),
    ],
)
def test_job_runs_in_the_background(
    router: Router, before: str, after: str | None
) -> None:
    """crond skips every second run otherwise, see set_log_cron_job."""
    first, last = "0 3 * * * a &\n", "0 4 * * * b\n"
    job = before.format(router.script)
    # Twice, as if added by hand and by --setup.
    router.crontab.write_text(f"{first}{job}\n{last}{job}\n")
    router.ok("--setup")
    expected = job.rstrip() + " &" if after is None else job + after
    assert router.crontab.read_text() == f"{first}{expected}\n{last}"
    assert router.calls("cron")

    router.forget_calls()
    router.ok("--setup")
    assert router.crontab.read_text() == f"{first}{expected}\n{last}"
    assert not router.calls("cron")

    router.settings(mode="plain")
    router.crontab.write_text(f"{first}{job}\n{expected}\n{last}")
    router.ok("--setup")
    assert router.crontab.read_text() == f"{first}{last}"


@pytest.mark.parametrize(("chosen", "result"), [(None, "9"), ("5", "5")])
def test_cron_does_not_log_a_line_every_minute(
    router: Router, chosen: str | None, result: str
) -> None:
    if chosen:
        router.save("uci", {SYSTEM + "cronloglevel": chosen})
    router.ok("--setup")
    assert router.load("uci")[SYSTEM + "cronloglevel"] == result


def test_back_to_plain(router: Router) -> None:
    router.ok("--setup")
    router.settings(mode="plain")
    router.forget_calls()
    router.ok("--setup")
    assert router.load("uci").items() >= PLAIN_LOG.items()
    assert "--push-logs" not in router.crontab.read_text()
    assert "--push-all" in router.crontab.read_text()
    assert router.hosts.read_text() == HOSTS
    assert router.calls("cron")
    assert all(p["url"].startswith(f"http://{HOST}:8081/") for p in router.calls("post"))


@pytest.mark.parametrize("mode", ["encrypted", "plain"])
def test_setup_stops_runs_with_old_settings(router: Router, mode: str) -> None:
    router.settings(mode=mode)
    lines = [
        f"sh {router.script} --push-logs",
        f"/bin/sh {router.script} --push-logs ",  # Waiting for the lock of the first
        # Not runs, and one of them may be what started --setup.
        f"sh -c sh {router.script} --setup; sh {router.script} --push-logs",
        f"sh {router.script} --push-all",
        f"vi {router.script} --push-logs",
    ]
    processes = [subprocess.Popen(["sleep", "60"]) for _ in lines]
    router.save(
        "processes", {str(p.pid): line for p, line in zip(processes, lines, strict=True)}
    )
    # A process that ended but was not waited for would still be in /proc.
    reapers = [threading.Thread(target=p.wait, args=(70,)) for p in processes]
    for reaper in reapers:
        reaper.start()
    try:
        router.ok("--setup")
        for reaper in reapers[:2]:
            reaper.join(10)
        assert [p.poll() is not None for p in processes] == [True, True, False, False, False]
    finally:
        for process in processes:
            process.kill()
        for reaper in reapers:
            reaper.join()


# --- New installs, and routers that were set up before encrypted mode was the default ---


def _quick_start_commands() -> str:
    guide = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    guide = guide[guide.index("## Quick start") : guide.index("## What you get")]
    (commands,) = [
        block for block in re.findall(r"```sh\n(.*?)```", guide, re.S) if "--setup" in block
    ]
    return commands


def test_quick_start_leads_to_encrypted_mode(router: Router) -> None:
    """Runs the README's own commands. scripts/virtual-router does so on real OpenWrt."""
    router.crontab.unlink()
    (router.root / "root/.watchdog-env").unlink()
    router.save("log", {"first": 0, "count": 3, "limit": 4000})
    commands = _quick_start_commands().replace("<token from data/.ingest_token>", TOKEN)
    # Every path, so that nothing here can reach this computer's own files.
    commands = re.sub(r"/(etc|root)/", lambda m: f"{router.root}{m.group(0)}", commands)
    res = subprocess.run(
        ["sh", "-e", "-c", commands],
        env={"PATH": f"{router.bin}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert (router.root / "root/.watchdog-env").stat().st_mode & 0o777 == 0o600
    assert router.crontab.read_text() == (
        f"* * * * * sh {router.script} --push-logs >/dev/null 2>&1 &\n"
        f"*/2 * * * * sh {router.script} --push-all >/dev/null 2>&1\n"
    )
    assert not {k for k in router.load("uci") if "log_ip" in k}
    assert router.stored() == [0, 1, 2]

    router.ok("--push-all")
    assert all(p["url"].startswith(f"https://{NAME}:8443/") for p in router.calls("post"))


@pytest.mark.parametrize("command", ["--setup", "--push-all"])
def test_existing_router_is_not_switched_by_a_new_script(router: Router, command: str) -> None:
    """Even with the certificate already copied, only the user changes the mode."""
    assert router.certificate.exists()
    router.settings(mode=None)
    router.save("uci", PLAIN_LOG | {"dhcp.@dnsmasq[0].logqueries": "1"})
    settings = (router.root / "root/.watchdog-env").read_bytes()
    before = router.hosts.read_bytes(), router.crontab.read_bytes()
    res = router.ok(command)
    assert router.load("uci").items() >= PLAIN_LOG.items()
    assert (router.hosts.read_bytes(), router.crontab.read_bytes()) == before
    assert (router.root / "root/.watchdog-env").read_bytes() == settings
    posts = router.calls("post")
    assert posts and all(p["url"].startswith(f"http://{HOST}:8081/") for p in posts)
    if command == "--setup":
        assert "This router uses plain mode" in res.stdout
        assert "WATCHDOG_INGEST_MODE=plain" in res.stdout


# --- Without encrypted mode ---


@pytest.mark.parametrize("mode", [None, "", "plain"])
def test_plain_mode_is_unchanged(router: Router, mode: str | None) -> None:
    router.settings(mode=mode)
    crontab, hosts = router.crontab.read_text(), router.hosts.read_text()
    router.ok("--setup")
    router.ok("--push-all")
    changes = [c["change"] for c in router.calls("uci")]
    assert changes[:4] == [
        "dhcp.@dnsmasq[0].logqueries=1",
        f"{SYSTEM}log_ip={HOST}",
        f"{SYSTEM}log_port=5514",
        f"{SYSTEM}log_proto=udp",
    ]
    assert not [c for c in changes if "cronloglevel" in c or c.startswith("-")]
    assert (router.crontab.read_text(), router.hosts.read_text()) == (crontab, hosts)
    assert not router.run_dir.exists() and not router.calls("cron")
    assert str(router.certificate) not in router.sysupgrade.read_text()
    for post in router.calls("post"):
        assert post["url"].startswith(f"http://{HOST}:8081/api/ingest/")
        assert "--cacert" not in post["args"]


def test_own_tls_proxy_keeps_working(router: Router) -> None:
    router.settings(mode=None, INGEST_SCHEME="https", INGEST_PORT="9443")
    router.ok("--push-telemetry")
    assert router.calls("post")[0]["url"].startswith(f"https://{HOST}:9443/")


@pytest.mark.parametrize("mode", ["Encrypted", "encrypted\r", "tls", "encrypted plain"])
@pytest.mark.parametrize("command", ["--setup", "--push-all", "--push-logs"])
def test_unknown_mode_sends_nothing(router: Router, mode: str, command: str) -> None:
    router.settings(mode=mode)
    res = router.run(command)
    assert res.returncode == 1 and "must be plain or encrypted" in res.stderr
    assert not router.calls()


def test_push_logs_needs_encrypted_mode(router: Router) -> None:
    router.settings(mode=None)
    res = router.run("--push-logs")
    assert res.returncode == 1 and "needs WATCHDOG_INGEST_MODE=encrypted" in res.stderr
    assert not router.calls()


# --- Client options ---


def test_curl_trusts_only_the_certificate(router: Router) -> None:
    router.map_host()
    router.ok("--push-telemetry")
    (post,) = router.calls("post")
    args = post["args"]
    assert args[0] == "-q"  # Must be first to ignore ~/.curlrc
    assert args[args.index("--cacert") + 1] == str(router.certificate)
    capath = Path(args[args.index("--capath") + 1])
    assert capath.is_dir() and not list(capath.iterdir())
    assert args[args.index("--proto") + 1] == "=https"
    assert not {"-k", "--insecure", "-L", "--location"} & set(args)
    assert TOKEN not in " ".join(args)
    assert post["stdin"] == f'header = "Authorization: Bearer {TOKEN}"\n'


def test_uclient_fetch_trusts_only_the_certificate(router: Router) -> None:
    router.map_host()
    router.use_uclient_fetch()
    router.ok("--push-telemetry")
    (post,) = router.calls("post")
    assert post["client"] == "uclient-fetch"
    assert f"--ca-certificate={router.certificate}" in post["args"]
    assert "--no-check-certificate" not in post["args"]
    assert f"--header=Authorization: Bearer {TOKEN}" in post["args"]
    assert not router.calls("wget")


def test_openwrt_23_05_needs_curl(router: Router) -> None:
    router.use_uclient_fetch()
    router.save("help", "")
    before = router.snapshot()
    res = router.run("--setup")
    assert res.returncode == 1 and "opkg install curl" in res.stderr
    assert router.snapshot() == before and not router.calls()


@pytest.mark.parametrize("command", ["--push-all", "--push-telemetry", "--push-logs"])
@pytest.mark.parametrize("problem", ["certificate", "closed", "missing"])
def test_nothing_falls_back_to_plain(router: Router, command: str, problem: str) -> None:
    router.map_host()
    if problem == "missing":
        router.certificate.unlink()
    else:
        router.save("problems", [FAILURES[problem][0]] * 50)
    assert router.run(command).returncode != 0
    assert not router.calls("wget")
    posts = router.calls("post")
    assert bool(posts) == (problem != "missing")
    assert all(p["url"].startswith(f"https://{NAME}:8443/") for p in posts)


# --- Logs ---


@pytest.fixture
def pusher(router: Router) -> Router:
    router.map_host()
    return router


def _log(first: int, count: int, **values: Any) -> dict[str, Any]:
    return {"first": first, "count": count, "limit": 4000} | values


def test_idle_router_reads_little_and_uploads_nothing(pusher: Router) -> None:
    pusher.save("log", _log(0, 5000))
    pusher.save("last", {"424-777": 4999})
    pusher.ok("--push-logs")
    (sync,) = pusher.calls("post")
    assert sync["body"] == ""
    reads = [c["lines"] for c in pusher.calls("read")]
    assert set(reads) == {100}
    assert 10 <= len(reads) <= 12
    elapsed = float(pusher.uptime.read_text().split()[0]) - 1000
    assert 50 <= elapsed < 60


def test_first_run_sends_everything_in_ordered_parts(pusher: Router) -> None:
    pusher.save("log", _log(7, 2500))
    pusher.ok("--push-logs")
    assert pusher.stored() == list(range(7, 2507))
    posts = pusher.calls("post")
    assert [len(p["ids"]) for p in posts] == [0, 1000, 1000, 500]
    for post in posts:
        assert f"boot={BOOT}&logd=424-777&now=" in post["url"]
        assert post["url"].endswith(f"&uptime={post['uptime']}")
        now = int(re.search(r"now=(\d+)", post["url"])[1])  # type: ignore[index]
        assert abs(now - time.time()) < 60
        # What is sent is exactly what ubus printed.
        if post["ids"]:
            assert post["body"].count("\n") == 7 * len(post["ids"])


def test_new_entries_are_read_with_as_few_lines_as_possible(pusher: Router) -> None:
    pusher.save("last", {"424-777": 999})
    pusher.save("log", _log(0, 1020))
    pusher.save("steps", [{"log": _log(0, 1500)}, {"log": _log(0, 9000)}])
    pusher.ok("--push-logs")
    assert [c["lines"] for c in pusher.calls("read")][:5] == [100, 100, 700, 100, 4000]
    # 7,500 new at once is more than one read can return. Watchdog records that gap.
    assert pusher.stored() == [*range(1000, 1500), *range(5000, 9000)]


def test_numbers_wrap(pusher: Router) -> None:
    first = 2**31 - 700
    pusher.save("last", {"424-777": 2**31 - 301})
    pusher.save("log", _log(first, 1500))
    pusher.save("steps", [{"log": _log(first, 1600)}])
    pusher.ok("--push-logs")
    assert pusher.stored() == [*range(2**31 - 300, 2**31), *range(-(2**31), -(2**31) + 900)]


def test_logd_restart_starts_over(pusher: Router) -> None:
    pusher.save("log", _log(0, 50))
    pusher.save("steps", [{"logd": "431", "log": _log(0, 20)}])
    pusher.ok("--push-logs")
    assert pusher.load("stored") == [
        *(["424-777", i] for i in range(50)),
        *(["431-999", i] for i in range(20)),
    ]


def test_first_entry_after_an_empty_log_is_sent(pusher: Router) -> None:
    """The entry that logd returns for an empty log must not take the number of a real one."""
    pusher.save("log", _log(0, 0))
    pusher.save("steps", [{}, {"log": _log(0, 1)}, {"log": _log(0, 3)}])
    pusher.ok("--push-logs")
    posts = pusher.calls("post")
    assert [p["ids"] for p in posts] == [[], [0], [1, 2]]
    assert "line 0" in posts[1]["body"]


def test_entries_are_not_sent_under_the_old_logd(pusher: Router) -> None:
    """logd restarts between looking it up and reading the log."""
    pusher.save("log", _log(0, 20))
    pusher.stub(
        "ubus",
        UBUS + f"""
old = Path({str(pusher.root / "proc")!r}) / "424/stat"
if old.exists():
    old.unlink()
    new = Path({str(pusher.root / "proc")!r}) / "431"
    new.mkdir()
    (new / "stat").write_text("431 (logd) S " + "0 " * 18 + "999 0 0\\n")
    save("logd", "431")
""",
    )
    pusher.ok("--push-logs")
    assert pusher.load("stored") == [["431-999", i] for i in range(20)]


@pytest.mark.parametrize("stored", [False, True], ids=["refused", "reply-lost"])
def test_failed_part_is_sent_again(pusher: Router, stored: bool) -> None:
    pusher.save("log", _log(0, 2500))
    problem = _http(503) if not stored else _curl(28, "Operation timed out", stored=True)
    pusher.save("problems", [None, None, problem])  # Sync, first part, second part
    res = pusher.ok("--push-logs")
    assert "ERROR" in res.stderr
    assert pusher.stored() == list(range(2500))
    sizes = [len(p["ids"]) for p in pusher.calls("post")]
    assert sizes == ([0, 1000, 1000, 0, 500] if stored else [0, 1000, 1000, 0, 1000, 500])


def test_host_off_costs_one_small_request_per_poll(pusher: Router) -> None:
    pusher.save("log", _log(0, 4000))
    pusher.save("problems", [FAILURES["closed"][0]] * 50)
    res = pusher.run("--push-logs")
    assert res.returncode == 1
    assert not pusher.calls("read")
    assert all(p["body"] == "" for p in pusher.calls("post"))
    assert not list(pusher.run_dir.glob("logs.[rp]*"))


def test_long_lines_are_read_in_smaller_numbers(pusher: Router) -> None:
    pusher.save("log", _log(0, 4000, limit=2200))
    pusher.ok("--push-logs")
    assert [c["lines"] for c in pusher.calls("read")][:4] == [4000, 3000, 2000, 100]
    assert pusher.stored() == list(range(2000, 4000))


def test_unknown_last_id_sends_all(pusher: Router) -> None:
    pusher.save("last", {"424-777": 9000})
    pusher.save("log", _log(0, 300))
    pusher.ok("--push-logs")
    assert pusher.stored() == list(range(300))  # Once, not at every poll


@pytest.mark.parametrize(
    "log", [_log(0, 0), _log(0, 0, limit=0), _log(0, 90, cut=True)],
    ids=["empty", "unreadable", "cut-off"],
)
def test_nothing_is_sent_without_a_complete_log(pusher: Router, log: Any) -> None:
    pusher.save("log", log)
    res = pusher.run("--push-logs")
    assert (res.returncode == 0) == (log["limit"] > 0 and not log.get("cut"))
    assert pusher.stored() == []


@pytest.mark.parametrize("reply", ["<html>login</html>", '{"last_id":"x"}', '{"last_id":}'])
def test_unexpected_reply_is_a_failure(pusher: Router, reply: str) -> None:
    pusher.save("log", _log(0, 10))
    pusher.save("reply", reply)
    res = pusher.run("--push-logs")
    assert res.returncode == 1 and "unexpected reply" in res.stderr
    assert not pusher.calls("read")


def _elapsed(router: Router) -> float:
    return float(router.uptime.read_text().split()[0]) - 1000


def test_second_run_waits_and_then_gives_up(pusher: Router) -> None:
    pusher.run_dir.mkdir()
    lock = pusher.run_dir / "logs.lock"
    lock.mkdir()  # Held by another --push-logs
    pusher.ok("--push-logs")
    assert not pusher.calls()
    assert 15 <= _elapsed(pusher) <= 25  # Well before the next run starts
    assert lock.is_dir()


def test_second_run_takes_over_and_ends_on_time(pusher: Router) -> None:
    pusher.run_dir.mkdir()
    lock = pusher.run_dir / "logs.lock"
    lock.mkdir()
    pusher.save("steps", [{}] * 9 + [{"unlock": str(lock)}])
    pusher.save("log", _log(0, 5))
    pusher.ok("--push-logs")
    assert pusher.calls("post")[0]["uptime"] == "1010.00"
    assert pusher.stored() == list(range(5))
    assert 50 <= _elapsed(pusher) < 60  # From its start, so waiting does not add up


def test_locks_are_separate(pusher: Router) -> None:
    pusher.run_dir.mkdir()
    (pusher.run_dir / "logs.lock").mkdir()
    pusher.ok("--push-telemetry")
    assert len(pusher.calls("post")) == 1
    (pusher.run_dir / "logs.lock").rmdir()
    other = pusher.root / "tmp/watchdog-shipper.lock"
    other.mkdir()  # Held by --push-all
    pusher.save("log", _log(0, 5))
    pusher.ok("--push-logs")
    assert pusher.stored() == list(range(5))
    # A second --push-all still ends at once.
    pusher.uptime.write_text("1000.00 1.00\n")
    pusher.forget_calls()
    pusher.ok("--push-all")
    assert _elapsed(pusher) == 0 and not pusher.calls()


def test_stopped_run_cleans_up_and_files_are_private(pusher: Router) -> None:
    pusher.save("log", _log(0, 10))
    pusher.stub(
        "sleep",
        f"""
import signal, stat
files = {{p.name: stat.S_IMODE(p.stat().st_mode) for p in Path({str(pusher.run_dir)!r}).iterdir()}}
files["."] = stat.S_IMODE(Path({str(pusher.run_dir)!r}).stat().st_mode)
save("files", files)
os.kill(os.getppid(), signal.SIGTERM)
""",
    )
    assert pusher.run("--push-logs").returncode == 143
    files = pusher.load("files")
    assert files.pop(".") == files.pop("no-ca") == 0o700
    assert set(files) == {"logs.lock", "logs.raw", "logs.part"}
    assert set(files.values()) == {0o600}
    # The empty lock file stays. Deleting it would let two later runs hold a lock.
    assert {p.name for p in pusher.run_dir.iterdir()} == {"no-ca", "logs.lock"}


def test_usage_names_no_private_host(router: Router) -> None:
    res = router.run()
    assert res.returncode == 1
    assert "thinkpad" not in SHIPPER_SCRIPT.read_text().lower()
    assert "<host-ip>" in res.stdout and "--push-logs" in res.stdout
