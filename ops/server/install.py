#!/usr/bin/python3 -I
"""Install jt-oz-bridge, or upgrade it, from one release bundle in one command.

Run as root inside the unpacked bundle (``jt-oz-bridge-<version>.tar.gz`` from a release):

    sudo ./install.py              # first install, or upgrade the installed bridge
    sudo ./install.py --plan       # say what it would do, change nothing
    sudo ./install.py stage        # only install the release beside the running one
    sudo /opt/jt-oz-bridge/install.py rollback   # back to the release before the last upgrade
    sudo /opt/jt-oz-bridge/install.py zulip      # connect Zulip; asks for what it needs
    ./install.py download          # on a connected machine: add what an offline host needs
    ./install.py bundle --wheel W --sbom S --requirements R --source . --out dist

A first install creates the service user, directories, a release venv with hash-locked
dependencies, a short configuration (every integration still off; ``config.example.toml``
lists every other setting), the encryption key and the database, then starts the service,
waits for ``/readyz`` and, at a terminal, offers to connect Zulip straight away. An upgrade installs the new
release beside the running one, waits for unfinished Zulip output, stops the bridge, takes
a backup, migrates, switches the systemd drop-ins and watches the service; if anything fails
before the database schema changes, it switches back to the previous release by itself.

``zulip`` asks for the server, the bot and the channel unless ``--url``, ``--bot-email``
and ``--channel`` name them, checks the bot and its private channel with GET requests only,
stores the bot's API key without showing it, and fills in ``[[zulip_realms]]`` with the
channel's ID and the user IDs of the people in it, after the installed release validated
the result.

It never installs, starts, stops or restarts OpenCode, never opens OpenCode's database and,
apart from ``zulip``, never edits an existing configuration or unit file: it only reports a
unit that differs from the bundle's. Only the Python standard library is used; any Python
3.8 or newer runs it.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import platform
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import tomllib
except ImportError:  # Python < 3.11 only reads the database location without it.
    tomllib = None  # type: ignore[assignment]

SERVICE_USER = "jtoz"
MAIN = "jt-oz-bridge.service"
OBSERVER = "jt-oz-observer.service"
RELEASE_DROPIN = "50-release.conf"
RELEASE_PATH = re.compile(r"/releases/([0-9a-f]{64})/")
WHEEL_NAME = re.compile(r"jt_oz_bridge-(\d+\.\d+\.\d+(?:[a-z]+\d+)?)-py3-none-any\.whl")
# What a first install writes; every setting it leaves out keeps its default.
CONFIG_TEMPLATE = """\
# jt-oz-bridge configuration, written by install.py.
# Only what differs from the defaults is here. config.example.toml in the release bundle
# lists every setting with its default; add a line here only to change one.
# `sudo /opt/jt-oz-bridge/install.py zulip` fills in the Zulip part.

[security]
secret_key_ref = "file:{key}"
"""
DEFAULT_CHANNEL = "jt-oz-bridge"
# Output still owed to Zulip blocks an upgrade; OpenCode work in progress does not, because
# the bridge catches up with it after the restart.
UNFINISHED_OUTPUT = "SELECT count(*) FROM deliveries WHERE state IN ('pending', 'sending')"
OPEN_WORK = (
    "SELECT count(*) FROM actions WHERE state IN ('queued', 'dispatching', 'admitted', 'running')"
)
# Journal lines that fail the watch after an upgrade.
FAILURE_MARKERS = (
    "root_watch_lost",
    "creation_restore_deferred",
    "runtime_component_failed",
    "Traceback",
)
# Bundle contents besides the wheel, its SBOM and requirements.txt.
OPS_PATTERNS = ("*.service", "*.socket", "*.timer", "*.py", "*.sh")
PYTHON_MINOR = (3, 13)
READY_SECONDS = 90
# A first start waits up to two minutes for OpenCode to listen (the unit's ExecStartPre).
FIRST_READY_SECONDS = 180
SETTLE_SECONDS = 30
WATCH_SECONDS = 90
IDLE_SECONDS = 300
EXIT_OK, EXIT_FAILED, EXIT_ROLLED_BACK, EXIT_NEEDS_RESTORE = 0, 1, 2, 3


class Stop(Exception):
    """A step failed; the message says what to do and never contains a secret."""


@dataclass
class Layout:
    """Every host path the installer touches; tests move them under a temporary root."""

    prefix: Path = Path("/opt/jt-oz-bridge")
    etc: Path = Path("/etc/jt-oz-bridge")
    state: Path = Path("/var/lib/jt-oz-bridge")
    backups: Path = Path("/var/backups/jt-oz-bridge")
    units: Path = Path("/etc/systemd/system")
    cli: Path = Path("/usr/local/bin/jt-oz-bridge")
    readyz: str = "http://127.0.0.1:8765/readyz"

    @property
    def releases(self) -> Path:
        return self.prefix / "releases"

    @property
    def config(self) -> Path:
        return self.etc / "config.toml"

    @property
    def secrets(self) -> Path:
        return self.etc / "secrets"

    @property
    def history(self) -> Path:
        return self.prefix / "install-history.jsonl"

    def dropins(self, unit: str) -> Path:
        return self.units / f"{unit}.d"


class Host:
    """The commands and clock the installer uses; a test replaces it with a recording fake."""

    def run(
        self, command: list[str], *, check: bool = True, env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            command,
            text=True,
            capture_output=True,
            env={**os.environ, **(env or {})},
            check=False,
        )
        if check and result.returncode:
            # The tail of stderr names the failing step; commands here never print secrets.
            tail = (result.stderr or result.stdout).strip()[-600:]
            raise Stop(f"{' '.join(command[:4])} failed ({result.returncode}): {tail}")
        return result

    def ready(self, url: str) -> bool:
        try:
            with urllib.request.urlopen(url, timeout=3) as response:  # noqa: S310 - loopback
                return bool(json.loads(response.read(4096)).get("ready"))
        except (OSError, ValueError):
            return False

    def chown(self, path: Path, user: str, group: str) -> None:
        shutil.chown(path, user, group)

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)

    def now(self) -> float:
        return time.time()

    def is_root(self) -> bool:
        return os.geteuid() == 0

    def zulip_get(self, url: str, auth: str | None) -> dict[str, Any]:
        """One GET to the Zulip API; the error names the status and Zulip's code, no body."""
        request = urllib.request.Request(url, headers={"Authorization": auth} if auth else {})
        try:
            with urllib.request.urlopen(request, timeout=20) as response:  # noqa: S310 - https
                return json.loads(response.read(1 << 22))
        except urllib.error.HTTPError as error:
            try:
                code = json.loads(error.read(4096)).get("code", "")
            except ValueError:
                code = ""
            raise Stop(f"Zulip answered {error.code} {code} for {url.split('/api/')[-1]}") from None
        except (OSError, ValueError) as error:
            raise Stop(f"Zulip could not be reached: {type(error).__name__}") from None

    def ask_secret(self, prompt: str) -> str:
        return getpass.getpass(prompt)

    def ask(self, prompt: str) -> str:
        return input(prompt)

    def interactive(self) -> bool:
        return sys.stdin.isatty() and sys.stdout.isatty()


def say(text: str) -> None:
    print(text, flush=True)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


@dataclass
class Bundle:
    root: Path
    wheel: Path
    version: str
    sha: str
    sbom: Path
    requirements: Path
    wheels: Path | None
    python_archive: Path | None
    uv: Path | None

    @property
    def offline(self) -> bool:
        return self.wheels is not None


def read_bundle(root: Path) -> Bundle:
    """Check SHA256SUMS over the whole bundle, then name its parts."""
    sums = root / "SHA256SUMS"
    if not sums.is_file():
        raise Stop(f"{sums} is missing: run this inside an unpacked release bundle")
    listed: dict[str, str] = {}
    for line in sums.read_text().splitlines():
        if line.strip():
            digest, name = line.split(maxsplit=1)
            listed[name.lstrip("*").removeprefix("./")] = digest
    for name, digest in sorted(listed.items()):
        path = root / name
        if not path.is_file() or sha256(path) != digest:
            raise Stop(f"{name} does not match SHA256SUMS: fetch the bundle again")
    wheels = [name for name in listed if WHEEL_NAME.fullmatch(name)]
    if len(wheels) != 1:
        raise Stop("the bundle must hold exactly one jt_oz_bridge wheel")
    match = WHEEL_NAME.fullmatch(wheels[0])
    assert match
    version = match.group(1)
    for needed in ("requirements.txt", f"jt-oz-bridge-{version}.sbom.cdx.json", "install.py"):
        if needed not in listed:
            raise Stop(f"{needed} is missing from the bundle or from SHA256SUMS")
    unlisted = [
        path.relative_to(root).as_posix()
        for path in sorted(root.rglob("*"))
        if path.is_file()
        and path.name != "SHA256SUMS"
        and path.relative_to(root).as_posix() not in listed
    ]
    if unlisted:
        raise Stop(f"files not covered by SHA256SUMS: {', '.join(unlisted[:5])}")
    archives = sorted(name for name in listed if re.fullmatch(r"cpython-3\.13[^/]*\.tar\.gz", name))
    return Bundle(
        root=root,
        wheel=root / wheels[0],
        version=version,
        sha=listed[wheels[0]],
        sbom=root / f"jt-oz-bridge-{version}.sbom.cdx.json",
        requirements=root / "requirements.txt",
        wheels=root / "wheels" if any(name.startswith("wheels/") for name in listed) else None,
        python_archive=root / archives[-1] if archives else None,
        uv=root / "uv" if "uv" in listed else None,
    )


@dataclass
class Installed:
    """The release the systemd drop-ins select now, if any."""

    sha: str | None = None
    dropins: dict[str, Path] = field(default_factory=dict)

    @property
    def present(self) -> bool:
        return self.sha is not None


def installed(layout: Layout) -> Installed:
    found = Installed()
    for unit in (MAIN, OBSERVER):
        directory = layout.dropins(unit)
        matches = []
        for conf in sorted(directory.glob("*.conf")) if directory.is_dir() else []:
            text = conf.read_text()
            shas = set(RELEASE_PATH.findall(text))
            if shas and "ExecStart=" in text:
                matches.append((conf, shas))
        if not matches:
            continue
        if len(matches) > 1 or len(matches[0][1]) > 1:
            raise Stop(f"{directory} selects more than one release: fix it by hand first")
        conf, shas = matches[0]
        sha = next(iter(shas))
        if found.sha not in (None, sha):
            raise Stop(f"{MAIN} and {OBSERVER} select different releases: fix them first")
        found.sha = sha
        found.dropins[unit] = conf
    if found.sha is None and (layout.dropins(MAIN) / RELEASE_DROPIN).exists():
        raise Stop(f"{layout.dropins(MAIN) / RELEASE_DROPIN} names no release")
    return found


class Installer:
    def __init__(self, layout: Layout, host: Host, *, plan: bool = False) -> None:
        self.layout = layout
        self.host = host
        self.plan = plan
        self.python: Path | None = None
        self.uv: Path | None = None

    # -- small helpers -------------------------------------------------------------------

    def step(self, text: str) -> bool:
        """Announce a step; in plan mode only announce it."""
        say(("would " if self.plan else "== ") + text)
        return not self.plan

    def as_service(
        self, release: Path, *args: str, check: bool = True, config: Path | None = None
    ) -> str:
        command = [
            "runuser",
            "-u",
            SERVICE_USER,
            "--",
            "env",
            "PYTHONDONTWRITEBYTECODE=1",
            str(release / "venv/bin/jt-oz-bridge"),
            "--config",
            str(config or self.layout.config),
            *args,
        ]
        return self.host.run(command, check=check).stdout

    def systemctl(self, *args: str, check: bool = True) -> str:
        return self.host.run(["systemctl", *args], check=check).stdout

    def show(self, unit: str, prop: str) -> str:
        return self.systemctl("show", unit, "-p", prop, "--value", check=False).strip()

    def unit_present(self, unit: str) -> bool:
        return self.show(unit, "LoadState") == "loaded"

    def wait_ready(self, seconds: int = READY_SECONDS) -> bool:
        deadline = self.host.now() + seconds
        while self.host.now() < deadline:
            if self.host.ready(self.layout.readyz):
                return True
            self.host.sleep(2)
        return False

    def record(self, entry: dict[str, object]) -> None:
        with self.layout.history.open("a") as handle:
            handle.write(json.dumps({"time": int(self.host.now()), **entry}, sort_keys=True) + "\n")

    # -- Python, uv and the release venv ---------------------------------------------------

    def python_version(self, python: Path) -> tuple[int, int] | None:
        result = self.host.run(
            [str(python), "-I", "-c", "import sys; print(*sys.version_info[:2])"], check=False
        )
        try:
            major, minor = result.stdout.split()
            return int(major), int(minor)
        except ValueError:
            return None

    def usable_python(self, python: Path) -> bool:
        resolved = python.resolve()
        if resolved.parts[1:2] in (("root",), ("home",)):
            # The unit sets ProtectHome=true, so the service could not run it.
            return False
        return python.is_file() and self.python_version(python) == PYTHON_MINOR

    def find_python(self, bundle: Bundle, given: Path | None, current: Path | None) -> Path:
        shared = self.layout.prefix / "python"
        candidates = [given] if given else []
        if current:
            candidates.append(current)
        candidates += [Path("/usr/bin/python3.13"), Path("/usr/local/bin/python3.13")]
        candidates += sorted(shared.glob("cpython-3.13*/bin/python3.13"))
        for candidate in candidates:
            if candidate and self.usable_python(candidate):
                return candidate
        if given:
            raise Stop(f"{given} is not a CPython 3.13 outside /root and /home")
        if bundle.python_archive and self.step(
            f"unpack {bundle.python_archive.name} into {shared}"
        ):
            shared.mkdir(mode=0o755, parents=True, exist_ok=True)
            with tarfile.open(bundle.python_archive) as archive:
                # The archive is covered by SHA256SUMS; the filter also refuses links out of it.
                if hasattr(tarfile, "data_filter"):
                    archive.extractall(shared, filter="tar")
                else:
                    archive.extractall(shared)
            self.host.run(["chmod", "-R", "go+rX", str(shared)])
        elif self.uv and not bundle.offline and self.step(f"install CPython 3.13 into {shared}"):
            self.host.run([str(self.uv), "python", "install", "3.13", "--install-dir", str(shared)])
            self.host.run(["chmod", "-R", "go+rX", str(shared)])
        elif self.plan:
            return shared / "cpython-3.13/bin/python3.13"
        for candidate in sorted(shared.glob("cpython-3.13*/bin/python3.13")):
            if self.usable_python(candidate):
                return candidate
        raise Stop(
            "no CPython 3.13 found: install python3.13, pass --python, or run "
            "`./install.py download --with-python` on a connected machine"
        )

    def find_uv(self, bundle: Bundle, given: Path | None) -> Path | None:
        on_path = shutil.which("uv")
        for candidate in (given, bundle.uv, Path(on_path) if on_path else None):
            if candidate and candidate.is_file() and os.access(candidate, os.X_OK):
                return candidate
        if given:
            raise Stop(f"{given} is not an executable uv")
        return None  # python -m venv and pip do the same job, more slowly.

    def build_release(self, bundle: Bundle) -> Path:
        release = self.layout.releases / bundle.sha
        if release.exists():
            if (release / "venv/bin/jt-oz-bridge").is_file() and (
                release / bundle.wheel.name
            ).is_file():
                say(f"release {bundle.sha[:12]} is already installed in {release}")
                self.verify_sbom(bundle, release)
                return release
            raise Stop(f"{release} exists but is incomplete: remove it and run again")
        if not self.step(f"install release {bundle.version} into {release}"):
            return release
        python = self.python
        assert python
        release.mkdir(mode=0o755, parents=True)
        for part in (bundle.wheel, bundle.requirements, bundle.sbom, bundle.root / "SHA256SUMS"):
            shutil.copy2(part, release / part.name)
        venv, venv_python = release / "venv", str(release / "venv/bin/python")
        env = {"UV_LINK_MODE": "copy", "PYTHONDONTWRITEBYTECODE": "1"}
        offline = (
            ["--offline", "--no-index", "--find-links", str(bundle.wheels)]
            if bundle.offline
            else []
        )
        if self.uv:
            uv = str(self.uv)
            self.host.run(
                [uv, "venv", "-q", *offline[:1], "--python", str(python), str(venv)], env=env
            )
            self.host.run(
                [
                    uv,
                    "pip",
                    "install",
                    "-q",
                    *offline,
                    "--python",
                    venv_python,
                    "--require-hashes",
                    "-r",
                    str(release / "requirements.txt"),
                ],
                env=env,
            )
            self.host.run(
                [
                    uv,
                    "pip",
                    "install",
                    "-q",
                    *offline[:2],
                    "--python",
                    venv_python,
                    "--no-deps",
                    str(release / bundle.wheel.name),
                ],
                env=env,
            )
        else:
            pip_offline = (
                ["--no-index", "--find-links", str(bundle.wheels)] if bundle.offline else []
            )
            self.host.run([str(python), "-m", "venv", str(venv)], env=env)
            pip = [str(venv / "bin/pip"), "install", "-q", "--disable-pip-version-check"]
            self.host.run(
                [*pip, *pip_offline, "--require-hashes", "-r", str(release / "requirements.txt")],
                env=env,
            )
            self.host.run(
                [*pip, *pip_offline[:1], "--no-deps", str(release / bundle.wheel.name)], env=env
            )
        self.host.run(["chown", "-R", f"root:{SERVICE_USER}", str(release)])
        self.host.run(["chmod", "-R", "go+rX", str(release)])
        self.verify_sbom(bundle, release)
        return release

    def verify_sbom(self, bundle: Bundle, release: Path) -> None:
        """The SBOM must name this wheel and exactly the third-party packages in the venv."""
        if self.plan and not (release / "venv/bin/python").exists():
            return
        bom = json.loads((release / bundle.sbom.name).read_text())
        if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != "1.5":
            raise Stop("the SBOM is not CycloneDX 1.5")
        if bom["metadata"]["component"]["hashes"] != [{"alg": "SHA-256", "content": bundle.sha}]:
            raise Stop("the SBOM names a different wheel")
        listing = self.host.run(
            [
                str(release / "venv/bin/python"),
                "-I",
                "-c",
                "import importlib.metadata as m, json; "
                "print(json.dumps(sorted({(d.metadata['Name'], d.version) for d in m.distributions()})))",
            ]
        ).stdout
        norm = lambda name: re.sub(r"[-_.]+", "-", name).lower()  # noqa: E731
        venv = {(norm(name), version) for name, version in json.loads(listing)}
        venv -= {
            (norm(name), version) for name, version in venv if norm(name) in {"jt-oz-bridge", "pip"}
        }
        listed = {(norm(c["name"]), c["version"]) for c in bom["components"]}
        if venv != listed:
            raise Stop(
                f"the SBOM does not match the venv: only listed {sorted(listed - venv)[:3]}, "
                f"only installed {sorted(venv - listed)[:3]}"
            )
        say(f"SBOM matches: {len(listed)} components and the wheel hash")

    def link_cli(self, release: Path) -> None:
        if self.step(f"point {self.layout.cli} at this release"):
            self.layout.cli.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.layout.cli.with_name(self.layout.cli.name + ".new")
            temporary.unlink(missing_ok=True)
            temporary.symlink_to(release / "venv/bin/jt-oz-bridge")
            temporary.replace(self.layout.cli)

    def copy_self(self) -> None:
        """Keep this installer on the host so `rollback` works without the bundle."""
        target = self.layout.prefix / "install.py"
        if not self.plan and Path(__file__).resolve() != target.resolve():
            shutil.copy2(__file__, target)
            target.chmod(0o755)

    def report_units(self, bundle: Bundle) -> None:
        for unit in (MAIN, OBSERVER):
            shipped, present = bundle.root / "ops" / unit, self.layout.units / unit
            if (
                shipped.is_file()
                and present.is_file()
                and shipped.read_bytes() != present.read_bytes()
            ):
                say(f"note: {present} differs from this release's ops/{unit}; review it with diff")

    # -- database ----------------------------------------------------------------------------

    def sqlite_database(self) -> Path | None:
        """The SQLite file the bridge opens, found the way the bridge finds it; None otherwise."""
        text = self.layout.config.read_text() if self.layout.config.is_file() else ""
        prefix = "sqlite+aiosqlite:///"
        if tomllib is None:
            found = re.search(r'^url = "([^"]*)"', text, re.M)
            url = found.group(1) if found else ""
            return Path(url[len(prefix) :]) if url.startswith(prefix) else None
        parsed = tomllib.loads(text)
        database = parsed.get("database", {})
        if database.get("url_ref"):
            return None
        url = database.get("url") or ""
        if not url:
            # With neither url nor url_ref the bridge keeps bridge.db in [app] state_dir.
            return (
                Path(parsed.get("app", {}).get("state_dir") or "/var/lib/jt-oz-bridge")
                / "bridge.db"
            )
        return Path(url[len(prefix) :]) if url.startswith(prefix) else None

    def unfinished(self) -> tuple[int, int] | None:
        """(output still owed to Zulip, open OpenCode work) read-only, or None if unknown."""
        database = self.sqlite_database()
        if database is None or not database.is_file():
            return None
        connection = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
        try:
            return connection.execute(UNFINISHED_OUTPUT).fetchone()[0], connection.execute(
                OPEN_WORK
            ).fetchone()[0]
        except sqlite3.OperationalError:
            return None
        finally:
            connection.close()

    def wait_idle(self, seconds: int) -> None:
        deadline = self.host.now() + seconds
        while True:
            counts = self.unfinished()
            if counts is None:
                say("note: no SQLite database to read, so unfinished output is not checked")
                return
            output, work = counts
            if not output:
                if work:
                    say(
                        f"{work} OpenCode task(s) still running: the bridge catches up after the switch"
                    )
                return
            if self.host.now() >= deadline:
                raise Stop(
                    f"{output} message(s) are still being sent to Zulip: nothing was changed, "
                    "run again later or pass --wait-minutes"
                )
            self.host.sleep(10)

    def schema(self, release: Path) -> str:
        return self.host.run(
            [
                str(release / "venv/bin/python"),
                "-I",
                "-c",
                "from jt_oz_bridge.storage.database import CURRENT_REVISION; print(CURRENT_REVISION)",
            ]
        ).stdout.strip()

    # -- first install ------------------------------------------------------------------------

    def first_install(self, bundle: Bundle) -> int:
        layout = self.layout
        if self.step(f"create the {SERVICE_USER} user and the directories"):
            exists = self.host.run(["id", "-u", SERVICE_USER], check=False).returncode == 0
            if not exists:
                self.host.run(
                    [
                        "useradd",
                        "--system",
                        "--user-group",
                        "--home-dir",
                        str(layout.state),
                        "--no-create-home",
                        "--shell",
                        "/usr/sbin/nologin",
                        SERVICE_USER,
                    ]
                )
            for path, mode, owner in (
                (layout.prefix, 0o755, ("root", "root")),
                (layout.releases, 0o755, ("root", "root")),
                (layout.etc, 0o750, ("root", SERVICE_USER)),
                (layout.secrets, 0o700, (SERVICE_USER, SERVICE_USER)),
                (layout.state, 0o700, (SERVICE_USER, SERVICE_USER)),
            ):
                path.mkdir(mode=mode, parents=True, exist_ok=True)
                path.chmod(mode)
                self.host.chown(path, *owner)
        release = self.build_release(bundle)
        key = layout.secrets / "master.key"
        if layout.config.exists():
            say(f"keeping the existing {layout.config}")
        elif self.step(f"write a short {layout.config}, every integration off"):
            layout.config.write_text(CONFIG_TEMPLATE.format(key=key))
            layout.config.chmod(0o640)
            self.host.chown(layout.config, "root", SERVICE_USER)
        if self.step("validate the configuration"):
            self.as_service(release, "validate")
        if key.exists():
            say(f"keeping the existing {key}")
        elif self.step(f"create the encryption key {key}"):
            self.as_service(release, "generate-key", "--secret-output", str(key))
        if self.step("create the database"):
            self.as_service(release, "migrate")
        self.install_main_unit(bundle, release)
        self.link_cli(release)
        self.copy_self()
        if self.step(f"enable and start {MAIN}"):
            self.systemctl("daemon-reload")
            self.systemctl("enable", "--now", MAIN)
            if not self.wait_ready(FIRST_READY_SECONDS):
                raise Stop(f"{MAIN} is not ready: read `journalctl -u {MAIN} -n 50`")
            self.record({"action": "install", "new": bundle.sha, "version": bundle.version})
        say("")
        say(f"jt-oz-bridge {bundle.version} is installed and running (every integration is off).")
        say(f"BACK UP {key} NOW, apart from the backups: no backup can be read without it.")
        if self.plan or not self.host.interactive():
            say("Next: connect Zulip with `sudo /opt/jt-oz-bridge/install.py zulip`.")
            return EXIT_OK
        say("")
        if self.host.ask("Connect Zulip now? [Y/n] ").strip().lower() in ("n", "no"):
            say("Later: `sudo /opt/jt-oz-bridge/install.py zulip`.")
            return EXIT_OK
        try:
            self.connect_zulip(None, None, [], None)
        except Stop as stop:
            say(f"Zulip is not connected yet: {stop}")
            say("Fix that, then run `sudo /opt/jt-oz-bridge/install.py zulip` again.")
        return EXIT_OK

    def install_main_unit(self, bundle: Bundle, release: Path) -> None:
        present = self.layout.units / MAIN
        if not present.exists() and self.step(f"install {present}"):
            present.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            shutil.copy2(bundle.root / "ops" / MAIN, present)
            present.chmod(0o644)
        dropin = self.layout.dropins(MAIN) / RELEASE_DROPIN
        if self.step(f"select the release in {dropin}"):
            dropin.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            dropin.write_text(self.dropin_text(release, "serve"))
            dropin.chmod(0o644)

    def dropin_text(self, release: Path, *args: str) -> str:
        return (
            "[Service]\nExecStart=\n"
            f"ExecStart={release}/venv/bin/jt-oz-bridge --config {self.layout.config} {' '.join(args)}\n"
        )

    # -- upgrade -------------------------------------------------------------------------------

    def stage(self, bundle: Bundle) -> int:
        """Install and check the release without switching to it; a later run switches."""
        release = self.build_release(bundle)
        if self.layout.config.is_file() and self.step("validate the configuration with it"):
            self.as_service(release, "validate")
        self.report_units(bundle)
        say(f"release {bundle.version} is ready in {release}; it is not in use yet")
        return EXIT_OK

    def upgrade(self, bundle: Bundle, current: Installed, wait_minutes: int) -> int:
        old = self.layout.releases / str(current.sha)
        if current.sha == bundle.sha:
            say(f"release {bundle.version} ({bundle.sha[:12]}) is already the one in use")
            return EXIT_OK
        if not (old / "venv/bin/jt-oz-bridge").is_file():
            raise Stop(f"the release in use, {old}, is not complete: fix that first")
        say(f"upgrade {current.sha[:12]} -> {bundle.version} ({bundle.sha[:12]})")
        backups = self.layout.backups
        while not backups.exists():
            backups = backups.parent
        free = shutil.disk_usage(backups).free
        state = sum(path.stat().st_size for path in self.layout.state.rglob("*") if path.is_file())
        if free < 2 * state + (1 << 30):
            raise Stop(f"not enough free disk for a backup ({free >> 20} MiB free)")
        release = self.build_release(bundle)
        if self.step("validate the configuration with the new release"):
            self.as_service(release, "validate")
        self.report_units(bundle)
        schema_before = self.schema(old)
        staged = (release / "venv/bin/python").is_file()
        schema_after = self.schema(release) if staged else "?"
        if self.plan:
            change = (
                "no schema change"
                if schema_after == schema_before
                else f"migrate {schema_before} -> {schema_after if staged else 'the new schema'}"
            )
            say(f"would stop the bridge (about a minute), back up, {change}, switch and watch it")
            return EXIT_OK
        if schema_after != schema_before:
            say(
                f"the database schema changes ({schema_before} -> {schema_after}): after the "
                "migration only a backup restore goes back"
            )
        self.wait_idle(wait_minutes * 60)
        observer = current.dropins.get(OBSERVER) is not None and self.unit_present(OBSERVER)
        observer_active = observer and self.show(OBSERVER, "ActiveState") == "active"
        opencode_before = self.opencode_identity()
        saved = {unit: conf.read_text() for unit, conf in current.dropins.items()}
        cli_before = os.readlink(self.layout.cli) if self.layout.cli.is_symlink() else None

        say("== stop the bridge")
        self.systemctl("stop", OBSERVER, MAIN, check=False)
        stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(self.host.now()))
        backup = self.layout.backups / f"pre-upgrade-{stamp}"
        try:
            output, _ = self.unfinished() or (0, 0)
            if output:
                raise Stop(f"{output} message(s) became unfinished while stopping")
            say(f"== back up to {backup}")
            self.layout.backups.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.host.chown(self.layout.backups, SERVICE_USER, SERVICE_USER)
            self.backup(old, backup)
        except Stop:
            self.start_release(observer_active)
            raise
        # Set before migrating: a migration that fails half way is not safe to run the old code on.
        migrated = schema_after != schema_before
        try:
            say("== migrate")
            self.as_service(release, "migrate")
            say("== switch to the new release")
            for unit, conf in current.dropins.items():
                conf.write_text(saved[unit].replace(str(current.sha), bundle.sha))
            self.link_cli(release)
            self.systemctl("daemon-reload")
            self.systemctl("reset-failed", MAIN, OBSERVER, check=False)
            self.start_release(observer_active)
            self.watch(bundle.sha, observer_active, opencode_before)
        except Stop as failure:
            say(f"== FAILED: {failure}")
            if migrated:
                self.systemctl("stop", OBSERVER, MAIN, check=False)
                say(
                    f"The schema already changed to {schema_after}, so the previous release cannot "
                    f"run on this database. The bridge is stopped. Restore {backup} with the "
                    "previous release (docs/UPGRADE.md, rollback case B), or fix and start the new one."
                )
                self.record(
                    {
                        "action": "upgrade-failed",
                        "old": current.sha,
                        "new": bundle.sha,
                        "backup": str(backup),
                        "schema_before": schema_before,
                        "schema_after": schema_after,
                    }
                )
                return EXIT_NEEDS_RESTORE
            self.switch_back(current, saved, cli_before, observer_active)
            self.record(
                {
                    "action": "upgrade-rolled-back",
                    "old": current.sha,
                    "new": bundle.sha,
                    "backup": str(backup),
                }
            )
            say(f"ROLLED BACK to {current.sha[:12]}; the database was not changed")
            return EXIT_ROLLED_BACK
        self.copy_self()
        self.record(
            {
                "action": "upgrade",
                "old": current.sha,
                "new": bundle.sha,
                "version": bundle.version,
                "backup": str(backup),
                "schema_before": schema_before,
                "schema_after": schema_after,
            }
        )
        say(
            f"UPGRADED to {bundle.version}. The previous release stays in {old}; "
            f"`{self.layout.prefix / 'install.py'} rollback` goes back"
            + (" (not after this schema change)." if migrated else ".")
        )
        return EXIT_OK

    def backup(self, old: Path, target: Path) -> None:
        # The lease of the stopped service can take a moment to lapse.
        for attempt in range(6):
            result = self.host.run(
                [
                    "runuser",
                    "-u",
                    SERVICE_USER,
                    "--",
                    "env",
                    "PYTHONDONTWRITEBYTECODE=1",
                    str(old / "venv/bin/jt-oz-bridge"),
                    "--config",
                    str(self.layout.config),
                    "backup",
                    "--output",
                    str(target),
                ],
                check=False,
            )
            if result.returncode == 0:
                return
            if attempt < 5:
                self.host.sleep(10)
        raise Stop(f"the backup failed: {(result.stderr or result.stdout).strip()[-300:]}")

    def start_release(self, observer: bool) -> None:
        self.systemctl("start", MAIN)
        if not self.wait_ready():
            raise Stop(f"{MAIN} did not become ready within {READY_SECONDS}s")
        if observer:
            # The observer needs the bridge's schema ready: start it only now.
            self.systemctl("start", OBSERVER)

    def opencode_identity(self) -> str | None:
        if not self.unit_present("opencode.service"):
            return None
        return self.systemctl(
            "show",
            "opencode.service",
            "-p",
            "MainPID",
            "-p",
            "NRestarts",
            "-p",
            "InvocationID",
            check=False,
        )

    def watch(self, sha: str, observer: bool, opencode_before: str | None) -> None:
        since = self.host.now()
        self.host.sleep(SETTLE_SECONDS)
        units = [MAIN, OBSERVER] if observer else [MAIN]
        for unit in units:
            if self.show(unit, "ActiveState") != "active":
                raise Stop(f"{unit} is not active")
            if self.show(unit, "NRestarts") not in ("0", ""):
                raise Stop(f"{unit} restarted")
            if sha not in self.show(unit, "ExecStart"):
                raise Stop(f"{unit} does not run the new release")
        say(f"== watch the bridge for {WATCH_SECONDS}s")
        self.host.sleep(WATCH_SECONDS)
        journal = self.host.run(
            ["journalctl", "-u", MAIN, "--since", f"@{int(since)}", "-o", "cat", "--no-pager"],
            check=False,
        ).stdout
        failures = [marker for marker in FAILURE_MARKERS if marker in journal]
        if failures:
            raise Stop(f"the journal reports {', '.join(failures)}")
        if self.show(MAIN, "ActiveState") != "active" or self.show(MAIN, "NRestarts") not in (
            "0",
            "",
        ):
            raise Stop(f"{MAIN} did not stay up")
        if not self.host.ready(self.layout.readyz):
            raise Stop("/readyz is no longer ready")
        if opencode_before is not None and self.opencode_identity() != opencode_before:
            # The installer never touches OpenCode, so this is someone else's change; report it.
            raise Stop("OpenCode restarted during the upgrade")

    def switch_back(
        self, current: Installed, saved: dict[str, str], cli: str | None, observer: bool
    ) -> None:
        say("== switch back to the previous release")
        self.systemctl("stop", OBSERVER, MAIN, check=False)
        for unit, conf in current.dropins.items():
            conf.write_text(saved[unit])
        if cli:
            temporary = self.layout.cli.with_name(self.layout.cli.name + ".new")
            temporary.unlink(missing_ok=True)
            temporary.symlink_to(cli)
            temporary.replace(self.layout.cli)
        self.systemctl("daemon-reload")
        self.systemctl("reset-failed", MAIN, OBSERVER, check=False)
        self.start_release(observer)

    # -- rollback -------------------------------------------------------------------------------

    def rollback(self) -> int:
        current = installed(self.layout)
        entries = []
        if self.layout.history.is_file():
            entries = [
                json.loads(line) for line in self.layout.history.read_text().splitlines() if line
            ]
        upgrades = [entry for entry in entries if entry.get("action") in ("upgrade", "rollback")]
        if (
            not upgrades
            or upgrades[-1]["action"] != "upgrade"
            or upgrades[-1]["new"] != current.sha
        ):
            raise Stop(
                "no upgrade to undo: the release in use was not installed by the last upgrade"
            )
        last = upgrades[-1]
        if last["schema_before"] != last["schema_after"]:
            raise Stop(
                f"that upgrade changed the schema ({last['schema_before']} -> {last['schema_after']}): "
                f"restore {last['backup']} with the previous release instead (docs/UPGRADE.md)"
            )
        old = self.layout.releases / last["old"]
        if not (old / "venv/bin/jt-oz-bridge").is_file():
            raise Stop(f"the previous release {old} is gone")
        if not self.step(f"switch back to {last['old'][:12]} on the same database"):
            return EXIT_OK
        observer = OBSERVER in current.dropins and self.show(OBSERVER, "ActiveState") == "active"
        saved = {
            unit: conf.read_text().replace(last["new"], last["old"])
            for unit, conf in current.dropins.items()
        }
        self.wait_idle(IDLE_SECONDS)
        self.switch_back(current, saved, str(old / "venv/bin/jt-oz-bridge"), observer)
        self.record({"action": "rollback", "old": last["new"], "new": last["old"]})
        say(f"ROLLED BACK to {last['old'][:12]}")
        return EXIT_OK

    # -- connect Zulip -----------------------------------------------------------------------------

    def connect_zulip(
        self, url: str | None, bot_email: str | None, channels: list[str], key_file: Path | None
    ) -> int:
        """Check the bot and channels with GET requests only, then fill in [[zulip_realms]].

        What the command line leaves out is asked for at a terminal, and stops otherwise.
        """
        if tomllib is None:
            raise Stop("connecting Zulip needs Python 3.11 or newer to read the configuration")
        current = installed(self.layout)
        if not current.present or not self.layout.config.is_file():
            raise Stop("install the bridge first: sudo ./install.py")
        if not (url and bot_email and channels):
            if not self.host.interactive():
                raise Stop("zulip needs --url, --bot-email and --channel")
            say("Create a generic bot in Zulip (Personal settings, Bots) and a private channel")
            say("with the bot and the people who may use it, then answer:")
            url = url or self.host.ask("Zulip address, like https://chat.example.com: ").strip()
            bot_email = bot_email or self.host.ask("The bot's email address: ").strip()
            if not channels:
                name = self.host.ask(f"Private channel [{DEFAULT_CHANNEL}]: ").strip()
                channels = [name or DEFAULT_CHANNEL]
        if not re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d+)?", url.rstrip("/")):
            raise Stop("--url must be the Zulip server's https:// address, without a path")
        if not channels:
            raise Stop("name the channel with --channel (a private channel the bot is in)")
        url = url.rstrip("/")
        key_path = self.layout.secrets / "zulip-api-key"
        if key_file:
            api_key = key_file.read_text().strip()
            if key_path.is_file() and key_path.read_text().strip() != api_key:
                raise Stop(f"{key_path} holds a different key: move it away first")
        elif key_path.is_file():
            api_key = key_path.read_text().strip()
        else:
            api_key = self.host.ask_secret("The bot's API key (not shown): ").strip()
        if not re.fullmatch(r"[A-Za-z0-9]{16,128}", api_key):
            raise Stop("that is not a Zulip API key")
        auth = "Basic " + base64.b64encode(f"{bot_email}:{api_key}".encode()).decode()

        def get(path: str, signed: bool = True) -> dict[str, Any]:
            return self.host.zulip_get(f"{url}/api/v1/{path}", auth if signed else None)

        server = get("server_settings", signed=False)
        say(
            f"Zulip {server.get('zulip_version')} (feature level {server.get('zulip_feature_level')})"
        )
        me = get("users/me")
        if not me.get("is_bot"):
            raise Stop(f"{bot_email} is not a bot: create a generic bot in Zulip")
        if me.get("is_admin") or me.get("is_owner") or me.get("role") in (100, 200):
            raise Stop("the bot is a Zulip administrator: use a generic bot without admin rights")
        bot_id = int(me["user_id"])
        say(f"bot {me.get('full_name')} (user {bot_id})")
        channel_ids, people = [], {}
        for name in channels:
            try:
                found = get("get_stream_id?" + urllib.parse.urlencode({"stream": name}))
            except Stop:
                raise Stop(
                    f"the bot cannot see channel {name!r}: check the name and add the bot to it"
                ) from None
            channel = int(found["stream_id"])
            stream = get(f"streams/{channel}")["stream"]
            if not stream.get("invite_only"):
                raise Stop(
                    f"channel {name!r} is public: everyone could use the projects; make it private"
                )
            if stream.get("history_public_to_subscribers"):
                say(f"note: people added to {name!r} later can read its whole history")
            members = [int(m) for m in get(f"streams/{channel}/members")["subscribers"]]
            if bot_id not in members:
                raise Stop(f"add the bot to channel {name!r}")
            for member in members:
                if member == bot_id or member in people:
                    continue
                user = get(f"users/{member}")["user"]
                if user.get("is_bot") or not user.get("is_active", True):
                    say(f"not allowed: {user.get('full_name')} (bot or deactivated)")
                    continue
                people[member] = str(user.get("full_name"))
            channel_ids.append(channel)
            say(f"channel {name!r} = {channel}, private")
        if not people:
            raise Stop("nobody but the bot is in the channel: add the people who may use it")
        for member, full_name in sorted(people.items()):
            say(f"allowed: {full_name} (user {member})")

        values: dict[str, object] = {
            "enabled": True,
            "url": url,
            "bot_email": bot_email,
            "api_key_ref": f"file:{key_path}",
            "allowed_user_ids": sorted(people),
            "allowed_channel_ids": channel_ids,
        }
        text = self.layout.config.read_text()
        parsed = tomllib.loads(text)
        realm = (parsed.get("zulip_realms") or [{}])[0]
        if all(realm.get(name) == value for name, value in values.items()) and key_path.is_file():
            say("the configuration already says exactly this; nothing to change")
            return EXIT_OK
        updated = set_realm(text, values)
        runtime = parsed.get("runtime", {}).get("enabled", False)
        release = self.layout.releases / str(current.sha)
        target = self.layout.config.with_name("config.toml.new") if runtime else self.layout.config
        for name, value in values.items():
            say(f"{'would set' if self.plan else 'set'} {name} = {toml_value(value)}")
        if self.plan:
            say(f"would validate it with {current.sha[:12]} and write {target}")
            return EXIT_OK
        if not key_path.is_file():
            self.layout.secrets.mkdir(mode=0o700, parents=True, exist_ok=True)
            descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w") as handle:
                handle.write(api_key + "\n")
            self.host.chown(key_path, SERVICE_USER, SERVICE_USER)
            say(f"stored the API key in {key_path} (jtoz, 600)")
        check = self.layout.config.with_name(".config.toml.check")
        check.write_text(updated)
        check.chmod(0o640)
        self.host.chown(check, "root", SERVICE_USER)
        try:
            self.as_service(release, "validate", config=check)
        except Stop:
            check.unlink()
            raise
        if target == self.layout.config:
            stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(self.host.now()))
            shutil.copy2(self.layout.config, self.layout.config.with_name(f"config.toml.{stamp}"))
        os.replace(check, target)
        self.record(
            {"action": "zulip", "channels": channel_ids, "people": len(people), "file": str(target)}
        )
        if runtime:
            say(
                f"the bridge is already managed, so the change is in {target}: switch to it with "
                "enroll-runtime as in docs/OPERATIONS_SOP.md"
            )
        else:
            say(
                "Zulip is connected in the configuration. Next: connect OpenCode "
                "(docs/INSTALL.md, section 11)."
            )
        return EXIT_OK


def toml_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        return "[" + ", ".join(toml_value(item) for item in value) + "]"
    if isinstance(value, int):
        return str(value)
    return json.dumps(value)  # a JSON string with \u escapes is a TOML basic string


def set_realm(text: str, values: dict[str, object]) -> str:
    """Set keys of the one [[zulip_realms]] table, leaving every other line as it is.

    A configuration without one, like the short one a first install writes, gets it appended.
    """
    lines = text.splitlines(keepends=True)
    # A sealed configuration quotes table and key names: [["zulip_realms"]], "url" = ...
    header = re.compile(r'\[\[\s*"?zulip_realms"?\s*\]\]')
    starts = [i for i, line in enumerate(lines) if header.fullmatch(line.strip())]
    if not starts:
        if lines and not lines[-1].endswith("\n"):
            lines[-1] += "\n"
        lines += ["\n", "[[zulip_realms]]\n", 'id = "primary"\n']
        starts = [len(lines) - 2]
    if len(starts) != 1:
        raise Stop("the configuration needs exactly one [[zulip_realms]] table; edit it by hand")
    start = starts[0]
    end = next(
        (i for i in range(start + 1, len(lines)) if lines[i].lstrip().startswith("[")), len(lines)
    )
    while end > start + 1 and not lines[end - 1].strip():
        end -= 1
    for key, value in values.items():
        rendered = f"{key} = {toml_value(value)}\n"
        line = re.compile(rf'"?{re.escape(key)}"?\s*=')
        found = [i for i in range(start + 1, end) if line.match(lines[i])]
        if found:
            lines[found[0]] = rendered
        else:
            lines.insert(end, rendered)
            end += 1
    updated = "".join(lines)
    if tomllib is not None:
        try:
            realm = tomllib.loads(updated)["zulip_realms"][0]
        except tomllib.TOMLDecodeError:
            realm = {}
        if any(realm.get(key) != value for key, value in values.items()):
            raise Stop("the [[zulip_realms]] table has a multi-line value; edit it by hand")
    return updated


# -- bundles -----------------------------------------------------------------------------------


def write_sums(root: Path) -> None:
    lines = [
        f"{sha256(path)}  {path.relative_to(root).as_posix()}"
        for path in sorted(root.rglob("*"))
        if path.is_file() and path.name != "SHA256SUMS"
    ]
    (root / "SHA256SUMS").write_text("\n".join(lines) + "\n")


def make_bundle(wheel: Path, sbom: Path, requirements: Path, source: Path, out: Path) -> Path:
    match = WHEEL_NAME.fullmatch(wheel.name)
    if not match:
        raise Stop(f"{wheel.name} is not a jt_oz_bridge wheel")
    version = match.group(1)
    name = f"jt-oz-bridge-{version}"
    root = out / name
    if root.exists():
        raise Stop(f"{root} already exists")
    (root / "ops").mkdir(parents=True)
    shutil.copy2(wheel, root / wheel.name)
    shutil.copy2(sbom, root / f"{name}.sbom.cdx.json")
    shutil.copy2(requirements, root / "requirements.txt")
    shutil.copy2(source / "config.example.toml", root / "config.example.toml")
    shutil.copy2(source / "ops/server/install.py", root / "install.py")
    for pattern in OPS_PATTERNS:
        for path in sorted((source / "ops/server").glob(pattern)):
            if path.name != "install.py":
                shutil.copy2(path, root / "ops" / path.name)
    write_sums(root)
    archive = out / f"{name}.tar.gz"
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))

    def normal(info: tarfile.TarInfo) -> tarfile.TarInfo:
        info.uid = info.gid = 0
        info.uname = info.gname = "root"
        info.mtime = epoch
        info.mode = 0o755 if info.isdir() or info.name.endswith(("install.py", ".sh")) else 0o644
        return info

    with tarfile.open(archive, "w:gz") as handle:
        for path in [root, *sorted(root.rglob("*"))]:
            handle.add(
                path, arcname=path.relative_to(out).as_posix(), recursive=False, filter=normal
            )
    return archive


def download(root: Path, with_python: bool, with_uv: bool, arch: str) -> None:
    """On a connected machine: put dependency wheels (and optionally Python and uv) in the bundle."""
    bundle = read_bundle(root)
    wheels = root / "wheels"
    wheels.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as scratch:
        tools = Path(scratch) / "pip"
        subprocess.run([sys.executable, "-m", "venv", str(tools)], check=True)
        subprocess.run(
            [
                str(tools / "bin/pip"),
                "download",
                "-q",
                "--disable-pip-version-check",
                "--require-hashes",
                "--only-binary=:all:",
                "--implementation",
                "cp",
                "--python-version",
                "3.13",
                "--abi",
                "cp313",
                "--abi",
                "abi3",
                "--abi",
                "none",
                "--platform",
                f"manylinux_2_28_{arch}",
                "--platform",
                f"manylinux_2_17_{arch}",
                "--platform",
                f"manylinux2014_{arch}",
                "--platform",
                "any",
                "-r",
                str(bundle.requirements),
                "-d",
                str(wheels),
            ],
            check=True,
        )
    uv = shutil.which("uv")
    if with_python:
        if not uv:
            raise Stop("--with-python needs uv on this machine")
        with tempfile.TemporaryDirectory() as scratch:
            subprocess.run([uv, "python", "install", "3.13", "--install-dir", scratch], check=True)
            with tarfile.open(root / f"cpython-3.13-linux-{arch}.tar.gz", "w:gz") as handle:
                for path in sorted(Path(scratch).iterdir()):
                    handle.add(path, arcname=path.name)
    if with_uv:
        if not uv:
            raise Stop("--with-uv needs uv on this machine")
        shutil.copy2(uv, root / "uv")
    write_sums(root)
    say(f"{root} now installs without network; carry the whole directory to the host")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "action",
        nargs="?",
        default="install",
        choices=("install", "stage", "rollback", "zulip", "download", "bundle"),
    )
    parser.add_argument(
        "--plan", action="store_true", help="say what would be done, change nothing"
    )
    parser.add_argument("--python", type=Path, help="CPython 3.13 for the release venv")
    parser.add_argument(
        "--uv", type=Path, help="uv to build the venv (default: bundled or on PATH)"
    )
    parser.add_argument(
        "--wait-minutes",
        type=int,
        default=IDLE_SECONDS // 60,
        help="how long an upgrade waits for unfinished Zulip output",
    )
    parser.add_argument(
        "--with-python", action="store_true", help="download: also carry CPython 3.13"
    )
    parser.add_argument("--with-uv", action="store_true", help="download: also carry uv")
    parser.add_argument("--arch", default="x86_64", help="download: target architecture")
    parser.add_argument("--url", help="zulip: the Zulip server, https://chat.example.com")
    parser.add_argument("--bot-email", help="zulip: the bot's email address")
    parser.add_argument(
        "--channel", action="append", default=[], help="zulip: a private channel (repeatable)"
    )
    parser.add_argument(
        "--api-key-file", type=Path, help="zulip: read the bot's API key from this file"
    )
    for name in ("wheel", "sbom", "requirements", "source", "out"):
        parser.add_argument(f"--{name}", type=Path, help=f"bundle: the {name}")
    args = parser.parse_args(argv)
    here = Path(__file__).resolve().parent
    try:
        if args.action == "bundle":
            missing = [
                n
                for n in ("wheel", "sbom", "requirements", "source", "out")
                if not getattr(args, n)
            ]
            if missing:
                raise Stop(f"bundle needs --{' --'.join(missing)}")
            say(str(make_bundle(args.wheel, args.sbom, args.requirements, args.source, args.out)))
            return EXIT_OK
        if args.action == "download":
            download(here, args.with_python, args.with_uv, args.arch)
            return EXIT_OK
        host, layout = Host(), Layout()
        if not host.is_root():
            raise Stop("run it as root (sudo)")
        if not Path("/run/systemd/system").is_dir():
            raise Stop("systemd is not running on this host")
        os.umask(0o022)
        installer = Installer(layout, host, plan=args.plan)
        if args.action == "rollback":
            return installer.rollback()
        if args.action == "zulip":
            return installer.connect_zulip(
                args.url, args.bot_email, args.channel, args.api_key_file
            )
        if platform.machine() != "x86_64":
            say(f"note: {platform.machine()} is not a certified architecture")
        bundle = read_bundle(here)
        current = installed(layout)
        installer.uv = installer.find_uv(bundle, args.uv)
        venv_home = None
        if current.present:
            config = layout.releases / str(current.sha) / "venv/pyvenv.cfg"
            if config.is_file():
                found = re.search(r"^home = (.+)$", config.read_text(), re.M)
                venv_home = Path(found.group(1).strip()) / "python3.13" if found else None
        installer.python = installer.find_python(bundle, args.python, venv_home)
        say(
            f"jt-oz-bridge {bundle.version}: python {installer.python}, "
            f"{'uv ' + str(installer.uv) if installer.uv else 'pip'}, "
            f"{'offline bundle' if bundle.offline else 'online'}"
        )
        if args.action == "stage":
            return installer.stage(bundle)
        if current.present:
            return installer.upgrade(bundle, current, args.wait_minutes)
        return installer.first_install(bundle)
    except Stop as stop:
        print(f"STOPPED: {stop}", file=sys.stderr, flush=True)
        return EXIT_FAILED


if __name__ == "__main__":
    sys.exit(main())
