#!/usr/bin/python3 -I
"""Install jt-oz-bridge, or upgrade it, from one release bundle in one command.

Run as root inside the unpacked bundle (``jt-oz-bridge-<version>.tar.gz`` from a release):

    sudo ./install.py              # first install, or upgrade the installed bridge
    sudo ./install.py --plan       # say what it would do, change nothing
    sudo ./install.py stage        # only install the release beside the running one
    sudo /opt/jt-oz-bridge/install.py rollback   # back to the release before the last upgrade
    sudo /opt/jt-oz-bridge/install.py zulip      # connect Zulip; asks for what it needs
    sudo /opt/jt-oz-bridge/install.py approve-plugin   # after you read a changed OpenCode plugin
    sudo ./install.py project <id> [--compact ...]  # connect a project or turn more on for it
    sudo /opt/jt-oz-bridge/install.py status     # is all well, and if not, what to run
    sudo /opt/jt-oz-bridge/install.py settings   # show the settings; change a reviewed few
    sudo /opt/jt-oz-bridge/install.py topics     # channels and topics, with Zulip's names
    sudo /opt/jt-oz-bridge/install.py access     # who may use it, with Zulip's names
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

``approve-plugin`` shows each OpenCode plugin whose file no longer has the approved bytes,
and each new file beside the approved ones, in full (with a diff against the copy kept from
the last approval), and asks you to type the start of its new sha256 at a terminal. Only
then does it write the new hash, validate the configuration and restart the bridge; if the
bridge does not come back, the previous configuration is put back.

``project`` adds one OpenCode project to a bridge that already has a runtime manifest, or
turns on new conversations, subagents or ``!compact`` for one: it runs the release's own
onboarding and certification tools in order, merges their results into one manifest,
validates it and switches in one short window, keeping the previous files for a restore.
Steps that create a conversation or send operator prompts stop first and print the exact
flags that give the go-ahead.

``status`` changes nothing. It says which release runs and what ``rollback`` would go back
to, whether the services, OpenCode and Zulip are up and set up, whether the approved
plugins still match, what each project has turned on, how much work is waiting, what the
last hour's journal codes mean, and how much disk is free; every problem ends with the
command to run next. It exits 0 when all is well and 4 when something needs you.

``settings`` shows the configuration in plain words (IDs and switches; never an address,
an email or a secret) and changes only a reviewed few: the default language, the time
zone, how long data is kept and the runtime features (any of them off; on only those that
need no qualification). Each change is validated by the running release, the previous file
is kept and the bridge restarted, with the previous file put back if it does not come back.

``topics`` and ``access`` show what ``jt-oz-bridge topics`` and ``access`` list, with the
names behind the IDs. The bridge keeps IDs only, so ``status``, ``settings``, ``topics`` and
``access`` ask the configured Zulip server for them with the bot's key, read-only: a
person's full name and a channel's name, never an email. If Zulip does not answer within a
few seconds, IDs are shown with one note; ``--no-names`` does not ask.

It never installs, starts, stops or restarts OpenCode, never changes a plugin file, never
opens OpenCode's database and, apart from ``zulip``, ``approve-plugin``, ``project`` and
``settings``, never edits an existing configuration or unit file: it only reports a unit that differs
from the bundle's. Only the Python standard library is used; any Python 3.8 or newer runs it.
"""

from __future__ import annotations

import argparse
import base64
import difflib
import errno
import getpass
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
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
# The Bridge reads an observer plugin up to this size; a larger file is never approved.
PLUGIN_LIMIT = 1024 * 1024
PLUGIN_SUFFIXES = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts")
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
    opencode_plugins: Path = Path("/etc/opencode/plugins")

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

    @property
    def approved_plugins(self) -> Path:
        return self.etc / "approved-plugins"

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
        return self.zulip_request(url, auth, 20)

    def zulip_lookup(self, url: str, auth: str) -> dict[str, Any]:
        """A quick GET for a name: five seconds, then the caller shows IDs only."""
        return self.zulip_request(url, auth, 5)

    def read_key(self, path: Path) -> str:
        return path.read_text().strip()

    def zulip_request(self, url: str, auth: str | None, timeout: float) -> dict[str, Any]:
        request = urllib.request.Request(url, headers={"Authorization": auth} if auth else {})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - https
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

    def listening(self, host: str, port: int) -> bool:
        """A TCP connect only: nothing is sent, so no credential or request is involved."""
        try:
            with socket.create_connection((host, port), timeout=3):
                return True
        except OSError:
            return False

    def disk_free(self, path: Path) -> int:
        return shutil.disk_usage(path).free


# -- Zulip names -------------------------------------------------------------------------------
# The bridge keeps IDs, not names. For a person reading the output, the installer asks the
# configured Zulip server for each ID's name, read-only with the bot's key: only a person's
# full_name and a channel's name, never an email. Anything that fails leaves IDs only.
NAME_LIMIT = 60
NAME_LOOKUPS = 200


def clean_name(value: object, limit: int = NAME_LIMIT) -> str:
    """A name someone chose, made safe for one terminal line: no control or format
    characters (escape sequences, bidi overrides, zero-width marks) and at most `limit`."""
    text = " ".join(
        "".join(
            " " if char.isspace() else char
            for char in str(value or "")
            if char.isspace() or unicodedata.category(char)[0] != "C"
        ).split()
    )
    return text if len(text) <= limit else text[: limit - 1] + "…"


@dataclass
class ZulipNames:
    users: dict[int, str] = field(default_factory=dict)
    channels: dict[int, str] = field(default_factory=dict)
    note: str | None = None

    def user(self, user_id: object) -> str:
        name = self.users.get(int(str(user_id)))
        shown = f"{user_id} ({name})" if name else str(user_id)
        return shown

    def channel(self, channel_id: object) -> str:
        name = self.channels.get(int(str(channel_id)))
        shown = f"{channel_id} ({name})" if name else str(channel_id)
        return shown


def lookup_names(
    host: Host, config: dict[str, Any], users: list[Any], channels: list[Any]
) -> ZulipNames:
    """Names for these IDs from the one configured Zulip server; IDs only when it cannot say."""
    names = ZulipNames()
    realms = [r for r in config.get("zulip_realms") or [] if r.get("enabled", True)]
    wanted_users = sorted({int(u) for u in users})[:NAME_LOOKUPS]
    wanted_channels = sorted({int(c) for c in channels})[:NAME_LOOKUPS]
    if not realms or not (wanted_users or wanted_channels):
        return names
    if len(realms) > 1:
        names.note = "names are shown only when one Zulip server is set up; IDs only"
        return names
    realm = realms[0]
    url = str(realm.get("url") or "").rstrip("/")
    email = str(realm.get("bot_email") or "")
    reference = str(realm.get("api_key_ref") or "")
    if (
        not url.startswith(("https://", "http://"))
        or not email
        or not reference.startswith("file:")
    ):
        return names
    try:
        key = host.read_key(Path(reference[len("file:") :]))
    except OSError:
        key = ""
    if not re.fullmatch(r"[A-Za-z0-9]{16,128}", key):
        names.note = "Zulip names are not shown (the bot's key cannot be read); IDs only"
        return names
    auth = "Basic " + base64.b64encode(f"{email}:{key}".encode()).decode()
    try:
        for user in wanted_users:
            found = host.zulip_lookup(f"{url}/api/v1/users/{user}", auth).get("user") or {}
            if clean_name(found.get("full_name")):
                names.users[user] = clean_name(found.get("full_name"))
        for channel in wanted_channels:
            found = host.zulip_lookup(f"{url}/api/v1/streams/{channel}", auth).get("stream") or {}
            if clean_name(found.get("name")):
                names.channels[channel] = clean_name(found.get("name"))
    except Stop as stop:
        names.note = f"Zulip names are not shown ({stop}); IDs only"
    return names


# -- language ----------------------------------------------------------------------------------
# What an operator reads is said in English, Traditional Chinese or Japanese: --lang, else the
# first of JTOZ_LANG, LC_ALL, LC_MESSAGES and LANG that is set. Messages are written in English
# and translated on the way out through MESSAGES; one without a translation stays English.
# Commands, keys, IDs and code names are never translated, and --json stays English.
LANGUAGES = ("en", "zh-TW", "ja")
LANGUAGE = "en"
# Said before a step in plan mode, before a step, and before an aside.
PREFIXES = {
    "would ": ("預計：", "予定："),
    "== ": ("== ", "== "),
    "note: ": ("注意：", "注意："),
}
LIST_SEPARATOR = {"zh-TW": "、", "ja": "、"}


def language_from(given: str | None, environ: Mapping[str, str]) -> str:
    """The language to speak: `given`, else the first locale variable that is set."""
    if given:
        return given
    for name in ("JTOZ_LANG", "LC_ALL", "LC_MESSAGES", "LANG"):
        value = (environ.get(name) or "").split(".")[0].split("@")[0].replace("_", "-").lower()
        if not value:
            continue
        if value in ("zh-tw", "zh-hant") or value.startswith("zh-hant-"):
            return "zh-TW"
        if value == "ja" or value.startswith("ja-"):
            return "ja"
        return "en"
    return "en"


def _fields(template: str) -> list[str]:
    import string

    return [name for _, name, _, _ in string.Formatter().parse(template) if name is not None]


_PATTERNS: list[tuple[str, re.Pattern[str]]] = []
_PLAIN: dict[str, str] = {}


def _plain() -> dict[str, str]:
    """Messages without values, by the text they say (`{{` in a template says `{`)."""
    if not _PLAIN:
        _PLAIN.update(
            (template.format(), template) for template in MESSAGES if not _fields(template)
        )
    return _PLAIN


def _patterns() -> list[tuple[str, re.Pattern[str]]]:
    """Templates matched against a said line, the most specific (longest wording) first.

    A template with hardly any words of its own (`{0} is {1}`) would match too much; it is
    only used through tr(), where the caller names it.
    """
    if not _PATTERNS:
        import string

        found = []
        for template in MESSAGES:
            if not _fields(template):
                continue
            pattern, wording = "", ""
            for literal, name, _, _ in string.Formatter().parse(template):
                pattern += re.escape(literal)
                wording += literal
                if name is not None:
                    pattern += "(.*?)"
            if sum(char.isalpha() for char in wording) >= 4:
                found.append((len(wording), template, re.compile(pattern, re.S)))
        found.sort(key=lambda item: -item[0])
        _PATTERNS.extend((template, pattern) for _, template, pattern in found)
    return _PATTERNS


def _translated(template: str) -> str:
    return MESSAGES[template][LANGUAGES.index(LANGUAGE) - 1]


def _value(text: str, depth: int) -> str:
    """A value inside a message: itself a message, a list of them, or left as it is."""
    if depth > 3:
        return text
    found = localize(text, depth + 1)
    if found != text or ", " not in text:
        return found
    items = text.split(", ")
    localized = [localize(item, depth + 1) for item in items]
    return LIST_SEPARATOR[LANGUAGE].join(localized) if localized != items else text


def localize(text: str, depth: int = 0) -> str:
    """`text` in the operator's language when MESSAGES knows it; otherwise unchanged."""
    core = text.strip()
    if LANGUAGE == "en" or not core:
        return text
    lead, trail = text[: len(text) - len(text.lstrip())], text[len(text.rstrip()) :]
    plain = _plain().get(core)
    if plain is not None:
        return lead + _translated(plain).format() + trail
    for template, pattern in _patterns():
        match = pattern.fullmatch(core)
        if match:
            values = [_value(value, depth) for value in match.groups()]
            return lead + _translated(template).format(*values) + trail
    for prefix, words in PREFIXES.items():
        if core.startswith(prefix):
            rest = core[len(prefix) :]
            found = localize(rest, depth + 1)
            if found != rest:
                return lead + words[LANGUAGES.index(LANGUAGE) - 1] + found + trail
    return text


def tr(template: str, *values: object) -> str:
    """`template` filled with `values`, in the operator's language; for wording too short to match."""
    if LANGUAGE == "en" or template not in MESSAGES:
        return template.format(*values)
    return _translated(template).format(*(_value(str(value), 0) for value in values))


def tr_data(template: str, *values: object) -> str:
    """`template` in the operator's language, filled with `values` exactly as they are: names,
    topics and titles someone chose are data, never matched against MESSAGES."""
    core = template.lstrip()
    if LANGUAGE == "en" or core not in MESSAGES:
        return template.format(*values)
    return template[: len(template) - len(core)] + _translated(core).format(*values)


def say(text: str) -> None:
    print(localize(text), flush=True)


def say_raw(text: str) -> None:
    """Data, said exactly as it is: a plugin's bytes, a diff, a path or JSON."""
    print(text, flush=True)


def read_plugin(path: Path) -> bytes:
    """A plugin file's bytes, read as the Bridge reads it: no symlink, regular, at most 1 MiB."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        raise Stop(f"{path} is missing") from None
    except OSError as error:
        if error.errno == errno.ELOOP:  # the name is a symlink
            raise Stop(f"{path} is a symlink, which the bridge never approves") from None
        raise Stop(f"{path} cannot be read: {type(error).__name__}") from None
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise Stop(f"{path} is not a regular file")
        content = b""
        while len(content) <= PLUGIN_LIMIT:
            block = os.read(descriptor, PLUGIN_LIMIT + 1 - len(content))
            if not block:
                break
            content += block
    finally:
        os.close(descriptor)
    if len(content) > PLUGIN_LIMIT:
        raise Stop(f"{path} is larger than 1 MiB, which the bridge never approves")
    return content


def printable(text: str) -> str:
    """Plugin text for a terminal: control characters (escape sequences) are shown, not run."""
    return "".join(
        char if char in "\n\t" or char.isprintable() else f"\\x{ord(char):02x}" for char in text
    )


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
        # Ask Zulip for the names behind IDs when showing them (--no-names: IDs only).
        self.names = True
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
        if self.host.ask(localize("Connect Zulip now? [Y/n] ")).strip().lower() in ("n", "no"):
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
        tool = self.layout.prefix / "install.py"
        say(
            f"UPGRADED to {bundle.version}. The previous release stays in {old}; "
            f"`{tool} rollback` goes back (not after this schema change)."
            if migrated
            else f"UPGRADED to {bundle.version}. The previous release stays in {old}; "
            f"`{tool} rollback` goes back."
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
            url = (
                url
                or self.host.ask(localize("Zulip address, like https://chat.example.com: ")).strip()
            )
            bot_email = bot_email or self.host.ask(localize("The bot's email address: ")).strip()
            if not channels:
                name = self.host.ask(localize(f"Private channel [{DEFAULT_CHANNEL}]: ")).strip()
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
            api_key = self.host.ask_secret(localize("The bot's API key (not shown): ")).strip()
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
            rendered = toml_value(value)
            say(f"would set {name} = {rendered}" if self.plan else f"set {name} = {rendered}")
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

    # -- approve a changed OpenCode plugin ---------------------------------------------------------

    def approve_plugins(self) -> int:
        """Show each changed or new OpenCode plugin in full and approve only what is confirmed.

        A plugin is the operator's to judge: nothing is approved without reading it at a
        terminal and typing the start of its new sha256, and the bridge still refuses any
        plugin whose bytes differ from what was approved.
        """
        if tomllib is None:
            raise Stop("approving a plugin needs Python 3.11 or newer to read the configuration")
        current = installed(self.layout)
        if not current.present or not self.layout.config.is_file():
            raise Stop("install the bridge first: sudo ./install.py")
        text = self.layout.config.read_text()
        backends = tomllib.loads(text).get("opencode_backends") or []
        if not backends:
            raise Stop("the configuration names no OpenCode backend: there is no plugin to approve")
        found, blocked = self.plugin_candidates(backends)
        for line in blocked:
            say(f"cannot approve: {line}")
        if not found:
            if blocked:
                raise Stop("nothing can be approved; fix the files named above first")
            say("every approved OpenCode plugin still has its approved bytes; nothing to approve")
            return EXIT_OK
        if not self.plan and not self.host.interactive():
            raise Stop(
                "approve-plugin asks you to read each plugin and confirm it at a terminal; "
                "run it there (or with --plan to only show them)"
            )
        approved = []
        for plugin in found:
            self.show_plugin(plugin)
            confirm = plugin["new"][:8]
            if self.plan:
                say(f"would ask you to type {confirm} to approve {plugin['id']}")
                continue
            answer = self.host.ask(
                localize(
                    f"Approve {plugin['id']} as observe-only? Type the first 8 characters of its "
                    "current sha256 to approve it; anything else leaves it unapproved: "
                )
            )
            if answer.strip().lower() == confirm:
                approved.append(plugin)
                say(f"approved: {plugin['id']}")
            else:
                say(f"not approved: {plugin['id']}")
        if self.plan:
            say(
                f"would write the approved hashes, validate with {current.sha[:12]}, keep the "
                "previous configuration and restart the bridge (never OpenCode)"
            )
            return EXIT_OK
        if not approved:
            raise Stop("nothing was approved; the configuration is unchanged")
        for plugin in approved:
            if hashlib.sha256(read_plugin(plugin["path"])).hexdigest() != plugin["new"]:
                raise Stop(f"{plugin['path']} changed while you read it: run approve-plugin again")
        updated = text
        for plugin in approved:
            if plugin["old"]:
                updated = set_plugin_sha(updated, str(plugin["path"]), plugin["new"])
            else:
                for index in plugin["backends"]:
                    updated = add_plugin(
                        updated, index, plugin["id"], str(plugin["path"]), plugin["new"]
                    )
        check_plugins(updated, approved)
        backup = self.apply_config(
            updated,
            current,
            written="wrote the approved hashes",
            undone="the approval is undone",
            refused="with the previous configuration the bridge refuses the plugin, as before",
        )
        self.keep_approved(approved)
        self.record(
            {
                "action": "approve-plugin",
                "plugins": [
                    {"id": p["id"], "path": str(p["path"]), "old": p["old"], "new": p["new"]}
                    for p in approved
                ],
                "file": str(self.layout.config),
                "backup": str(backup),
            }
        )
        say(f"APPROVED {', '.join(p['id'] for p in approved)}")
        return EXIT_OK

    def plugin_candidates(
        self, backends: list[dict[str, Any]]
    ) -> tuple[list[dict[str, Any]], list[str]]:
        """Approved plugins whose bytes changed, and new files beside them, once per path."""
        configured: dict[Path, dict[str, Any]] = {}
        for index, backend in enumerate(backends):
            for plugin in backend.get("observer_plugins") or []:
                path = Path(str(plugin.get("path")))
                entry = configured.setdefault(
                    path, {"id": str(plugin.get("id")), "olds": set(), "backends": []}
                )
                entry["olds"].add(str(plugin.get("sha256")))
                entry["backends"].append(index)
        found: list[dict[str, Any]] = []
        blocked: list[str] = []
        for path, entry in configured.items():
            try:
                content = read_plugin(path)
            except Stop as stop:
                blocked.append(f"{entry['id']}: {stop}")
                continue
            new = hashlib.sha256(content).hexdigest()
            if entry["olds"] == {new}:
                if not self.plan:
                    self.keep_approved([{"new": new, "content": content}])
                continue
            found.append(
                {
                    "id": entry["id"],
                    "path": path,
                    "old": ", ".join(sorted(entry["olds"] - {new})),
                    "new": new,
                    "content": content,
                    "backends": entry["backends"],
                }
            )
        # A new file beside approved plugins belongs to the same backends; in OpenCode's global
        # plugin directory, to the only backend if there is just one.
        owners: dict[Path, set[int]] = {}
        for path, entry in configured.items():
            owners.setdefault(path.parent, set()).update(entry["backends"])
        if self.layout.opencode_plugins.is_dir():
            owners.setdefault(self.layout.opencode_plugins, set())
        ids = [{str(p.get("id")) for p in b.get("observer_plugins") or []} for b in backends]
        for directory, indexes in sorted(owners.items()):
            if not directory.is_dir():
                continue
            for path in sorted(directory.iterdir()):
                if path in configured or path.suffix not in PLUGIN_SUFFIXES:
                    continue
                chosen = sorted(indexes) or ([0] if len(backends) == 1 else [])
                if not chosen:
                    blocked.append(f"{path}: name its backend in the configuration by hand")
                    continue
                if any(path.stem in ids[index] for index in chosen):
                    blocked.append(f"{path}: the id {path.stem!r} is approved for another file")
                    continue
                try:
                    content = read_plugin(path)
                except Stop as stop:
                    blocked.append(str(stop))
                    continue
                found.append(
                    {
                        "id": path.stem,
                        "path": path,
                        "old": None,
                        "new": hashlib.sha256(content).hexdigest(),
                        "content": content,
                        "backends": chosen,
                    }
                )
        return found, blocked

    def show_plugin(self, plugin: dict[str, Any]) -> None:
        content: bytes = plugin["content"]
        text = content.decode("utf-8", errors="replace")
        say("")
        say(f"=== OpenCode plugin {plugin['id']}: {plugin['path']}")
        say(f"size {len(content)} bytes")
        say(f"approved sha256: {plugin['old'] or '(a new file, never approved)'}")
        say(f"current sha256:  {plugin['new']}")
        say("--- the whole file, exactly the bytes that would be approved:")
        say_raw(printable(text))
        say("--- end of file")
        olds = plugin["old"].split(", ") if plugin["old"] else []
        kept = [self.layout.approved_plugins / old for old in olds]
        kept = [path for path in kept if path.is_file()]
        if kept:
            before = kept[0].read_bytes().decode("utf-8", errors="replace")
            say(f"--- what changed since the approved copy {kept[0].name[:12]}:")
            for line in difflib.unified_diff(
                before.splitlines(), text.splitlines(), "approved", "current", lineterm=""
            ):
                say_raw(printable(line))
            say("--- end of changes")
        elif olds:
            say("no copy of the approved version is kept, so there is no diff: read it all")

    # -- settings -----------------------------------------------------------------------------

    def change_settings(self, sets: list[str]) -> int:
        """Show the configuration in plain words; change only the reviewed SETTINGS.

        Without --set, a terminal offers each reviewed setting by number; anywhere else it
        only shows. A change is validated by the running release, the previous file is kept
        and the bridge restarted, with the previous file put back if it does not come back.
        """
        if tomllib is None:
            raise Stop("settings needs Python 3.11 or newer to read the configuration")
        current = installed(self.layout)
        if not current.present or not self.layout.config.is_file():
            raise Stop("install the bridge first: sudo ./install.py")
        text = self.layout.config.read_text()
        parsed = tomllib.loads(text)
        changes: dict[str, object] = {}
        for item in sets:
            key, equals, raw = item.partition("=")
            key = key.strip()
            if not equals:
                raise Stop(f"--set takes KEY=VALUE, not {item!r}")
            setting = SETTING_BY_KEY.get(key)
            if setting is None:
                raise Stop(refusal(key))
            changes[key] = setting.parse(raw, setting_value(parsed, setting))
        if not sets:
            names = ZulipNames()
            if self.names:
                realms = parsed.get("zulip_realms") or []
                names = lookup_names(
                    self.host,
                    parsed,
                    [u for r in realms for u in r.get("allowed_user_ids") or []],
                    [c for r in realms for c in r.get("allowed_channel_ids") or []]
                    + [
                        e.get("channel_id")
                        for r in realms
                        for e in r.get("channel_projects") or []
                        if e.get("channel_id")
                    ],
                )
            for line in describe_settings(parsed, names):
                say(line)
            if names.note:
                say("note: " + names.note)
            say("")
            say("You can change these here (others: " + SETTINGS_DOC + "):")
            for number, setting in enumerate(SETTINGS, 1):
                now = shown(setting_value(parsed, setting))
                say(tr("  {0:2}. {1} = {2}  ({3})", number, setting.key, now, setting.meaning))
            if self.plan or not self.host.interactive():
                say("change one with: sudo /opt/jt-oz-bridge/install.py settings --set KEY=VALUE")
                return EXIT_OK
            changes = self.ask_settings(parsed)
        changes = {
            key: value
            for key, value in changes.items()
            if value != setting_value(parsed, SETTING_BY_KEY[key])
        }
        if not changes:
            say("nothing to change")
            return EXIT_OK
        updated = text
        expected = json.loads(json.dumps(parsed))
        for key, value in changes.items():
            setting = SETTING_BY_KEY[key]
            updated = set_setting(updated, setting, value)
            table = expected.setdefault(setting.table[0], {})
            (table[0] if isinstance(table, list) else table)[setting.name] = value
        try:
            ok = tomllib.loads(updated) == expected
        except tomllib.TOMLDecodeError:
            ok = False
        if not ok:
            raise Stop(f"the configuration could not be edited safely; see {SETTINGS_DOC}")
        for key, value in changes.items():
            before = shown(setting_value(parsed, SETTING_BY_KEY[key]))
            after = shown(value)
            say(
                f"would change {key}: {before} -> {after}"
                if self.plan
                else f"change {key}: {before} -> {after}"
            )
        if self.plan:
            say(
                f"would validate it with {str(current.sha)[:12]}, keep the previous "
                "configuration and restart the bridge (never OpenCode)"
            )
            return EXIT_OK
        if not sets:
            answer = (
                self.host.ask(localize("Apply and restart the bridge? Type yes: ")).strip().lower()
            )
            if answer != "yes":
                raise Stop("nothing was changed")
        backup = self.apply_config(
            updated,
            current,
            written="wrote the new settings",
            undone="the change is undone",
            refused="the bridge did not come back with the previous configuration either",
        )
        self.record(
            {
                "action": "settings",
                "changed": {key: changes[key] for key in sorted(changes)},
                "file": str(self.layout.config),
                "backup": str(backup),
            }
        )
        say("CHANGED " + ", ".join(sorted(changes)))
        return EXIT_OK

    def ask_settings(self, parsed: dict[str, Any]) -> dict[str, object]:
        """Ask at a terminal: a setting's number, then its new value; Enter alone finishes."""
        changes: dict[str, object] = {}
        while True:
            answer = self.host.ask(localize("Number to change (Enter to finish): ")).strip()
            if not answer:
                return changes
            if not answer.isdigit() or not 1 <= int(answer) <= len(SETTINGS):
                say(f"type a number from 1 to {len(SETTINGS)}")
                continue
            setting = SETTINGS[int(answer) - 1]
            value = changes.get(setting.key, setting_value(parsed, setting))
            say(tr("{0}: {1}; {2}", setting.key, setting.meaning, setting.allowed()))
            raw = self.host.ask(localize(f"New value [{shown(value)}]: ")).strip()
            if not raw:
                continue
            try:
                changes[setting.key] = setting.parse(raw, setting_value(parsed, setting))
            except Stop as stop:
                say(str(stop))

    def apply_config(
        self, updated: str, current: Installed, *, written: str, undone: str, refused: str
    ) -> Path:
        """Validate `updated` with the running release, keep the previous file, restart.

        If the bridge does not come back, the previous configuration is put back and the
        bridge restarted the same way. Returns the kept previous file.
        """
        release = self.layout.releases / str(current.sha)
        check = self.layout.config.with_name(".config.toml.check")
        check.write_text(updated)
        check.chmod(0o640)
        self.host.chown(check, "root", SERVICE_USER)
        try:
            self.as_service(release, "validate", config=check)
        except Stop:
            check.unlink()
            raise
        stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(self.host.now()))
        backup = self.layout.config.with_name(f"config.toml.{stamp}")
        shutil.copy2(self.layout.config, backup)
        os.replace(check, self.layout.config)
        say(f"{written}; the previous configuration is {backup}")
        observer = OBSERVER in current.dropins
        if self.show(MAIN, "ActiveState") == "inactive":
            say(f"{MAIN} is stopped; start it when you are ready (the observer after /readyz)")
            return backup
        try:
            self.restart_bridge(observer)
        except Stop as stop:
            say(f"the bridge did not come back ({stop}): putting the previous configuration back")
            restore = self.layout.config.with_name(".config.toml.restore")
            shutil.copy2(backup, restore)
            os.replace(restore, self.layout.config)
            try:
                self.restart_bridge(observer)
            except Stop:
                say(refused)
            raise Stop(
                f"{undone} and the previous configuration is back; check journalctl -u jt-oz-bridge"
            ) from None
        return backup

    def restart_bridge(self, observer: bool) -> None:
        """Stop the observer, restart the bridge, wait for /readyz, then start the observer."""
        if observer:
            self.systemctl("stop", OBSERVER, check=False)
        self.systemctl("reset-failed", MAIN, OBSERVER, check=False)
        self.systemctl("restart", MAIN)
        if not self.wait_ready():
            raise Stop(f"{MAIN} did not become ready within {READY_SECONDS}s")
        if observer:
            self.systemctl("start", OBSERVER)

    def keep_approved(self, plugins: list[dict[str, Any]]) -> None:
        """Keep approved bytes, named by their sha256, so the next change can be diffed."""
        directory = self.layout.approved_plugins
        if not directory.is_dir():
            directory.mkdir(mode=0o750, parents=True)
            self.host.chown(directory, "root", SERVICE_USER)
        for plugin in plugins:
            target = directory / plugin["new"]
            if target.is_file():
                continue
            temporary = directory / f".{plugin['new']}.new"
            temporary.write_bytes(plugin["content"])
            temporary.chmod(0o640)
            self.host.chown(temporary, "root", SERVICE_USER)
            os.replace(temporary, target)


# A sealed configuration quotes names: [["opencode_backends"]], "sha256" = "..."
BACKEND_HEADER = re.compile(r'\[\[\s*"?opencode_backends"?\s*\]\]')
PLUGIN_HEADER = re.compile(r'\[\[\s*"?opencode_backends"?\s*\.\s*"?observer_plugins"?\s*\]\]')
PLUGIN_KEY = re.compile(r'\s*"?(id|path|sha256)"?\s*=\s*"([^"\\]*)"\s*')


def set_plugin_sha(text: str, path: str, sha: str) -> str:
    """Set sha256 in every [[opencode_backends.observer_plugins]] table naming `path`."""
    lines = text.splitlines(keepends=True)
    table: list[int] = []
    changed = 0

    def finish() -> None:
        nonlocal changed
        values = {}
        for index in table:
            match = PLUGIN_KEY.fullmatch(lines[index].rstrip("\n"))
            if match:
                values[match[1]] = (index, match[2])
        if values.get("path", (0, None))[1] == path and "sha256" in values:
            index = values["sha256"][0]
            lines[index] = re.sub(r'"[0-9a-f]{64}"', f'"{sha}"', lines[index], count=1)
            changed += 1

    inside = False
    for index, line in enumerate(lines):
        if line.lstrip().startswith("["):
            if inside:
                finish()
            inside = bool(PLUGIN_HEADER.fullmatch(line.strip()))
            table = []
        elif inside:
            table.append(index)
    if inside:
        finish()
    if not changed:
        raise Stop(f"no approved plugin table names {path}; edit the configuration by hand")
    return "".join(lines)


def add_plugin(text: str, backend: int, plugin_id: str, path: str, sha: str) -> str:
    """Append a [[opencode_backends.observer_plugins]] table to the backend at `backend`."""
    lines = text.splitlines(keepends=True)
    starts = [i for i, line in enumerate(lines) if BACKEND_HEADER.fullmatch(line.strip())]
    if backend >= len(starts):
        raise Stop(
            "the [[opencode_backends]] tables cannot be found; edit the configuration by hand"
        )
    end = next(
        (
            i
            for i in range(starts[backend] + 1, len(lines))
            if lines[i].lstrip().startswith("[") and not PLUGIN_HEADER.fullmatch(lines[i].strip())
        ),
        len(lines),
    )
    while end > starts[backend] + 1 and not lines[end - 1].strip():
        end -= 1
    if lines and not lines[end - 1].endswith("\n"):
        lines[end - 1] += "\n"
    table = [
        "\n",
        "[[opencode_backends.observer_plugins]]\n",
        f"id = {toml_value(plugin_id)}\n",
        f"path = {toml_value(path)}\n",
        f"sha256 = {toml_value(sha)}\n",
    ]
    lines[end:end] = table
    return "".join(lines)


def check_plugins(text: str, approved: list[dict[str, Any]]) -> None:
    """The edited file says exactly the approved hashes, or a person edits it."""
    assert tomllib is not None
    try:
        backends = tomllib.loads(text).get("opencode_backends") or []
    except tomllib.TOMLDecodeError:
        backends = None
    for plugin in approved:
        indexes = plugin["backends"]
        if backends is None or any(
            {"id": plugin["id"], "path": str(plugin["path"]), "sha256": plugin["new"]}
            not in (backends[i].get("observer_plugins") or [])
            for i in indexes
        ):
            raise Stop("the plugin tables could not be edited safely; edit them by hand")


# -- settings ------------------------------------------------------------------------------------

LOCALES = ("en", "zh-TW")
SETTINGS_DOC = "docs/OPERATIONS_SOP.md, section Settings"


@dataclass(frozen=True)
class Setting:
    """One reviewed setting `install.py settings` may change, with its bounds and meaning."""

    key: str
    table: tuple[str, ...]
    name: str
    default: object
    meaning: str
    choices: tuple[str, ...] = ()
    low: int | None = None
    high: int | None = None
    timezone: bool = False
    # A runtime feature: turning it off is always allowed; on only where it needs no
    # qualification of its own.
    switch_on: bool = True

    @property
    def flag(self) -> bool:
        return isinstance(self.default, bool)

    def allowed(self) -> str:
        if self.flag:
            return "on or off" if self.switch_on else "off (turning it on needs its qualification)"
        if self.choices:
            return " or ".join(self.choices)
        if self.timezone:
            return "a time zone name such as Asia/Taipei or UTC"
        return f"a whole number from {self.low} to {self.high}"

    def parse(self, text: str, current: object) -> object:
        """The value `text` names, or Stop saying what is allowed."""
        text = text.strip()
        value: object
        if self.flag:
            words = {
                "on": True,
                "true": True,
                "yes": True,
                "off": False,
                "false": False,
                "no": False,
            }
            if text.lower() not in words:
                raise Stop(f"{self.key} is {self.allowed()}, not {text!r}")
            value = words[text.lower()]
            if value and not current and not self.switch_on:
                raise Stop(
                    f"{self.key} can only be turned off here: turning it on needs its own "
                    f"qualification first ({SETTINGS_DOC}; for a project, install.py project)"
                )
            return value
        if self.choices:
            if text not in self.choices:
                raise Stop(f"{self.key} is {self.allowed()}, not {text!r}")
            return text
        if self.timezone:
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+)*", text):
                raise Stop(f"{self.key} is {self.allowed()}, not {text!r}")
            try:
                import zoneinfo

                zoneinfo.ZoneInfo(text)
            except ImportError:
                pass  # Python < 3.9: the release's own validate checks it
            except (zoneinfo.ZoneInfoNotFoundError, ValueError):
                raise Stop(f"{text!r} is not a time zone this host knows") from None
            return text
        if not re.fullmatch(r"\d{1,9}", text):
            raise Stop(f"{self.key} is {self.allowed()}, not {text!r}")
        number = int(text)
        assert self.low is not None and self.high is not None
        if not self.low <= number <= self.high:
            raise Stop(f"{self.key} is {self.allowed()}, not {number}")
        return number


def _feature(name: str, meaning: str, *, default: bool = False, on: bool = False) -> Setting:
    return Setting(f"runtime.{name}", ("runtime",), name, default, meaning, switch_on=on)


# Only settings the running bridge reads, and none that is a safety limit, a secret, an
# approval (approve-plugin), the Zulip connection (zulip) or a project's scope (project).
SETTINGS = (
    Setting(
        "zulip.default_locale",
        ("zulip_realms",),
        "default_locale",
        "en",
        "language of the bridge's messages for people whose own language is not known",
        choices=LOCALES,
    ),
    Setting(
        "i18n.default_timezone",
        ("i18n",),
        "default_timezone",
        "UTC",
        "time zone of schedules such as 'every day at 9:00'",
        timezone=True,
    ),
    Setting(
        "retention.finalized_payload_days",
        ("retention",),
        "finalized_payload_days",
        7,
        "days the bridge keeps the text of finished replies and messages",
        low=1,
        high=365,
    ),
    Setting(
        "retention.temporary_artifact_days",
        ("retention",),
        "temporary_artifact_days",
        7,
        "days uploaded and returned files are kept",
        low=1,
        high=365,
    ),
    Setting(
        "retention.audit_metadata_days",
        ("retention",),
        "audit_metadata_days",
        90,
        "days the audit trail (who did what, without message text) is kept",
        low=30,
        high=3650,
    ),
    _feature(
        "prompt_schedules_enabled",
        "timed prompts: 'every 30 minutes check my mail', shown back and confirmed first",
        on=True,
    ),
    _feature(
        "zulip_format_instructions_enabled",
        "ask each new conversation's AI to write for Zulip (short, lists)",
        default=True,
        on=True,
    ),
    _feature("native_mirror_enabled", "copy each conversation's history into the bridge"),
    _feature("native_drafts_enabled", "show a reply in progress as one message edited in place"),
    _feature("file_returns_enabled", "send files OpenCode names back to the topic"),
    _feature("generated_returns_enabled", "send files OpenCode writes back to the topic"),
    _feature("workspace_inputs_enabled", "pass files uploaded in Zulip to OpenCode"),
    _feature("workspace_menus_enabled", "file menus in chat"),
    _feature("session_creation_enabled", "start new conversations from chat"),
    _feature("session_fork_topics_enabled", "give a confirmed `!fork` its own topic"),
    _feature("git_publish_enabled", "`!oz git commit` and `!oz git push`"),
)
SETTING_BY_KEY = {setting.key: setting for setting in SETTINGS}


def refusal(key: str) -> str:
    """Why `key` is not changed here, and what to use instead."""
    head = key.split(".")[0]
    if re.search(r"(_ref|secret|password|token|api_key|credential)", key):
        return f"{key} names a secret, which this command never shows or changes"
    if "observer_plugins" in key:
        return f"{key} is an approval: run install.py approve-plugin after reading the plugin"
    if head in ("zulip", "zulip_realms"):
        return f"{key} is part of the Zulip connection: run install.py zulip"
    if head in ("projects", "opencode_backends") or key == "runtime.enabled":
        return f"{key} is part of what is connected to OpenCode: use install.py project"
    return (
        f"{key} is not one of the settings this command changes (install.py settings lists "
        f"them); see {SETTINGS_DOC}"
    )


def table_of(parsed: dict[str, Any], setting: Setting) -> dict[str, Any]:
    """The table that holds `setting` in a parsed configuration; {} when it is not there."""
    found: Any = parsed.get(setting.table[0], {})
    if isinstance(found, list):
        if len(found) != 1:
            return {}
        found = found[0]
    return found if isinstance(found, dict) else {}


def setting_value(parsed: dict[str, Any], setting: Setting) -> object:
    return table_of(parsed, setting).get(setting.name, setting.default)


def shown(value: object) -> str:
    if isinstance(value, bool):
        return "on" if value else "off"
    return str(value)


TABLE_HEADER = re.compile(r"\s*(\[\[?)\s*([^\]]+?)\s*(\]\]?)\s*(#.*)?")


def header_names(inner: str) -> tuple[str, ...]:
    return tuple(a or b for a, b in re.findall(r'"([^"\\]*)"|([A-Za-z0-9_-]+)', inner))


def set_setting(text: str, setting: Setting, value: object) -> str:
    """Set one key of `setting`'s table, leaving every other line as it is.

    A plain table that is not there is appended; an array table must appear exactly once.
    """
    lines = text.splitlines(keepends=True)
    headers = []
    for index, line in enumerate(lines):
        match = TABLE_HEADER.fullmatch(line.rstrip("\n"))
        if match and line.lstrip().startswith("["):
            headers.append((index, match[1] == "[[", header_names(match[2])))
    array = setting.table[0] in ("zulip_realms",)
    starts = [i for i, is_array, names in headers if names == setting.table and is_array == array]
    if len(starts) > 1 or (array and not starts):
        raise Stop(
            f"the configuration needs exactly one [[{setting.table[0]}]] table; see {SETTINGS_DOC}"
        )
    if not starts:
        if lines and not lines[-1].endswith("\n"):
            lines[-1] += "\n"
        lines += ["\n", f"[{setting.table[0]}]\n"]
        starts = [len(lines) - 1]
    start = starts[0]
    end = next((i for i, _, _ in headers if i > start), len(lines))
    while end > start + 1 and not lines[end - 1].strip():
        end -= 1
    pattern = re.compile(rf'\s*("?){re.escape(setting.name)}\1\s*=')
    found = [i for i in range(start + 1, end) if pattern.match(lines[i])]
    if len(found) > 1:
        raise Stop(f"{setting.key} is set more than once; see {SETTINGS_DOC}")
    quoted = found and lines[found[0]].lstrip().startswith('"')
    name = f'"{setting.name}"' if quoted else setting.name
    rendered = f"{name} = {toml_value(value)}\n"
    if found:
        lines[found[0]] = rendered
    else:
        lines.insert(end, rendered)
    return "".join(lines)


def describe_settings(parsed: dict[str, Any], names: ZulipNames | None = None) -> list[str]:
    """The configuration in plain words: IDs (with Zulip's names when known) and switches,
    never an address, email or secret."""
    names = names or ZulipNames()
    out: list[str] = []
    realms = parsed.get("zulip_realms") or []
    out.append("Zulip")
    if not realms:
        out.append("  not connected yet: sudo /opt/jt-oz-bridge/install.py zulip")
    for realm in realms:
        budget = realm.get("request_budget") or {}
        out.append(f"  server {realm.get('id')}: {'on' if realm.get('enabled') else 'off'}")
        channels = [names.channel(c) for c in realm.get("allowed_channel_ids") or []]
        out.append(f"    channels (IDs): {', '.join(channels) or 'none'}")
        people = [names.user(u) for u in realm.get("allowed_user_ids") or []]
        out.append(f"    people who may use it (user IDs): {', '.join(people) or 'none'}")
        for entry in realm.get("channel_projects") or []:
            out.append(
                f"    channel {names.channel(entry.get('channel_id'))} offers only: {', '.join(entry.get('projects') or [])}"
            )
        out.append(f"    default language: {realm.get('default_locale', 'en')}")
        out.append(
            f"    Zulip requests: at most {budget.get('requests', 180)} per "
            f"{budget.get('window_seconds', 60)} s, {budget.get('reserved_requests', 64)} kept for replies"
        )
    out.append("OpenCode")
    backends = parsed.get("opencode_backends") or []
    if not backends:
        out.append("  no OpenCode server configured")
    for backend in backends:
        plugins = backend.get("observer_plugins") or []
        out.append(
            f"  server {backend.get('id')}: {'on' if backend.get('enabled') else 'off'}, "
            f"API {backend.get('api_generation', 'auto')}"
        )
        for plugin in plugins:
            out.append(f"    approved plugin {plugin.get('id')} ({str(plugin.get('sha256'))[:12]})")
    out.append("Projects")
    projects = parsed.get("projects") or []
    if not projects:
        out.append("  none")
    for project in projects:
        out.append(
            f"  {project.get('id')}: {'on' if project.get('enabled') else 'off'}, OpenCode server "
            f"{project.get('backend_id')}, Zulip server {project.get('realm_id')}, topic language "
            f"{project.get('default_topic_locale', 'en')}"
        )
    runtime = parsed.get("runtime") or {}
    out.append("Connected to OpenCode")
    out.append("  yes, with a runtime manifest" if runtime.get("enabled") else "  not yet")
    for setting in SETTINGS:
        if setting.flag:
            value = shown(setting_value(parsed, setting))
            out.append(tr("  {0}: {1} ({2})", setting.name, value, setting.meaning))
    i18n = parsed.get("i18n") or {}
    out.append("Language and time")
    out.append(f"  time zone: {i18n.get('default_timezone', 'UTC')}")
    retention = parsed.get("retention") or {}
    out.append("Keeping data")
    for setting in SETTINGS:
        if setting.table == ("retention",):
            out.append(tr("  {0}: {1}", setting.meaning, setting_value(parsed, setting)))
    gib = 1024**3
    out.append(
        f"  file space: {retention.get('artifact_quota_bytes', 2 * gib) / gib:g} GiB for files, "
        f"{retention.get('workspace_quota_bytes', 2 * gib) / gib:g} GiB for uploads, at least "
        f"{retention.get('reserve_free_disk_bytes', gib) / gib:g} GiB of the disk left free"
    )
    execution = parsed.get("execution") or {}
    attachments = parsed.get("attachments") or {}
    out.append("Limits")
    out.append(
        f"  conversations working at once: {execution.get('max_active_sessions_global', 4)} in all, "
        f"{execution.get('max_active_sessions_per_backend', 2)} per OpenCode server"
    )
    out.append(f"  largest file: {attachments.get('max_file_bytes', 20 * 1024**2) / 1024**2:g} MiB")
    admin = parsed.get("admin") or {}
    metrics = parsed.get("observability") or {}
    out.append("Other")
    out.append(f"  admin console: {'on' if admin.get('enabled', True) else 'off'}")
    out.append(f"  metrics on this host: {'on' if metrics.get('metrics_enabled', True) else 'off'}")
    return out


# -- connect a project -----------------------------------------------------------------------

EXIT_NEEDS_CONFIRM = 4
OBSERVER_POLICY = "local-observer.json"
DIRECTORY_UNIT = "jt-opencode-directory.service"
CREATION_FLAG = "--i-understand-this-creates-a-permanent-native-session"
LINEAGE_FLAG = "--i-understand-this-sends-operator-prompts-to-the-target-session"
NO_MANIFEST = (
    "this bridge has no runtime manifest yet. `project` adds a project to a bridge that is "
    "already connected to OpenCode; connecting the first one needs the bootstrap tool, which "
    "is not released yet (docs/INSTALL.md, section 11)"
)
# Run as root with the release's Python: the runtime's own loader and `!compact` rules.
MANIFEST_CHECK = """\
import json, sys
from pathlib import Path
from jt_oz_bridge.services.runtime_enrollment import RuntimeEnrollment, compaction_scope
enrollment = RuntimeEnrollment.model_validate_json(Path(sys.argv[1]).read_bytes())
print(json.dumps({k: sorted(v) for k, v in compaction_scope(enrollment).items()}))
"""


@dataclass
class ProjectRequest:
    """What `install.py project` was asked to connect or turn on."""

    project_id: str
    tag: str | None = None
    session_id: str | None = None
    directory: Path | None = None
    native_project_id: str | None = None
    locale: str = "zh-TW"
    new_conversations: bool = False
    permissions: Path | None = None
    template_sha256: str | None = None
    confirm_create: bool = False
    subagents: bool = False
    lineage_target: str | None = None
    lineage_plan_sha256: str | None = None
    confirm_prompts: bool = False
    compact: bool = False
    compact_evidence: Path | None = None
    stage_only: bool = False

    def features(self) -> list[str]:
        return [
            name
            for name, on in (
                ("new conversations", self.new_conversations),
                ("subagents", self.subagents),
                ("!compact", self.compact),
            )
            if on
        ]


def last_json(text: str) -> dict[str, Any]:
    """The JSON object a tool printed last: either all of stdout or its last `{` line."""
    try:
        value = json.loads(text)
        if isinstance(value, dict):
            return value
    except ValueError:
        pass
    for line in reversed(text.splitlines()):
        if line.startswith("{"):
            try:
                value = json.loads(line)
            except ValueError:
                continue
            if isinstance(value, dict):
                return value
    raise Stop("the tool printed no result")


def set_runtime(text: str, values: dict[str, object]) -> str:
    """Set keys of the one [runtime] table, leaving every other line as it is."""
    lines = text.splitlines(keepends=True)
    headers = [
        i for i, line in enumerate(lines) if re.fullmatch(r'\[\s*"?runtime"?\s*\]', line.strip())
    ]
    if len(headers) != 1:
        raise Stop("the configuration needs exactly one [runtime] table")
    start = headers[0]
    end = next(
        (i for i in range(start + 1, len(lines)) if lines[i].lstrip().startswith("[")), len(lines)
    )
    while end > start + 1 and not lines[end - 1].strip():
        end -= 1
    for key, value in values.items():
        pattern = re.compile(rf'\s*("?){re.escape(key)}\1\s*=')
        found = [i for i in range(start + 1, end) if pattern.match(lines[i])]
        if len(found) > 1:
            raise Stop(f"[runtime] sets {key} more than once")
        name = f'"{key}"' if found and lines[found[0]].lstrip().startswith('"') else key
        rendered = f"{name} = {toml_value(value)}\n"
        if found:
            lines[found[0]] = rendered
        else:
            lines.insert(end, rendered)
            end += 1
    updated = "".join(lines)
    if tomllib is not None:
        before, after = tomllib.loads(text), tomllib.loads(updated)
        before.setdefault("runtime", {}).update(values)
        if before != after:
            raise Stop("[runtime] has a value this tool cannot edit safely; edit it by hand")
    return updated


class ProjectSetup:
    """`install.py project`: connect one OpenCode project, or turn on more for it, in one go.

    It runs the existing tools in their documented order (onboard_root.py, certify_lineage.py,
    certify_creation.py) against a candidate built from the running configuration, merges
    every result and a `!compact` observation into one runtime manifest, validates it, and
    switches in one short window with the previous files kept for a restore. A step that needs
    the operator's go-ahead stops with the exact command to run again; finished steps are
    remembered under the tag. It never restarts OpenCode or opens its database.
    """

    def __init__(
        self,
        installer: Installer,
        request: ProjectRequest,
        *,
        tools: Path,
        root_home: Path = Path("/root"),
        helper_config: Path = Path("/etc/opencode-directory-probe.json"),
        run_dir: Path = Path("/run"),
    ) -> None:
        self.installer = installer
        self.layout = installer.layout
        self.host = installer.host
        self.plan = installer.plan
        self.request = request
        self.tools = tools
        self.root_home = root_home
        self.helper_config = helper_config
        self.run_dir = run_dir
        self.state: dict[str, Any] = {}
        self.work = Path()
        self.tag = ""

    # -- small helpers -----------------------------------------------------------------------

    def say_step(self, text: str) -> bool:
        return self.installer.step(text)

    def done(self, name: str) -> bool:
        if name in self.state.get("done", []):
            say(f"== {name}: already done under tag {self.tag}")
            return True
        return False

    def mark(self, name: str, **values: object) -> None:
        self.state.setdefault("done", []).append(name)
        self.state.update(values)
        temporary = self.work / "state.json.new"
        temporary.write_text(json.dumps(self.state, indent=2, sort_keys=True) + "\n")
        os.replace(temporary, self.work / "state.json")

    def tool(self, name: str, *args: str) -> dict[str, Any]:
        """Run one of the release's ops tools as root with the release's Python."""
        script = self.tools / name
        if not script.is_file():
            raise Stop(f"{script} is missing: run this from the installed release's bundle")
        command = [str(self.release / "venv/bin/python"), "-I", "-B", str(script), *args]
        return last_json(self.host.run(command).stdout)

    def write_spec(self, name: str, spec: dict[str, Any]) -> Path:
        path = self.work / name
        path.write_text(json.dumps(spec, indent=2, sort_keys=True) + "\n")
        path.chmod(0o600)
        return path

    def write_root_file(self, path: Path, raw: bytes, mode: int = 0o640) -> None:
        temporary = path.with_name(path.name + ".new")
        temporary.write_bytes(raw)
        temporary.chmod(mode)
        self.host.chown(temporary, "root", "root" if mode == 0o644 else SERVICE_USER)
        os.replace(temporary, path)

    def candidate(self) -> tuple[Path, Path, Path]:
        """(config, observer policy, runtime manifest) the next step builds on."""
        found = self.state.get("candidate")
        if found:
            return Path(found["config"]), Path(found["observer"]), Path(found["manifest"])
        return self.layout.config, self.layout.etc / OBSERVER_POLICY, self.manifest_path

    def candidate_from(self, directory: Path) -> dict[str, str]:
        return {
            "config": str(directory / "config.toml"),
            "observer": str(directory / OBSERVER_POLICY),
            "manifest": str(directory / "runtime.json"),
        }

    # -- the run -----------------------------------------------------------------------------

    def run(self) -> int:
        if tomllib is None:
            raise Stop("project needs Python 3.11 or newer to read the configuration")
        request, layout = self.request, self.layout
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}", request.project_id):
            raise Stop("the project ID may use letters, digits, '.', '_' and '-'")
        current = installed(layout)
        if not current.present or not layout.config.is_file():
            raise Stop("install the bridge first: sudo ./install.py")
        self.current = current
        self.release = layout.releases / str(current.sha)
        parsed = tomllib.loads(layout.config.read_text())
        runtime = parsed.get("runtime", {})
        enrollment = runtime.get("enrollment_file")
        if not runtime.get("enabled") or not enrollment or not Path(enrollment).is_file():
            raise Stop(NO_MANIFEST)
        self.manifest_path = Path(enrollment)
        manifest = json.loads(self.manifest_path.read_text())
        if not (layout.etc / OBSERVER_POLICY).is_file():
            raise Stop(f"{layout.etc / OBSERVER_POLICY} is missing: the observer policy is needed")
        enrolled = {str(p.get("id")) for p in parsed.get("projects", [])}
        onboarding = request.project_id not in enrolled
        self.check_request(onboarding, manifest)
        stamp = time.strftime("%Y%m%d", time.localtime(self.host.now()))
        slug = re.sub(r"[^a-z0-9-]+", "-", request.project_id.lower()).strip("-")[:30] or "p"
        self.tag = request.tag or f"{slug}-{stamp}"
        if not re.fullmatch(r"[a-z0-9-]{1,40}", self.tag):
            raise Stop("--tag may use a-z, 0-9 and '-', at most 40 characters")
        self.work = layout.etc / f"project-{self.tag}"
        self.final = layout.etc / f"runtime-project-{self.tag}"
        if (self.work / "state.json").is_file():
            self.state = json.loads((self.work / "state.json").read_text())
            if self.state.get("project_id") != request.project_id:
                raise Stop(f"tag {self.tag} belongs to project {self.state.get('project_id')}")
            if self.state.get("release") != current.sha:
                raise Stop(f"tag {self.tag} was started with another release: use a new --tag")
        what = (["connect it"] if onboarding else []) + request.features()
        say(f"project {request.project_id} (tag {self.tag}): {', '.join(what)}")
        if not self.plan:
            self.work.mkdir(mode=0o700, parents=True, exist_ok=True)
            if not self.state:
                self.mark("start", project_id=request.project_id, release=current.sha)
        if onboarding:
            self.onboard()
        if request.subagents:
            if self.lineage() is not None:
                return EXIT_NEEDS_CONFIRM
        creation_entry = None
        if request.new_conversations:
            creation_entry = self.creation()
            if creation_entry is None:
                return EXIT_NEEDS_CONFIRM
        self.seal(creation_entry)
        if request.stage_only:
            say(f"staged in {self.final}; nothing is active yet. Run again without --stage-only")
            return EXIT_OK
        if self.done("switched"):
            return EXIT_OK
        return self.switch(onboarding)

    def check_request(self, onboarding: bool, manifest: dict[str, Any]) -> None:
        request = self.request
        if onboarding:
            missing = [
                flag
                for flag, value in (
                    ("--session", request.session_id),
                    ("--directory", request.directory),
                    ("--native-project", request.native_project_id),
                )
                if not value
            ]
            if missing:
                raise Stop(
                    f"{request.project_id} is not connected yet; name its existing conversation "
                    f"with {', '.join(missing)}"
                )
            if request.directory is not None and not request.directory.is_absolute():
                raise Stop("--directory must be an absolute path")
        elif not request.features():
            raise Stop(
                f"{request.project_id} is already connected: name what to turn on with "
                "--new-conversations, --subagents or --compact"
            )
        project = request.project_id
        on = {
            "new conversations": any(
                c["anchor"]["project_id"] == project for c in manifest.get("creation_projects", [])
            ),
            "subagents": any(
                a["anchor"]["project_id"] == project for a in manifest.get("adoption_projects", [])
            ),
            "!compact": any(
                c["project_id"] == project for c in manifest.get("compaction_projects", [])
            ),
        }
        already = [name for name in request.features() if on[name]]
        if already:
            raise Stop(f"{project} already has {', '.join(already)}")
        if request.new_conversations and not request.permissions:
            raise Stop(
                "--new-conversations needs --permissions FILE: the new conversations' rules as a "
                "JSON list of {action, resource, effect}, normally the agent's own rules"
            )
        if request.subagents and not request.lineage_target:
            raise Stop(
                "--subagents needs --lineage-target ses_...: a disposable, childless conversation "
                "of the same project and directory that the bridge does not know"
            )
        if request.compact and not request.compact_evidence:
            raise Stop(
                "--compact needs --compact-evidence FILE: one compaction observed on a disposable "
                "conversation of this OpenCode (docs/OPERATIONS_SOP.md)"
            )
        if request.compact_evidence and not request.compact_evidence.is_file():
            raise Stop(f"{request.compact_evidence} does not exist")

    # -- onboard -----------------------------------------------------------------------------

    def onboard(self) -> None:
        request = self.request
        probe_unit = f"jt-oz-onboard-{self.tag}-directory"
        probe_socket = self.run_dir / f"jt-oz-onboard-{self.tag}" / "scope.sock"
        helper_candidate = self.helper_config.with_name(
            f"{self.helper_config.stem}-{self.tag}{self.helper_config.suffix}"
        )
        steps = ["prepare", "directory", "probe helper", "probe", "cleanup", "seal"]
        if self.plan:
            for step in steps:
                say(f"would onboard: {step} (onboard_root.py; GET-only, controlled test files)")
            return
        if self.done("onboard"):
            return
        spec = self.write_spec(
            "onboard.json",
            {
                "tag": self.tag,
                "release": str(self.release),
                "project_id": request.project_id,
                "directory": str(request.directory),
                "session_id": request.session_id,
                "native_project_id": request.native_project_id,
                "default_topic_locale": request.locale,
                "probe_socket": str(probe_socket),
                "config": str(self.layout.config),
                "observer": str(self.layout.etc / OBSERVER_POLICY),
                "helper_config": str(self.helper_config),
            },
        )
        args = ("--spec", str(spec))
        if "onboard:prepare" not in self.state.get("done", []):
            say("== onboard: prepare controlled test files")
            self.tool("onboard_root.py", "prepare", *args)
            self.mark("onboard:prepare")
        if "onboard:directory" not in self.state.get("done", []):
            say("== onboard: directory identity")
            self.tool("onboard_root.py", "directory", *args)
            self.mark("onboard:directory")
        user = self.installer.show(DIRECTORY_UNIT, "User")
        script = self.layout.prefix / "directory-probe.py"
        if not user or not script.is_file():
            raise Stop(
                f"{DIRECTORY_UNIT} and {script} must be installed first (docs/INSTALL.md, "
                "section 11, step 3)"
            )
        written = self.root_home / f"jt-oz-onboard-{self.tag}" / "helper-config.json"
        self.write_root_file(helper_candidate, written.read_bytes(), mode=0o644)
        say(f"== onboard: private directory helper on {probe_socket}")
        self.host.run(
            [
                "systemd-run",
                f"--unit={probe_unit}",
                f"--socket-property=ListenStream={probe_socket}",
                "--socket-property=SocketUser=root",
                f"--socket-property=SocketGroup={SERVICE_USER}",
                "--socket-property=SocketMode=0660",
                "--socket-property=RemoveOnStop=yes",
                f"--property=User={user}",
                f"--property=Group={user}",
                "--property=NoNewPrivileges=yes",
                "--property=ProtectSystem=strict",
                "--property=ProtectHome=read-only",
                "--property=PrivateTmp=yes",
                "--property=MemoryMax=96M",
                "/usr/bin/python3",
                str(script),
                "--config",
                str(helper_candidate),
            ]
        )
        try:
            failure = None
            try:
                say("== onboard: probe (GET-only)")
                self.tool("onboard_root.py", "probe", *args)
            except Stop as error:
                failure = error
            # Cleanup runs even after a failed probe and removes only unchanged test files.
            say("== onboard: clean up the test files")
            self.tool("onboard_root.py", "cleanup", *args)
            if failure:
                raise Stop(f"{failure}; the test files are removed, start again with a new --tag")
        finally:
            self.systemctl_quiet("stop", f"{probe_unit}.socket", f"{probe_unit}.service")
        say("== onboard: seal")
        sealed = Path(str(self.tool("onboard_root.py", "seal", *args)["sealed"]))
        self.mark(
            "onboard",
            candidate=self.candidate_from(sealed),
            helper_candidate=str(helper_candidate),
        )

    def systemctl_quiet(self, *args: str) -> None:
        self.installer.systemctl(*args, check=False)

    # -- subagents ---------------------------------------------------------------------------

    def lineage(self) -> int | None:
        request = self.request
        if self.plan:
            say("would plan subagents (certify_lineage.py plan, GET-only)")
            say(
                f"would send at most 2 operator prompts to {request.lineage_target} "
                "(certify_lineage.py certify) after your go-ahead"
            )
            say("would stage the subagent switch (certify_lineage.py stage)")
            return None
        if self.done("subagents"):
            return None
        config, observer, _ = self.candidate()
        spec = self.write_spec(
            "lineage.json",
            {
                "tag": self.tag,
                "project_id": request.project_id,
                "target_session_id": request.lineage_target,
                "config": str(config),
                "observer": str(observer),
                "output": str(self.layout.etc / f"lineage-{self.tag}"),
                "stage": str(self.layout.etc / f"runtime-lineage-{self.tag}"),
            },
        )
        args = ("--spec", str(spec))
        if "subagents:certify" not in self.state.get("done", []):
            say("== subagents: plan (GET-only)")
            planned = self.tool("certify_lineage.py", "plan", *args)
            plan_sha = str(planned.get("plan_sha256"))
            if request.lineage_plan_sha256 != plan_sha or not request.confirm_prompts:
                for prompt in planned.get("prompts", []):
                    say(f"  prompt: {prompt}")
                return self.needs_go_ahead(
                    f"subagents send at most 2 operator prompts to {request.lineage_target}, "
                    "which keeps the subagents for good",
                    f"--lineage-plan-sha256 {plan_sha} {LINEAGE_FLAG}",
                )
            say("== subagents: certify")
            self.tool(
                "certify_lineage.py", "certify", *args, "--plan-sha256", plan_sha, LINEAGE_FLAG
            )
            self.mark("subagents:certify")
        say("== subagents: stage")
        staged = Path(str(self.tool("certify_lineage.py", "stage", *args)["staged"]))
        self.mark("subagents", candidate=self.candidate_from(staged))
        return None

    # -- new conversations -------------------------------------------------------------------

    def creation(self) -> dict[str, Any] | None:
        request = self.request
        if self.plan:
            say("would plan new conversations (certify_creation.py plan, GET-only)")
            say(
                "would create one permanent conversation to prove it (certify_creation.py "
                "certify) after your go-ahead"
            )
            return {}
        if self.done("new conversations"):
            return dict(self.state["creation_entry"])
        config, _, _ = self.candidate()
        assert request.permissions is not None
        try:
            permissions = json.loads(request.permissions.read_text())
        except ValueError:
            raise Stop(f"{request.permissions} is not JSON") from None
        spec = self.write_spec(
            "creation.json",
            {
                "tag": self.tag,
                "project_id": request.project_id,
                "permissions": permissions,
                "config": str(config),
                "output": str(self.layout.etc / f"creation-{self.tag}"),
            },
        )
        args = ("--spec", str(spec))
        say("== new conversations: plan (GET-only)")
        planned = self.tool("certify_creation.py", "plan", *args)
        template = str(planned.get("template_sha256"))
        if request.template_sha256 != template or not request.confirm_create:
            would = planned.get("would_create", {})
            say(f"  would create: agent {would.get('agent')} in {would.get('location')}")
            self.needs_go_ahead(
                "new conversations need one permanent proof conversation that chat cannot delete",
                f"--creation-template-sha256 {template} {CREATION_FLAG}",
            )
            return None
        say("== new conversations: certify (creates one permanent conversation)")
        certified = self.tool(
            "certify_creation.py", "certify", *args, "--template-sha256", template, CREATION_FLAG
        )
        entry = certified["creation_projects_entry"]
        self.mark("new conversations", creation_entry=entry)
        return dict(entry)

    def needs_go_ahead(self, why: str, flags: str) -> int:
        say("")
        say(f"STOPPED for your go-ahead: {why}.")
        say("Nothing is active yet. When you agree, run the same command again with:")
        say(f"  --tag {self.tag} {flags}")
        return EXIT_NEEDS_CONFIRM

    # -- one manifest ------------------------------------------------------------------------

    def seal(self, creation_entry: dict[str, Any] | None) -> None:
        """Merge everything into one manifest, config and observer policy, and check them."""
        request = self.request
        config, observer, manifest_path = (
            (self.layout.config, self.layout.etc / OBSERVER_POLICY, self.manifest_path)
            if self.plan
            else self.candidate()
        )
        if not self.say_step(f"merge everything into one runtime manifest in {self.final}"):
            if request.compact:
                say(f"would add !compact for {request.project_id} from {request.compact_evidence}")
            say(f"would validate it with {str(self.current.sha)[:12]}")
            return
        if self.final.exists():
            if not self.done("seal"):
                raise Stop(f"{self.final} exists from an unfinished run: move it away first")
            return
        manifest = json.loads(manifest_path.read_text())
        runtime_values: dict[str, object] = {}
        if creation_entry:
            module = self.load_tool("certify_creation.py")
            try:
                manifest = module.candidate_manifest(manifest, creation_entry)
            except ValueError as error:
                raise Stop(f"new conversations cannot be merged: {error}") from None
            runtime_values["session_creation_enabled"] = True
        self.final.mkdir(mode=0o750)
        self.host.chown(self.final, "root", SERVICE_USER)
        if request.compact:
            assert request.compact_evidence is not None
            evidence = self.final / f"compaction-{self.tag}.json"
            self.write_root_file(evidence, request.compact_evidence.read_bytes())
            entries = list(manifest.get("compaction_projects", []))
            entries.append(
                {
                    "project_id": request.project_id,
                    "evidence": {"path": str(evidence), "sha256": sha256(evidence)},
                }
            )
            manifest["compaction_projects"] = entries
        if creation_entry or request.compact:
            raw = (
                json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
            ).encode()
        else:
            raw = manifest_path.read_bytes()
        target = self.final / "runtime.json"
        self.write_root_file(target, raw)
        text = set_runtime(config.read_text(), {"enrollment_file": str(target), **runtime_values})
        self.write_root_file(self.final / "config.toml", text.encode())
        policy = json.loads(observer.read_text())
        if not isinstance(policy.get("runtime_enrollment_sha256"), str):
            raise Stop(f"{observer} has no runtime_enrollment_sha256 to repin")
        policy["runtime_enrollment_sha256"] = sha256(target)
        self.write_root_file(
            self.final / OBSERVER_POLICY, (json.dumps(policy, indent=2) + "\n").encode()
        )
        say("== check the manifest with the release's own loader")
        result = self.host.run(
            [str(self.release / "venv/bin/python"), "-I", "-c", MANIFEST_CHECK, str(target)],
            check=False,
        )
        if result.returncode:
            tail = (result.stderr or result.stdout).strip().splitlines()[-1:] or ["?"]
            raise Stop(f"the merged manifest is refused: {tail[0][-300:]}")
        compacting = json.loads(result.stdout or "{}")
        if request.compact and not any(
            request.project_id in projects for projects in compacting.values()
        ):
            raise Stop("the compaction evidence does not turn on !compact for this project")
        say("== validate the configuration")
        self.installer.as_service(self.release, "validate", config=self.final / "config.toml")
        self.mark("seal")

    def load_tool(self, name: str) -> Any:
        import importlib.util

        spec = importlib.util.spec_from_file_location(f"jtoz_{name[:-3]}", self.tools / name)
        if spec is None or spec.loader is None:
            raise Stop(f"{self.tools / name} cannot be loaded")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    # -- switch ------------------------------------------------------------------------------

    def switch(self, onboarding: bool) -> int:
        layout, installer = self.layout, self.installer
        live = [layout.config, layout.etc / OBSERVER_POLICY]
        if onboarding:
            live.append(self.helper_config)
        if self.plan:
            say("would wait for unfinished Zulip output")
            say("would stop the observer and the bridge, and back up the database")
            say(f"would keep {', '.join(str(p) for p in live)} for a restore")
            if onboarding:
                say(f"would install the new directory helper config and restart {DIRECTORY_UNIT}")
            say("would run enroll-runtime with the new configuration")
            say("would install the new config.toml and local-observer.json")
            say("would start the bridge, wait for /readyz, then start the observer and watch it")
            return EXIT_OK
        installer.wait_idle(IDLE_SECONDS)
        observer = OBSERVER in self.current.dropins and installer.unit_present(OBSERVER)
        observer_active = observer and installer.show(OBSERVER, "ActiveState") == "active"
        opencode_before = installer.opencode_identity()
        stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(self.host.now()))
        # The database backup runs as the service user, like an upgrade's; the files stay root's.
        layout.backups.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.host.chown(layout.backups, SERVICE_USER, SERVICE_USER)
        database = layout.backups / f"pre-project-{self.tag}-{stamp}"
        saved = layout.backups / f"pre-project-{self.tag}-{stamp}-files"
        saved.mkdir(mode=0o700)
        for path in live:
            shutil.copy2(path, saved / path.name)
        say(f"== kept the current files in {saved}")
        say("== stop the observer and the bridge")
        installer.systemctl("stop", OBSERVER, check=False)
        installer.systemctl("stop", MAIN, check=False)
        try:
            say(f"== back up the database to {database}")
            installer.backup(self.release, database)
        except Stop:
            installer.start_release(observer_active)
            raise
        try:
            if onboarding:
                say(f"== install the directory helper config and restart {DIRECTORY_UNIT}")
                helper = Path(self.state["helper_candidate"])
                self.write_root_file(self.helper_config, helper.read_bytes(), mode=0o644)
                installer.systemctl("restart", DIRECTORY_UNIT)
            say("== enroll-runtime with the new configuration")
            installer.as_service(self.release, "enroll-runtime", config=self.final / "config.toml")
            say("== install the new config.toml and local-observer.json")
            self.write_root_file(layout.config, (self.final / "config.toml").read_bytes())
            self.write_root_file(
                layout.etc / OBSERVER_POLICY, (self.final / OBSERVER_POLICY).read_bytes()
            )
            installer.systemctl("reset-failed", MAIN, OBSERVER, check=False)
            installer.start_release(observer_active)
            installer.watch(str(self.current.sha), observer_active, opencode_before)
        except Stop as failure:
            say(f"== FAILED: {failure}")
            self.restore(saved, live, onboarding, observer_active)
            installer.record(
                {"action": "project-restored", "project": self.request.project_id, "tag": self.tag}
            )
            say(f"RESTORED the previous configuration from {saved}; the database is in {database}")
            return EXIT_ROLLED_BACK
        self.mark("switched", saved=str(saved))
        installer.record(
            {
                "action": "project",
                "project": self.request.project_id,
                "tag": self.tag,
                "connected": onboarding,
                "features": self.request.features(),
                "saved": str(saved),
            }
        )
        project = self.request.project_id
        say(
            f"DONE: {project} is connected. The previous files are in {saved}; copy them back "
            "and restart to undo."
            if onboarding
            else f"DONE: {project} is updated. The previous files are in {saved}; copy them "
            "back and restart to undo."
        )
        return EXIT_OK

    def restore(self, saved: Path, live: list[Path], onboarding: bool, observer: bool) -> None:
        installer = self.installer
        say("== restore the previous files")
        installer.systemctl("stop", OBSERVER, check=False)
        installer.systemctl("stop", MAIN, check=False)
        for path in live:
            self.write_root_file(
                path,
                (saved / path.name).read_bytes(),
                mode=0o644 if path == self.helper_config else 0o640,
            )
        if onboarding:
            installer.systemctl("restart", DIRECTORY_UNIT, check=False)
        installer.systemctl("reset-failed", MAIN, OBSERVER, check=False)
        installer.start_release(observer)


def connect_project(installer: Installer, args: argparse.Namespace, here: Path) -> int:
    """`install.py project` from the command line: find the release's tools, then run."""
    if not args.project_id:
        raise Stop("name the project: install.py project <project-id>")
    current = installed(installer.layout)
    if (here / "SHA256SUMS").is_file():
        bundle = read_bundle(here)
        if current.present and bundle.sha != current.sha:
            raise Stop(
                f"this bundle is release {bundle.sha[:12]} but the bridge runs "
                f"{str(current.sha)[:12]}: use the installed release's bundle"
            )
    # The bundle's ops/, then the release's; never loose copies beside the installed install.py,
    # which can be older than the release in use.
    places = [here / "ops"]
    if current.present:
        places.append(installer.layout.releases / str(current.sha) / "ops")
    if here.resolve() != installer.layout.prefix.resolve():
        places.append(here)  # a source checkout's ops/server
    tools = next((p for p in places if (p / "onboard_root.py").is_file()), None)
    if tools is None:
        raise Stop("onboard_root.py is not here: run this inside the installed release's bundle")
    request = ProjectRequest(
        project_id=args.project_id,
        tag=args.tag,
        session_id=args.session,
        directory=args.directory,
        native_project_id=args.native_project,
        locale=args.locale,
        new_conversations=args.new_conversations,
        permissions=args.permissions,
        template_sha256=args.creation_template_sha256,
        confirm_create=args.confirm_create,
        subagents=args.subagents,
        lineage_target=args.lineage_target,
        lineage_plan_sha256=args.lineage_plan_sha256,
        confirm_prompts=args.confirm_prompts,
        compact=args.compact,
        compact_evidence=args.compact_evidence,
        stage_only=args.stage_only,
    )
    return ProjectSetup(installer, request, tools=tools).run()


# -- status ------------------------------------------------------------------------------------

# What each journal code means, whether it is part of normal running, and what to do when it
# is not. Codes are matched as the first word of a journal line; `reason=` values too.
JOURNAL_CODES: dict[str, tuple[str, str | None]] = {
    "work_deferred": ("work put off and read again a moment later", None),
    "root_watch_lost": (
        "the bridge lost its watch on a conversation (it reconnects by itself)",
        None,
    ),
    "root_watch_restored": ("the watch on a conversation came back", None),
    "upstream_rejected_request": (
        "OpenCode refused one request; the bridge tries again (0-2 an hour is usual)",
        None,
    ),
    "native_execution_proof_detail": ("a routine check of a conversation's rules", None),
    "restart_pause_released": ("topics picked up again after a restart", None),
    "zulip_change_paused": (
        "a Zulip change paused the topics it touches until it is read again",
        None,
    ),
    "observer_plugin_changed": (
        "an approved OpenCode plugin changed and the bridge refuses to run with it",
        "read the plugin, then: sudo /opt/jt-oz-bridge/install.py approve-plugin",
    ),
    "runtime_component_failed": (
        "a part of the bridge failed",
        "journalctl -u jt-oz-bridge --since -1h",
    ),
    "creation_restore_deferred": (
        "a new conversation could not be restored yet",
        "journalctl -u jt-oz-bridge --since -1h | grep creation_restore",
    ),
    "Traceback": ("a program error", "journalctl -u jt-oz-bridge --since -1h"),
}
# More of these in one hour than this is worth a look.
USUAL_PER_HOUR = {"upstream_rejected_request": 2, "root_watch_lost": 3}
DISK_ADVICE = 12 * 1024**3
DISK_LOW = 2 * 1024**3
EXIT_NEEDS_ACTION = 4
STANDBY = "jt-oz-bridge-standby.service"
RETRY_TIMER = "jt-oz-bridge-retry.timer"


@dataclass
class Finding:
    level: str  # "ok", "note" or "problem"
    text: str
    command: str | None = None
    # (template, values) for a text whose wording is too short to be matched in MESSAGES.
    wording: tuple[str, tuple[object, ...]] | None = None


@dataclass
class StatusReport:
    """Read-only answers to "is the bridge all right, and if not, what do I run?"."""

    installer: Installer
    findings: list[tuple[str, Finding]] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)
    # Zulip's names for the channels and people, for a person reading it (never in --json).
    show_names: bool = False

    def add(
        self,
        section: str,
        level: str,
        text: str,
        command: str | None = None,
        *,
        wording: tuple[str, tuple[object, ...]] | None = None,
    ) -> None:
        self.findings.append((section, Finding(level, text, command, wording)))

    @property
    def layout(self) -> Layout:
        return self.installer.layout

    @property
    def host(self) -> Host:
        return self.installer.host

    def collect(self) -> StatusReport:
        current = self.release()
        if current is None:
            return self
        config = self.configuration()
        self.services()
        self.opencode(config)
        self.zulip(config)
        self.plugins(config)
        self.projects(config)
        self.database()
        self.journal()
        self.disk()
        return self

    def release(self) -> str | None:
        try:
            current = installed(self.layout)
        except Stop as stop:
            self.add("release", "problem", str(stop))
            return None
        if not current.present:
            self.add("release", "problem", "jt-oz-bridge is not installed", "sudo ./install.py")
            return None
        sha = str(current.sha)
        version = release_version(self.layout.releases / sha)
        self.facts["release"] = {"sha256": sha, "version": version}
        self.add("release", "ok", f"running {version or 'an unknown version'} ({sha[:12]})")
        previous = rollback_target(self.layout, sha)
        if previous:
            self.facts["release"]["rollback_to"] = previous
            self.add(
                "release",
                "ok",
                f"rollback goes back to {previous[:12]}: sudo /opt/jt-oz-bridge/install.py rollback",
            )
        return sha

    def configuration(self) -> dict[str, Any]:
        if not self.layout.config.is_file():
            self.add("configuration", "problem", f"{self.layout.config} is missing")
            return {}
        if tomllib is None:
            self.add("configuration", "note", "Python 3.11 or newer is needed to read the settings")
            return {}
        try:
            return tomllib.loads(self.layout.config.read_text())
        except (OSError, ValueError) as error:
            self.add(
                "configuration",
                "problem",
                f"{self.layout.config} cannot be read ({type(error).__name__})",
                f"sudo -u {SERVICE_USER} /usr/local/bin/jt-oz-bridge --config "
                f"{self.layout.config} validate",
            )
            return {}

    def services(self) -> None:
        show = self.installer.show
        for unit, name in ((MAIN, "the bridge"), (OBSERVER, "the local observer")):
            state = show(unit, "ActiveState")
            restarts = show(unit, "NRestarts") or "0"
            self.facts.setdefault("services", {})[unit] = {"state": state, "restarts": restarts}
            if state == "active":
                self.add(
                    "services",
                    "ok" if restarts == "0" else "note",
                    f"{name} is running"
                    if restarts == "0"
                    else f"{name} is running, restarted {restarts} time(s) by systemd",
                )
            elif unit == OBSERVER and not self.installer.unit_present(unit):
                self.add("services", "note", "the local observer is not installed")
            else:
                self.add(
                    "services",
                    "problem",
                    f"{name} is {state or 'unknown'}",
                    f"sudo journalctl -u {unit} -n 50; then: sudo systemctl start {unit}",
                    wording=("{0} is {1}", (name, state or "unknown")),
                )
        ready = self.host.ready(self.layout.readyz)
        self.facts["ready"] = ready
        if ready:
            self.add("services", "ok", "the bridge answers /readyz as ready")
        elif show(MAIN, "ActiveState") == "active":
            self.add(
                "services",
                "problem",
                "the bridge runs but is not ready",
                "sudo journalctl -u jt-oz-bridge -n 50",
            )
        if self.installer.unit_present(STANDBY) and show(STANDBY, "ActiveState") == "active":
            self.add(
                "services", "note", "the stand-in is answering topics while the bridge is down"
            )
        if self.installer.unit_present(RETRY_TIMER):
            if show(RETRY_TIMER, "ActiveState") == "active":
                self.add("services", "ok", "the five-minute restart timer is on")
            else:
                self.add(
                    "services",
                    "note",
                    "the five-minute restart timer is off, so a bridge systemd gave up on stays down",
                    f"sudo systemctl enable --now {RETRY_TIMER}",
                )

    def opencode(self, config: dict[str, Any]) -> None:
        backends = [b for b in config.get("opencode_backends") or [] if b.get("enabled", True)]
        if self.installer.unit_present("opencode.service"):
            state = self.installer.show("opencode.service", "ActiveState")
            if state != "active":
                # Starting OpenCode is the operator's call; the installer never does it.
                self.add("opencode", "problem", f"the OpenCode service is {state}")
        if not backends:
            self.add("opencode", "note", "no OpenCode server is configured yet")
            return
        for backend in backends:
            # Only reachability is reported: never the address, port or credentials.
            parsed = urllib.parse.urlsplit(str(backend.get("base_url") or ""))
            reachable = bool(parsed.hostname) and self.host.listening(
                str(parsed.hostname), parsed.port or (443 if parsed.scheme == "https" else 80)
            )
            name = backend.get("id")
            if reachable:
                self.add("opencode", "ok", f"OpenCode server {name} is listening")
            else:
                self.add(
                    "opencode",
                    "problem",
                    f"OpenCode server {name} does not answer; the bridge waits for it",
                    "check the OpenCode service on its host (the bridge never starts it)",
                )

    def zulip(self, config: dict[str, Any]) -> None:
        realms = [r for r in config.get("zulip_realms") or [] if r.get("enabled", True)]
        if not realms:
            self.add(
                "zulip",
                "problem",
                "Zulip is not connected yet",
                "sudo /opt/jt-oz-bridge/install.py zulip",
            )
            return
        for realm in realms:
            people = len(realm.get("allowed_user_ids") or [])
            channels = len(realm.get("allowed_channel_ids") or [])
            text = f"Zulip {realm.get('id')}: {channels} channel(s), {people} allowed person(s)"
            reference = str(realm.get("api_key_ref") or "")
            if reference.startswith("file:"):
                key = Path(reference[len("file:") :])
                try:
                    present = key.stat().st_size > 0  # stat only; the key is never read here
                except OSError:
                    present = False
                if not present:
                    self.add(
                        "zulip",
                        "problem",
                        text + "; the bot's key file is missing or empty",
                        "sudo /opt/jt-oz-bridge/install.py zulip",
                    )
                    continue
            if not channels or not people:
                self.add(
                    "zulip",
                    "problem",
                    text + "; nobody can use it yet",
                    "sudo /opt/jt-oz-bridge/install.py zulip",
                )
            else:
                self.add("zulip", "ok", text)
        if not self.show_names:
            return
        # Only for a person reading it: the key is read to ask Zulip for names, never shown.
        users = [u for r in realms for u in r.get("allowed_user_ids") or []]
        channels_ = [c for r in realms for c in r.get("allowed_channel_ids") or []]
        names = lookup_names(self.host, config, users, channels_)
        if names.users or names.channels:
            listed = ", ".join(names.channel(c) for c in channels_)
            self.add("zulip", "ok", f"channels: {listed}")
            self.add("zulip", "ok", f"allowed people: {', '.join(names.user(u) for u in users)}")
        if names.note:
            self.add("zulip", "note", names.note)

    def plugins(self, config: dict[str, Any]) -> None:
        backends = config.get("opencode_backends") or []
        if not any(b.get("observer_plugins") for b in backends):
            return
        # plugin_candidates never writes in plan mode.
        probe = Installer(self.layout, self.host, plan=True)
        found, blocked = probe.plugin_candidates(backends)
        changed = [p for p in found if p["old"]]
        new = [p for p in found if not p["old"]]
        for plugin in changed:
            self.add(
                "plugins",
                "problem",
                f"OpenCode plugin {plugin['id']} changed since it was approved; "
                "the bridge refuses to start with it",
                "read it, then: sudo /opt/jt-oz-bridge/install.py approve-plugin",
            )
        for plugin in new:
            self.add(
                "plugins",
                "problem",
                f"a new OpenCode plugin {plugin['path'].name} is not approved",
                "read it, then: sudo /opt/jt-oz-bridge/install.py approve-plugin",
            )
        for line in blocked:
            self.add("plugins", "problem", f"OpenCode plugin: {line}")
        if not found and not blocked:
            self.add("plugins", "ok", "every approved OpenCode plugin still has its approved bytes")

    def projects(self, config: dict[str, Any]) -> None:
        runtime = config.get("runtime") or {}
        manifest = runtime.get("enrollment_file")
        if not runtime.get("enabled") or not manifest:
            self.add(
                "projects",
                "note",
                "no OpenCode conversation is connected yet (no runtime manifest)",
            )
            return
        if not Path(str(manifest)).is_file():
            self.add("projects", "problem", f"the runtime manifest {manifest} is missing")
            return
        result = self.host.run(
            [str(self.layout.cli), "--config", str(self.layout.config), "access", "--json"],
            check=False,
        )
        try:
            access = json.loads(result.stdout).get("access") or {}
        except ValueError:
            access = {}
        if not access:
            self.add(
                "projects",
                "note",
                "the observer did not answer, so the projects' features are not listed",
                "sudo systemctl status jt-oz-observer",
            )
            return
        listed = []
        for project in access.get("projects") or []:
            on = [
                label
                for key, label in (
                    ("new_conversations", "new conversations"),
                    ("subagents", "subagents"),
                    ("compact", "!compact"),
                )
                if project.get(key)
            ]
            if access.get("file_returns"):
                on.append("file returns")
            if access.get("schedules"):
                on.append("schedules")
            roots = len(project.get("roots") or [])
            name, features = project.get("project_id"), ", ".join(on) or "chat only"
            listed.append({"project": name, "roots": roots, "features": on})
            self.add(
                "projects",
                "ok",
                f"{name}: {roots} conversation(s); {features}"
                if project.get("enabled", True)
                else f"{name} (off): {roots} conversation(s); {features}",
            )
        self.facts["projects"] = listed

    def database(self) -> None:
        path = self.installer.sqlite_database()
        if path is None or not path.is_file():
            return
        connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        counts: dict[str, int] = {}
        try:
            for name, query in (
                ("output_owed", UNFINISHED_OUTPUT),
                ("working", OPEN_WORK),
                ("held", "SELECT count(*) FROM actions WHERE state = 'held'"),
                ("unclear", "SELECT count(*) FROM actions WHERE state = 'ambiguous'"),
                (
                    "paused_topics",
                    "SELECT count(*) FROM bindings WHERE state = 'active' AND dispatch_paused",
                ),
                (
                    "gaps_today",
                    "SELECT count(*) FROM audit_events WHERE event = 'transcript.gap' "
                    f"AND created_at > {self.host.now() - 86400}",
                ),
            ):
                try:
                    counts[name] = int(connection.execute(query).fetchone()[0])
                except sqlite3.OperationalError:
                    continue
        finally:
            connection.close()
        self.facts["database"] = counts
        self.add(
            "work",
            "ok",
            f"{counts.get('working', 0)} message(s) being worked on, "
            f"{counts.get('output_owed', 0)} reply part(s) still to send to Zulip",
        )
        if counts.get("held"):
            self.add(
                "work",
                "note",
                f"{counts['held']} message(s) wait in paused topics until someone there "
                "continues them (the bridge never does that for them)",
                "sudo /usr/local/bin/jt-oz-bridge topics",
            )
        if counts.get("paused_topics"):
            self.add(
                "work",
                "note",
                f"{counts['paused_topics']} topic(s) are paused (`!go` there continues them)",
                "sudo /usr/local/bin/jt-oz-bridge topics",
            )
        if counts.get("unclear"):
            self.add(
                "work",
                "note",
                f"{counts['unclear']} message(s) may or may not have reached OpenCode; "
                "the topic asks the person to check",
                "sudo /usr/local/bin/jt-oz-bridge topics",
            )
        if counts.get("gaps_today"):
            self.add(
                "work",
                "note",
                f"{counts['gaps_today']} time(s) today part of a conversation could not be "
                "read back; that topic says how to reconnect",
                "sudo /usr/local/bin/jt-oz-bridge topics",
            )

    def journal(self) -> None:
        text = self.host.run(
            [
                "journalctl",
                "-u",
                MAIN,
                "-u",
                OBSERVER,
                "--since",
                "-1h",
                "-o",
                "cat",
                "--no-pager",
            ],
            check=False,
        ).stdout
        seen: dict[str, int] = {}
        for line in text.splitlines():
            words = line.split()
            if not words:
                continue
            codes = {words[0].rstrip(":")}
            codes.update(w.split("=", 1)[1] for w in words[1:] if w.startswith("reason="))
            for code in codes & JOURNAL_CODES.keys():
                seen[code] = seen.get(code, 0) + 1
        self.facts["journal_last_hour"] = seen
        if not seen:
            self.add("last hour", "ok", "nothing worth noting in the journal")
        for code, count in sorted(seen.items()):
            meaning, command = JOURNAL_CODES[code]
            lost = code == "root_watch_lost" and count > seen.get("root_watch_restored", 0)
            many = count > USUAL_PER_HOUR.get(code, count)
            if command:
                self.add(
                    "last hour",
                    "problem",
                    f"{code} x{count}: {meaning}",
                    command,
                    wording=("{0} x{1}: {2}", (code, count, meaning)),
                )
            elif lost or many:
                self.add(
                    "last hour",
                    "note",
                    f"{code} x{count}: {meaning}; "
                    + ("not every watch came back yet" if lost else "more than usual"),
                    "sudo journalctl -u jt-oz-bridge --since -1h | grep " + code,
                )
            else:
                self.add("last hour", "ok", f"{code} x{count}: {meaning} (normal)")

    def disk(self) -> None:
        free = self.host.disk_free(self.layout.state if self.layout.state.exists() else Path("/"))
        self.facts["disk_free_bytes"] = free
        gib = free / 1024**3
        if free < DISK_LOW:
            self.add(
                "disk",
                "problem",
                f"only {gib:.1f} GiB free: the database and backups need room",
                f"du -sh {self.layout.backups}/* | sort -h | tail",
            )
        elif free < DISK_ADVICE:
            self.add(
                "disk",
                "note",
                f"{gib:.1f} GiB free; keep at least 12 GiB for upgrades and backups",
                f"du -sh {self.layout.backups}/* | sort -h | tail",
            )
        else:
            self.add("disk", "ok", f"{gib:.0f} GiB free")

    @property
    def needs_action(self) -> bool:
        return any(finding.level == "problem" for _, finding in self.findings)

    def as_json(self) -> str:
        return json.dumps(
            {
                "healthy": not self.needs_action,
                "facts": self.facts,
                "findings": [
                    {
                        "section": section,
                        "level": finding.level,
                        "text": finding.text,
                        "command": finding.command,
                    }
                    for section, finding in self.findings
                ],
            },
            sort_keys=True,
        )

    def as_text(self) -> str:
        """The findings in the operator's language; the JSON keeps them in English."""
        marks = {"ok": "  ok ", "note": "  !  ", "problem": "  X  "}
        lines: list[str] = []
        section = None
        for name, finding in self.findings:
            if name != section:
                lines.append(tr("{0}:", name))
                section = name
            text = tr(finding.wording[0], *finding.wording[1]) if finding.wording else finding.text
            lines.append(marks[finding.level] + localize(text))
            if finding.command and finding.level != "ok":
                lines.append("       " + localize(f"next: {finding.command}"))
        problems = sum(1 for _, f in self.findings if f.level == "problem")
        lines.append("")
        lines.append(
            localize("All is well.")
            if not problems
            else localize(f"{problems} thing(s) need you: run the 'next:' command under each X.")
        )
        return "\n".join(lines)


def release_version(release: Path) -> str | None:
    """The jt-oz-bridge version installed in a release venv, from its dist-info name."""
    for info in sorted(release.glob("venv/lib/python3*/site-packages/jt_oz_bridge-*.dist-info")):
        return info.name[len("jt_oz_bridge-") : -len(".dist-info")]
    return None


def rollback_target(layout: Layout, current: str) -> str | None:
    """The release `rollback` would go back to, if the last upgrade is still undoable."""
    if not layout.history.is_file():
        return None
    entries = []
    for line in layout.history.read_text().splitlines():
        try:
            entries.append(json.loads(line))
        except ValueError:
            continue
    upgrades = [e for e in entries if e.get("action") in ("upgrade", "rollback")]
    if not upgrades:
        return None
    last = upgrades[-1]
    if (
        last.get("action") != "upgrade"
        or last.get("new") != current
        or last.get("schema_before") != last.get("schema_after")
        or not (layout.releases / str(last.get("old")) / "venv/bin/jt-oz-bridge").is_file()
    ):
        return None
    return str(last["old"])


def show_status(installer: Installer, as_json: bool) -> int:
    report = StatusReport(installer, show_names=installer.names and not as_json).collect()
    say_raw(report.as_json() if as_json else report.as_text())
    return EXIT_NEEDS_ACTION if report.needs_action else EXIT_OK


# -- topics and access, with names ---------------------------------------------------------------
TOPIC_STATES = {
    "active_record": "connected",
    "creating": "being created",
    "stale": "stale",
    "inactive": "unbound",
}


def observer_listing(installer: Installer, command: list[str]) -> dict[str, Any] | None:
    """The installed observer CLI's --json answer, or None when it gives none."""
    layout = installer.layout
    result = installer.host.run(
        [str(layout.cli), "--config", str(layout.config), *command, "--json"], check=False
    )
    try:
        answer = json.loads(result.stdout)
    except ValueError:
        return None
    return answer if isinstance(answer, dict) else None


def listing_failed(answer: dict[str, Any] | None) -> int:
    codes = ", ".join(
        str(issue.get("code")) for issue in (answer or {}).get("issues") or [] if issue.get("code")
    )
    say(f"the local observer gave no answer ({codes or 'no reply'})")
    say(tr("next: {0}", "sudo systemctl status jt-oz-observer"))
    return EXIT_NEEDS_ACTION


NO_TIME = "-"


def when(value: object) -> str:
    if not isinstance(value, (int, float)) or not value:
        return NO_TIME
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(float(value)))


def show_topics(
    installer: Installer, project: str | None, channel: int | None, include_all: bool
) -> int:
    """`jt-oz-bridge topics` with Zulip's channel names; topic and title as the bridge keeps them."""
    command = ["topics"]
    if project:
        command += ["--project", project]
    if channel is not None:
        command += ["--channel", str(channel)]
    if include_all:
        command += ["--all"]
    answer = observer_listing(installer, command)
    if answer is None or answer.get("status") == "error":
        return listing_failed(answer)
    topics = answer.get("topics") or []
    names = ZulipNames()
    if installer.names and topics:
        config = read_config(installer.layout)
        names = lookup_names(installer.host, config, [], [t.get("channel_id") for t in topics])
    say("Zulip channels and topics")
    if not topics:
        say("no topic matches")
    current = None
    for topic in topics:
        if topic.get("channel_id") != current:
            current = topic.get("channel_id")
            say_raw("")
            say_raw(tr_data("channel {0}", names.channel(current)))
        state = localize(TOPIC_STATES.get(str(topic.get("state")), str(topic.get("state"))))
        paused = "  " + localize("paused") if topic.get("paused") else ""
        say_raw(f"  {clean_name(topic.get('topic'), 160)}  [{state}]{paused}")
        say_raw(
            tr_data(
                "    conversation {0}: {1}",
                clean_name(topic.get("session_id"), 255),
                clean_name(topic.get("title"), 120) or "-",
            )
        )
        say_raw(tr_data("    project {0}", clean_name(topic.get("project_id"), 255)))
        say_raw(
            tr_data(
                "    last activity {0}, created {1}",
                when(topic.get("last_activity_at")),
                when(topic.get("created_at")),
            )
        )
        waiting = {k: v for k, v in (topic.get("counts") or {}).items() if v}
        if waiting:
            listed = ", ".join(f"{clean_name(k)} {int(v)}" for k, v in sorted(waiting.items()))
            say_raw(tr_data("    waiting: {0}", listed))
    if names.note:
        say("note: " + names.note)
    return EXIT_OK


def show_access(installer: Installer, project: str | None) -> int:
    """`jt-oz-bridge access` with Zulip's names; no directory, address or email."""
    answer = observer_listing(installer, ["access"] + (["--project", project] if project else []))
    access = (answer or {}).get("access")
    if answer is None or answer.get("status") == "error" or not isinstance(access, dict):
        return listing_failed(answer)
    bot = access.get("bot") or {}
    users = list(access.get("allowed_user_ids") or [])
    users += [g.get("user_id") for g in access.get("grants") or []]
    users += [bot[k] for k in ("user_id", "owner_id") if bot.get(k)]
    channels = [c.get("channel_id") for c in access.get("channels") or []]
    names = ZulipNames()
    if installer.names:
        names = lookup_names(installer.host, read_config(installer.layout), users, channels)
    none = localize("none")
    say("Who can use jt-oz-bridge")
    say_raw(tr_data("Zulip server {0}", clean_name(access.get("realm_id"), 255)))
    if bot:
        say_raw(
            tr_data(
                "  bot {0}, owned by {1}, Zulip {2} (feature level {3})",
                names.user(bot.get("user_id")),
                names.user(bot.get("owner_id")),
                clean_name(bot.get("zulip_version")),
                int(bot.get("feature_level") or 0),
            )
        )
    allowed = ", ".join(names.user(u) for u in access.get("allowed_user_ids") or []) or none
    say_raw(tr_data("  allowed people: {0}", allowed))
    say("  channels:")
    for entry in access.get("channels") or []:
        offered = ", ".join(clean_name(p, 255) for p in entry.get("projects") or [])
        channel = names.channel(entry.get("channel_id"))
        if offered:
            say_raw(tr_data("    {0}: only {1}", channel, offered))
        else:
            say_raw(tr_data("    {0}: every project", channel))
    if not access.get("channels"):
        say_raw("    " + none)
    say("roles per project:")
    for grant in access.get("grants") or []:
        say_raw(
            tr_data(
                "  {0}: {1}, roles {2}",
                clean_name(grant.get("project_id"), 255),
                names.user(grant.get("user_id")),
                ", ".join(clean_name(r) for r in grant.get("roles") or []),
            )
        )
    if not access.get("grants"):
        say_raw("  " + none)
    say("projects:")
    for entry in access.get("projects") or []:
        name = clean_name(entry.get("project_id"), 255)
        backend = clean_name(entry.get("backend_id"), 255)
        if entry.get("enabled", True):
            say_raw(tr_data("  {0}, OpenCode server {1}", name, backend))
        else:
            say_raw(tr_data("  {0}, OpenCode server {1} (off)", name, backend))
        roots = entry.get("roots") or []
        on = [
            localize(label)
            for flag, label in (
                (entry.get("new_conversations"), "new conversations"),
                (entry.get("fork_topics"), "fork topics"),
                (entry.get("subagents"), "subagents"),
                (entry.get("compact"), "!compact"),
                (access.get("file_returns"), "file returns"),
                (any(r.get("generated_returns") for r in roots), "automatic returns"),
                (access.get("schedules"), "schedules"),
            )
            if flag
        ]
        separator = LIST_SEPARATOR.get(LANGUAGE, ", ")
        say_raw(tr_data("    on: {0}", separator.join(on) or localize("chat only")))
        for root in roots:
            say_raw(
                tr_data(
                    "    conversation {0}: {1} operation(s) the bridge may ask OpenCode for",
                    clean_name(root.get("session_id"), 255),
                    len(root.get("operations") or []),
                )
            )
    if not access.get("projects"):
        say_raw("  " + none)
    if names.note:
        say("note: " + names.note)
    return EXIT_OK


def read_config(layout: Layout) -> dict[str, Any]:
    if tomllib is None or not layout.config.is_file():
        return {}
    try:
        return tomllib.loads(layout.config.read_text())
    except (OSError, ValueError):
        return {}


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


# -- messages ----------------------------------------------------------------------------------
# Every message an operator reads, by its English wording: (Traditional Chinese, Japanese).
# `{0}` and so on are the same values in every language; commands, keys, IDs and code names
# inside them stay as they are. A message missing here is said in English.
MESSAGES: dict[str, tuple[str, str]] = {
    # names from Zulip
    "names are shown only when one Zulip server is set up; IDs only": (
        "只有設定一個 Zulip 伺服器時才顯示名稱；只列 ID",
        "名前は Zulip サーバーが 1 つのときだけ表示します。ID のみ表示します",
    ),
    "Zulip names are not shown (the bot's key cannot be read); IDs only": (
        "未顯示 Zulip 名稱（讀不到 bot 的金鑰）；只列 ID",
        "Zulip の名前は表示しません（ボットのキーを読めません）。ID のみ表示します",
    ),
    "Zulip names are not shown ({0}); IDs only": (
        "未顯示 Zulip 名稱（{0}）；只列 ID",
        "Zulip の名前は表示しません（{0}）。ID のみ表示します",
    ),
    "channels: {0}": ("頻道：{0}", "チャンネル：{0}"),
    "allowed people: {0}": ("允許的人：{0}", "許可された人：{0}"),
    # topics and access
    "the local observer gave no answer ({0})": (
        "本機觀察服務（observer）沒有回應（{0}）",
        "ローカルのオブザーバーから応答がありません（{0}）",
    ),
    "no reply": ("沒有回覆", "応答なし"),
    "topics takes one --channel, by its ID": (
        "topics 只接受一個 --channel，用它的 ID",
        "topics の --channel は 1 つだけで、ID で指定します",
    ),
    "Zulip channels and topics": ("Zulip 頻道與話題", "Zulip のチャンネルとトピック"),
    "no topic matches": ("沒有符合的話題", "該当するトピックはありません"),
    "channel {0}": ("頻道 {0}", "チャンネル {0}"),
    "connected": ("已連接", "接続済み"),
    "being created": ("建立中", "作成中"),
    "unbound": ("已解除", "解除済み"),
    "paused": ("已暫停", "一時停止中"),
    "conversation {0}: {1}": ("對話 {0}：{1}", "会話 {0}：{1}"),
    "project {0}": ("專案 {0}", "プロジェクト {0}"),
    "last activity {0}, created {1}": (
        "最近活動 {0}，建立於 {1}",
        "最終アクティビティ {0}、作成 {1}",
    ),
    "waiting: {0}": ("等待中：{0}", "待機中：{0}"),
    "Who can use jt-oz-bridge": ("誰可以使用 jt-oz-bridge", "jt-oz-bridge を使える人"),
    "Zulip server {0}": ("Zulip 伺服器 {0}", "Zulip サーバー {0}"),
    "bot {0}, owned by {1}, Zulip {2} (feature level {3})": (
        "bot {0}，擁有者 {1}，Zulip {2}（feature level {3}）",
        "ボット {0}、所有者 {1}、Zulip {2}（feature level {3}）",
    ),
    "channels:": ("頻道：", "チャンネル："),
    "{0}: only {1}": ("{0}：只有 {1}", "{0}：{1} のみ"),
    "{0}: every project": ("{0}：所有專案", "{0}：すべてのプロジェクト"),
    "roles per project:": ("各專案的角色：", "プロジェクトごとのロール："),
    "{0}: {1}, roles {2}": ("{0}：{1}，角色 {2}", "{0}：{1}、ロール {2}"),
    "projects:": ("專案：", "プロジェクト："),
    "{0}, OpenCode server {1}": ("{0}，OpenCode 伺服器 {1}", "{0}、OpenCode サーバー {1}"),
    "{0}, OpenCode server {1} (off)": (
        "{0}，OpenCode 伺服器 {1}（關閉）",
        "{0}、OpenCode サーバー {1}（オフ）",
    ),
    "fork topics": ("分叉話題", "フォークトピック"),
    "automatic returns": ("自動回傳", "自動返送"),
    "on: {0}": ("已開啟：{0}", "有効：{0}"),
    "conversation {0}: {1} operation(s) the bridge may ask OpenCode for": (
        "對話 {0}：橋接可以請 OpenCode 做 {1} 種操作",
        "会話 {0}：ブリッジが OpenCode に依頼できる操作は {1} 種類",
    ),
    # words used inside other messages
    "on": ("開", "オン"),
    "off": ("關", "オフ"),
    "none": ("無", "なし"),
    "not yet": ("尚未", "まだ"),
    "an unknown version": ("不明的版本", "不明なバージョン"),
    "the bridge": ("橋接", "ブリッジ"),
    "the local observer": ("本機觀察服務（observer）", "ローカルのオブザーバー"),
    "inactive": ("未執行", "停止中"),
    "failed": ("失敗", "失敗"),
    "unknown": ("不明", "不明"),
    "activating": ("啟動中", "起動中"),
    "deactivating": ("停止中", "停止処理中"),
    "release": ("版本", "リリース"),
    "configuration": ("設定", "設定"),
    "services": ("服務", "サービス"),
    "opencode": ("OpenCode", "OpenCode"),
    "zulip": ("Zulip", "Zulip"),
    "plugins": ("外掛", "プラグイン"),
    "projects": ("專案", "プロジェクト"),
    "work": ("工作", "作業"),
    "last hour": ("最近一小時", "直近 1 時間"),
    "disk": ("磁碟", "ディスク"),
    "connect it": ("連接", "接続"),
    "new conversations": ("開新對話", "新しい会話"),
    "subagents": ("子 agent", "サブエージェント"),
    "file returns": ("檔案回傳", "ファイル返送"),
    "schedules": ("排程", "スケジュール"),
    "chat only": ("只有聊天", "チャットのみ"),
    "offline bundle": ("離線套件包", "オフラインバンドル"),
    "online": ("線上", "オンライン"),
    "no schema change": ("沒有資料庫結構變更", "スキーマの変更なし"),
    "the new schema": ("新的資料庫結構", "新しいスキーマ"),
    "migrate {0} -> {1}": ("遷移 {0} -> {1}", "移行 {0} -> {1}"),
    "onboard": ("納管", "登録"),
    "prepare": ("準備", "準備"),
    "directory": ("目錄", "ディレクトリ"),
    "probe helper": ("探測小幫手", "プローブ用ヘルパー"),
    "probe": ("探測", "プローブ"),
    "cleanup": ("清理", "後片付け"),
    "seal": ("封存", "封印"),
    "switched": ("切換", "切り替え"),
    "Projects": ("專案", "プロジェクト"),
    "Connected to OpenCode": ("連接 OpenCode", "OpenCode との接続"),
    "Language and time": ("語言與時間", "言語と時刻"),
    "Keeping data": ("資料保留", "データの保存"),
    "Limits": ("上限", "上限"),
    "Other": ("其他", "その他"),
    # formats too short to be matched; callers name them with tr()
    "{0}:": ("{0}：", "{0}："),
    "{0} is {1}": ("{0}狀態為 {1}", "{0}の状態は {1}"),
    "{0} x{1}: {2}": ("{0} x{1}：{2}", "{0} x{1}：{2}"),
    "{0}: {1}; {2}": ("{0}：{1}；{2}", "{0}：{1}。{2}"),
    "  {0:2}. {1} = {2}  ({3})": ("  {0:2}. {1} = {2}  （{3}）", "  {0:2}. {1} = {2}  （{3}）"),
    "  {0}: {1} ({2})": ("  {0}：{1}（{2}）", "  {0}：{1}（{2}）"),
    "  {0}: {1}": ("  {0}：{1}", "  {0}：{1}"),
    # the run
    "STOPPED: {0}": ("已停止：{0}", "中止しました：{0}"),
    "run it as root (sudo)": ("請用 root 執行（sudo）", "root で実行してください（sudo）"),
    "systemd is not running on this host": (
        "這台主機沒有在執行 systemd",
        "このホストでは systemd が動いていません",
    ),
    "note: {0} is not a certified architecture": (
        "注意：{0} 不是驗證過的架構",
        "注意：{0} は認定済みのアーキテクチャではありません",
    ),
    "jt-oz-bridge {0}: python {1}, {2}, {3}": (
        "jt-oz-bridge {0}：python {1}，{2}，{3}",
        "jt-oz-bridge {0}：python {1}、{2}、{3}",
    ),
    "bundle needs --{0}": ("bundle 需要 --{0}", "bundle には --{0} が必要です"),
    "--with-python needs uv on this machine": (
        "--with-python 需要這台機器上有 uv",
        "--with-python にはこのマシンの uv が必要です",
    ),
    "--with-uv needs uv on this machine": (
        "--with-uv 需要這台機器上有 uv",
        "--with-uv にはこのマシンの uv が必要です",
    ),
    "{0} now installs without network; carry the whole directory to the host": (
        "{0} 現在不需網路就能安裝；把整個目錄帶到目標主機",
        "{0} はネットワークなしでインストールできるようになりました。ディレクトリごとホストへ運んでください",
    ),
    "{0} is not a jt_oz_bridge wheel": (
        "{0} 不是 jt_oz_bridge 的 wheel",
        "{0} は jt_oz_bridge の wheel ではありません",
    ),
    "{0} already exists": ("{0} 已經存在", "{0} はすでに存在します"),
    "{0} failed ({1}): {2}": ("{0} 失敗（{1}）：{2}", "{0} が失敗しました（{1}）：{2}"),
    # the bundle and the release
    "{0} is missing: run this inside an unpacked release bundle": (
        "缺少 {0}：請在解開的版本安裝包裡執行",
        "{0} がありません：展開したリリースバンドルの中で実行してください",
    ),
    "{0} does not match SHA256SUMS: fetch the bundle again": (
        "{0} 與 SHA256SUMS 不符：請重新下載安裝包",
        "{0} が SHA256SUMS と一致しません：バンドルを取得し直してください",
    ),
    "the bundle must hold exactly one jt_oz_bridge wheel": (
        "安裝包裡必須剛好有一個 jt_oz_bridge wheel",
        "バンドルには jt_oz_bridge の wheel がちょうど 1 つ必要です",
    ),
    "{0} is missing from the bundle or from SHA256SUMS": (
        "安裝包或 SHA256SUMS 裡缺少 {0}",
        "バンドルまたは SHA256SUMS に {0} がありません",
    ),
    "files not covered by SHA256SUMS: {0}": (
        "SHA256SUMS 沒有涵蓋的檔案：{0}",
        "SHA256SUMS に含まれていないファイル：{0}",
    ),
    "{0} selects more than one release: fix it by hand first": (
        "{0} 選了不只一個版本：請先手動修正",
        "{0} が複数のリリースを選んでいます：先に手で直してください",
    ),
    "{0} and {1} select different releases: fix them first": (
        "{0} 與 {1} 選了不同的版本：請先修正",
        "{0} と {1} が別のリリースを選んでいます：先に直してください",
    ),
    "{0} names no release": ("{0} 沒有指定版本", "{0} にリリースの指定がありません"),
    "{0} is not a CPython 3.13 outside /root and /home": (
        "{0} 不是 /root 與 /home 以外的 CPython 3.13",
        "{0} は /root と /home の外にある CPython 3.13 ではありません",
    ),
    "unpack {0} into {1}": ("把 {0} 解開到 {1}", "{0} を {1} に展開"),
    "install CPython 3.13 into {0}": (
        "把 CPython 3.13 安裝到 {0}",
        "CPython 3.13 を {0} にインストール",
    ),
    "no CPython 3.13 found: install python3.13, pass --python, or run `./install.py download --with-python` on a connected machine": (
        "找不到 CPython 3.13：請安裝 python3.13、加上 --python，或在能上網的機器執行 `./install.py download --with-python`",
        "CPython 3.13 が見つかりません：python3.13 をインストールするか、--python を指定するか、ネットにつながるマシンで `./install.py download --with-python` を実行してください",
    ),
    "{0} is not an executable uv": ("{0} 不是可執行的 uv", "{0} は実行できる uv ではありません"),
    "release {0} is already installed in {1}": (
        "版本 {0} 已經安裝在 {1}",
        "リリース {0} はすでに {1} にインストールされています",
    ),
    "{0} exists but is incomplete: remove it and run again": (
        "{0} 存在但不完整：請移除後再執行",
        "{0} はありますが不完全です：削除してからもう一度実行してください",
    ),
    "install release {0} into {1}": ("安裝版本 {0} 到 {1}", "リリース {0} を {1} にインストール"),
    "the SBOM is not CycloneDX 1.5": (
        "SBOM 不是 CycloneDX 1.5",
        "SBOM が CycloneDX 1.5 ではありません",
    ),
    "the SBOM names a different wheel": (
        "SBOM 寫的是另一個 wheel",
        "SBOM が別の wheel を指しています",
    ),
    "the SBOM does not match the venv: only listed {0}, only installed {1}": (
        "SBOM 與 venv 不符：只在清單上 {0}，只有安裝 {1}",
        "SBOM と venv が一致しません：一覧にだけある {0}、インストールにだけある {1}",
    ),
    "SBOM matches: {0} components and the wheel hash": (
        "SBOM 相符：{0} 個元件與 wheel 雜湊",
        "SBOM が一致：{0} 個のコンポーネントと wheel のハッシュ",
    ),
    "point {0} at this release": ("把 {0} 指向這個版本", "{0} をこのリリースに向ける"),
    "note: {0} differs from this release's ops/{1}; review it with diff": (
        "注意：{0} 與這個版本的 ops/{1} 不同；請用 diff 檢查",
        "注意：{0} はこのリリースの ops/{1} と違います。diff で確認してください",
    ),
    "note: no SQLite database to read, so unfinished output is not checked": (
        "注意：沒有可讀的 SQLite 資料庫，所以不檢查未送完的輸出",
        "注意：読める SQLite データベースがないため、送信途中の出力は確認しません",
    ),
    "{0} OpenCode task(s) still running: the bridge catches up after the switch": (
        "還有 {0} 個 OpenCode 工作在執行：切換後橋接會跟上",
        "OpenCode の作業が {0} 件実行中です：切り替え後にブリッジが追いつきます",
    ),
    "{0} message(s) are still being sent to Zulip: nothing was changed, run again later or pass --wait-minutes": (
        "還有 {0} 則訊息正在送往 Zulip：沒有做任何變更，請稍後再執行或加上 --wait-minutes",
        "{0} 件のメッセージを Zulip へ送信中です：何も変更していません。後でもう一度実行するか --wait-minutes を指定してください",
    ),
    # first install
    "create the {0} user and the directories": (
        "建立 {0} 帳號與目錄",
        "{0} ユーザーとディレクトリを作成",
    ),
    "keeping the existing {0}": ("保留現有的 {0}", "既存の {0} を残します"),
    "write a short {0}, every integration off": (
        "寫入簡短的 {0}，所有整合都先關閉",
        "短い {0} を書き込み、連携はすべてオフ",
    ),
    "validate the configuration": ("驗證設定", "設定を検証"),
    "create the encryption key {0}": ("建立加密金鑰 {0}", "暗号鍵 {0} を作成"),
    "create the database": ("建立資料庫", "データベースを作成"),
    "enable and start {0}": ("啟用並啟動 {0}", "{0} を有効にして起動"),
    "{0} is not ready: read `journalctl -u {1} -n 50`": (
        "{0} 尚未就緒：請看 `journalctl -u {1} -n 50`",
        "{0} の準備ができていません：`journalctl -u {1} -n 50` を確認してください",
    ),
    "jt-oz-bridge {0} is installed and running (every integration is off).": (
        "jt-oz-bridge {0} 已安裝並在執行（所有整合都還是關閉的）。",
        "jt-oz-bridge {0} をインストールし、起動しました（連携はすべてオフです）。",
    ),
    "BACK UP {0} NOW, apart from the backups: no backup can be read without it.": (
        "請立刻另外備份 {0}，不要和備份放在一起：沒有它，任何備份都讀不出來。",
        "今すぐ {0} をバックアップとは別の場所に保管してください：これがないとバックアップは読めません。",
    ),
    "Next: connect Zulip with `sudo /opt/jt-oz-bridge/install.py zulip`.": (
        "下一步：用 `sudo /opt/jt-oz-bridge/install.py zulip` 連接 Zulip。",
        "次に：`sudo /opt/jt-oz-bridge/install.py zulip` で Zulip を接続します。",
    ),
    "Connect Zulip now? [Y/n]": ("現在連接 Zulip 嗎？[Y/n]", "今すぐ Zulip を接続しますか？[Y/n]"),
    "Later: `sudo /opt/jt-oz-bridge/install.py zulip`.": (
        "之後再做：`sudo /opt/jt-oz-bridge/install.py zulip`。",
        "後で：`sudo /opt/jt-oz-bridge/install.py zulip`。",
    ),
    "Zulip is not connected yet: {0}": (
        "Zulip 還沒連接：{0}",
        "Zulip はまだ接続されていません：{0}",
    ),
    "Fix that, then run `sudo /opt/jt-oz-bridge/install.py zulip` again.": (
        "修正後再執行一次 `sudo /opt/jt-oz-bridge/install.py zulip`。",
        "直してから、もう一度 `sudo /opt/jt-oz-bridge/install.py zulip` を実行してください。",
    ),
    "install {0}": ("安裝 {0}", "{0} をインストール"),
    "select the release in {0}": ("在 {0} 選定版本", "{0} でリリースを選択"),
    # upgrade
    "validate the configuration with it": ("用它驗證設定", "それで設定を検証"),
    "release {0} is ready in {1}; it is not in use yet": (
        "版本 {0} 已在 {1} 準備好；還沒有使用",
        "リリース {0} を {1} に用意しました。まだ使っていません",
    ),
    "release {0} ({1}) is already the one in use": (
        "版本 {0}（{1}）已經是使用中的版本",
        "リリース {0}（{1}）はすでに使用中です",
    ),
    "the release in use, {0}, is not complete: fix that first": (
        "使用中的版本 {0} 不完整：請先修正",
        "使用中のリリース {0} が不完全です：先に直してください",
    ),
    "upgrade {0} -> {1} ({2})": ("升級 {0} -> {1}（{2}）", "アップグレード {0} -> {1}（{2}）"),
    "not enough free disk for a backup ({0} MiB free)": (
        "磁碟空間不夠備份（剩 {0} MiB）",
        "バックアップに必要なディスクの空きがありません（空き {0} MiB）",
    ),
    "validate the configuration with the new release": (
        "用新版本驗證設定",
        "新しいリリースで設定を検証",
    ),
    "would stop the bridge (about a minute), back up, {0}, switch and watch it": (
        "預計：停止橋接（約一分鐘）、備份、{0}、切換並觀察",
        "予定：ブリッジを止め（約 1 分）、バックアップし、{0}、切り替えて様子を見ます",
    ),
    "the database schema changes ({0} -> {1}): after the migration only a backup restore goes back": (
        "資料庫結構會變更（{0} -> {1}）：遷移之後只能用還原備份退回",
        "データベースのスキーマが変わります（{0} -> {1}）：移行後に戻すにはバックアップの復元しかありません",
    ),
    "stop the bridge": ("停止橋接", "ブリッジを停止"),
    "{0} message(s) became unfinished while stopping": (
        "停止時有 {0} 則訊息變成未送完",
        "停止中に {0} 件のメッセージが送信途中になりました",
    ),
    "back up to {0}": ("備份到 {0}", "{0} にバックアップ"),
    "migrate": ("遷移資料庫", "データベースを移行"),
    "switch to the new release": ("切換到新版本", "新しいリリースに切り替え"),
    "FAILED: {0}": ("失敗：{0}", "失敗：{0}"),
    "The schema already changed to {0}, so the previous release cannot run on this database. The bridge is stopped. Restore {1} with the previous release (docs/UPGRADE.md, rollback case B), or fix and start the new one.": (
        "資料庫結構已經變成 {0}，舊版本無法在這個資料庫上執行。橋接已停止。請用舊版本還原 {1}（docs/UPGRADE.md，回滾情況 B），或修正後啟動新版本。",
        "スキーマはすでに {0} に変わったため、前のリリースはこのデータベースで動きません。ブリッジは停止しています。前のリリースで {1} を復元する（docs/UPGRADE.md のロールバック B）か、直して新しいリリースを起動してください。",
    ),
    "ROLLED BACK to {0}; the database was not changed": (
        "已回滾到 {0}；資料庫沒有變更",
        "{0} にロールバックしました。データベースは変わっていません",
    ),
    "UPGRADED to {0}. The previous release stays in {1}; `{2} rollback` goes back (not after this schema change).": (
        "已升級到 {0}。舊版本保留在 {1}；`{2} rollback` 可退回（這次資料庫結構變更後不行）。",
        "{0} にアップグレードしました。前のリリースは {1} に残っています。`{2} rollback` で戻せます（今回のスキーマ変更の後は不可）。",
    ),
    "UPGRADED to {0}. The previous release stays in {1}; `{2} rollback` goes back.": (
        "已升級到 {0}。舊版本保留在 {1}；`{2} rollback` 可退回。",
        "{0} にアップグレードしました。前のリリースは {1} に残っています。`{2} rollback` で戻せます。",
    ),
    "the backup failed: {0}": ("備份失敗：{0}", "バックアップに失敗しました：{0}"),
    "{0} did not become ready within {1}s": (
        "{0} 在 {1} 秒內沒有就緒",
        "{0} が {1} 秒以内に準備できませんでした",
    ),
    "{0} is not active": ("{0} 沒有在執行", "{0} が動いていません"),
    "{0} restarted": ("{0} 重新啟動過", "{0} が再起動しました"),
    "{0} does not run the new release": (
        "{0} 沒有在跑新版本",
        "{0} が新しいリリースで動いていません",
    ),
    "watch the bridge for {0}s": ("觀察橋接 {0} 秒", "ブリッジを {0} 秒見守る"),
    "the journal reports {0}": ("記錄裡出現 {0}", "ジャーナルに {0} が出ています"),
    "{0} did not stay up": ("{0} 沒有持續運作", "{0} が動き続けませんでした"),
    "/readyz is no longer ready": ("/readyz 不再就緒", "/readyz が準備完了ではなくなりました"),
    "OpenCode restarted during the upgrade": (
        "升級期間 OpenCode 重新啟動過",
        "アップグレード中に OpenCode が再起動しました",
    ),
    "switch back to the previous release": ("切換回舊版本", "前のリリースに戻す"),
    # rollback
    "no upgrade to undo: the release in use was not installed by the last upgrade": (
        "沒有可以退回的升級：使用中的版本不是上一次升級裝的",
        "取り消せるアップグレードがありません：使用中のリリースは直前のアップグレードで入れたものではありません",
    ),
    "that upgrade changed the schema ({0} -> {1}): restore {2} with the previous release instead (docs/UPGRADE.md)": (
        "那次升級變更了資料庫結構（{0} -> {1}）：請改用舊版本還原 {2}（docs/UPGRADE.md）",
        "そのアップグレードでスキーマが変わりました（{0} -> {1}）：代わりに前のリリースで {2} を復元してください（docs/UPGRADE.md）",
    ),
    "the previous release {0} is gone": (
        "舊版本 {0} 已經不在了",
        "前のリリース {0} がもうありません",
    ),
    "switch back to {0} on the same database": (
        "在同一個資料庫上切換回 {0}",
        "同じデータベースのまま {0} に戻す",
    ),
    "ROLLED BACK to {0}": ("已回滾到 {0}", "{0} にロールバックしました"),
    # Zulip
    "Zulip answered {0} {1} for {2}": (
        "Zulip 對 {2} 回應 {0} {1}",
        "Zulip が {2} に {0} {1} を返しました",
    ),
    "Zulip could not be reached: {0}": ("連不上 Zulip：{0}", "Zulip に接続できません：{0}"),
    "connecting Zulip needs Python 3.11 or newer to read the configuration": (
        "連接 Zulip 需要 Python 3.11 以上才能讀取設定",
        "Zulip の接続には設定を読むために Python 3.11 以上が必要です",
    ),
    "install the bridge first: sudo ./install.py": (
        "請先安裝橋接：sudo ./install.py",
        "先にブリッジをインストールしてください：sudo ./install.py",
    ),
    "zulip needs --url, --bot-email and --channel": (
        "zulip 需要 --url、--bot-email 與 --channel",
        "zulip には --url、--bot-email、--channel が必要です",
    ),
    "Create a generic bot in Zulip (Personal settings, Bots) and a private channel": (
        "請在 Zulip 建立一個 generic bot（個人設定 → Bots），以及一個私人頻道，",
        "Zulip で generic bot（個人設定 → ボット）と、プライベートチャンネルを作成し、",
    ),
    "with the bot and the people who may use it, then answer:": (
        "頻道裡放 bot 和可以使用的人，然後回答：",
        "そこに bot と使ってよい人を入れてから、答えてください：",
    ),
    "Zulip address, like https://chat.example.com:": (
        "Zulip 網址，例如 https://chat.example.com：",
        "Zulip のアドレス（例：https://chat.example.com）：",
    ),
    "The bot's email address:": ("bot 的 email：", "bot のメールアドレス："),
    "Private channel [{0}]:": ("私人頻道 [{0}]：", "プライベートチャンネル [{0}]："),
    "--url must be the Zulip server's https:// address, without a path": (
        "--url 必須是 Zulip 伺服器的 https:// 網址，不含路徑",
        "--url は Zulip サーバーの https:// アドレス（パスなし）にしてください",
    ),
    "name the channel with --channel (a private channel the bot is in)": (
        "請用 --channel 指定頻道（bot 所在的私人頻道）",
        "--channel でチャンネルを指定してください（bot が入っているプライベートチャンネル）",
    ),
    "{0} holds a different key: move it away first": (
        "{0} 存的是另一把金鑰：請先移走",
        "{0} には別のキーが入っています：先に移動してください",
    ),
    "The bot's API key (not shown):": (
        "bot 的 API 金鑰（不會顯示）：",
        "bot の API キー（表示されません）：",
    ),
    "that is not a Zulip API key": (
        "這不是 Zulip API 金鑰",
        "これは Zulip の API キーではありません",
    ),
    "Zulip {0} (feature level {1})": (
        "Zulip {0}（feature level {1}）",
        "Zulip {0}（feature level {1}）",
    ),
    "{0} is not a bot: create a generic bot in Zulip": (
        "{0} 不是 bot：請在 Zulip 建立 generic bot",
        "{0} は bot ではありません：Zulip で generic bot を作成してください",
    ),
    "the bot is a Zulip administrator: use a generic bot without admin rights": (
        "這個 bot 是 Zulip 管理員：請改用沒有管理權限的 generic bot",
        "この bot は Zulip の管理者です：管理権限のない generic bot を使ってください",
    ),
    "bot {0} (user {1})": ("bot {0}（使用者 {1}）", "bot {0}（ユーザー {1}）"),
    "the bot cannot see channel {0}: check the name and add the bot to it": (
        "bot 看不到頻道 {0}：請確認名稱並把 bot 加進去",
        "bot からチャンネル {0} が見えません：名前を確認し、bot を追加してください",
    ),
    "channel {0} is public: everyone could use the projects; make it private": (
        "頻道 {0} 是公開的：任何人都能使用專案；請改成私人頻道",
        "チャンネル {0} は公開です：誰でもプロジェクトを使えてしまいます。プライベートにしてください",
    ),
    "note: people added to {0} later can read its whole history": (
        "注意：之後加入 {0} 的人可以讀到全部歷史",
        "注意：後から {0} に追加された人は履歴をすべて読めます",
    ),
    "add the bot to channel {0}": (
        "請把 bot 加入頻道 {0}",
        "bot をチャンネル {0} に追加してください",
    ),
    "not allowed: {0} (bot or deactivated)": (
        "不允許：{0}（bot 或已停用）",
        "許可しません：{0}（bot または無効化済み）",
    ),
    "channel {0} = {1}, private": ("頻道 {0} = {1}，私人", "チャンネル {0} = {1}、プライベート"),
    "nobody but the bot is in the channel: add the people who may use it": (
        "頻道裡只有 bot：請加入可以使用的人",
        "チャンネルには bot しかいません：使ってよい人を追加してください",
    ),
    "allowed: {0} (user {1})": ("允許：{0}（使用者 {1}）", "許可：{0}（ユーザー {1}）"),
    "the configuration already says exactly this; nothing to change": (
        "設定已經完全是這樣；不需變更",
        "設定はすでにこのとおりです。変更はありません",
    ),
    "would set {0} = {1}": ("預計設定 {0} = {1}", "設定予定 {0} = {1}"),
    "set {0} = {1}": ("設定 {0} = {1}", "設定 {0} = {1}"),
    "would validate it with {0} and write {1}": (
        "預計：用 {0} 驗證並寫入 {1}",
        "予定：{0} で検証し {1} に書き込みます",
    ),
    "stored the API key in {0} (jtoz, 600)": (
        "已把 API 金鑰存到 {0}（jtoz，600）",
        "API キーを {0} に保存しました（jtoz、600）",
    ),
    "the bridge is already managed, so the change is in {0}: switch to it with enroll-runtime as in docs/OPERATIONS_SOP.md": (
        "橋接已經受管理，所以變更寫在 {0}：請照 docs/OPERATIONS_SOP.md 用 enroll-runtime 切換",
        "ブリッジはすでに管理下にあるため、変更は {0} にあります：docs/OPERATIONS_SOP.md のとおり enroll-runtime で切り替えてください",
    ),
    "Zulip is connected in the configuration. Next: connect OpenCode (docs/INSTALL.md, section 11).": (
        "設定裡已連接 Zulip。下一步：連接 OpenCode（docs/INSTALL.md 第 11 節）。",
        "設定で Zulip を接続しました。次に：OpenCode を接続します（docs/INSTALL.md 11 章）。",
    ),
    "the configuration needs exactly one [[zulip_realms]] table; edit it by hand": (
        "設定裡必須剛好有一個 [[zulip_realms]] 表；請手動編輯",
        "設定には [[zulip_realms]] テーブルがちょうど 1 つ必要です。手で編集してください",
    ),
    "the [[zulip_realms]] table has a multi-line value; edit it by hand": (
        "[[zulip_realms]] 表裡有多行的值；請手動編輯",
        "[[zulip_realms]] テーブルに複数行の値があります。手で編集してください",
    ),
    # plugins
    "{0} is missing": ("缺少 {0}", "{0} がありません"),
    "{0} is a symlink, which the bridge never approves": (
        "{0} 是符號連結，橋接絕不核准",
        "{0} はシンボリックリンクです。ブリッジは承認しません",
    ),
    "{0} cannot be read: {1}": ("無法讀取 {0}：{1}", "{0} を読めません：{1}"),
    "{0} is not a regular file": ("{0} 不是一般檔案", "{0} は通常のファイルではありません"),
    "{0} is larger than 1 MiB, which the bridge never approves": (
        "{0} 超過 1 MiB，橋接絕不核准",
        "{0} は 1 MiB を超えています。ブリッジは承認しません",
    ),
    "approving a plugin needs Python 3.11 or newer to read the configuration": (
        "核准外掛需要 Python 3.11 以上才能讀取設定",
        "プラグインの承認には設定を読むために Python 3.11 以上が必要です",
    ),
    "the configuration names no OpenCode backend: there is no plugin to approve": (
        "設定裡沒有 OpenCode 後端：沒有可核准的外掛",
        "設定に OpenCode のバックエンドがありません：承認するプラグインはありません",
    ),
    "cannot approve: {0}": ("無法核准：{0}", "承認できません：{0}"),
    "nothing can be approved; fix the files named above first": (
        "沒有可以核准的；請先修正上面列出的檔案",
        "承認できるものはありません。先に上のファイルを直してください",
    ),
    "every approved OpenCode plugin still has its approved bytes; nothing to approve": (
        "每個已核准的 OpenCode 外掛內容都沒變；沒有要核准的",
        "承認済みの OpenCode プラグインはすべて承認時の内容のままです。承認するものはありません",
    ),
    "approve-plugin asks you to read each plugin and confirm it at a terminal; run it there (or with --plan to only show them)": (
        "approve-plugin 要你在終端機上閱讀並確認每個外掛；請在終端機執行（或加 --plan 只顯示）",
        "approve-plugin では各プラグインを端末で読んで確認します。端末で実行してください（表示だけなら --plan）",
    ),
    "would ask you to type {0} to approve {1}": (
        "預計：請你輸入 {0} 以核准 {1}",
        "予定：{1} を承認するには {0} の入力を求めます",
    ),
    "Approve {0} as observe-only? Type the first 8 characters of its current sha256 to approve it; anything else leaves it unapproved:": (
        "要核准 {0} 為只觀察的外掛嗎？輸入它目前 sha256 的前 8 個字元即核准；輸入其他內容則不核准：",
        "{0} を観察専用として承認しますか？承認するなら現在の sha256 の先頭 8 文字を入力してください。それ以外は承認しません：",
    ),
    "approved: {0}": ("已核准：{0}", "承認：{0}"),
    "not approved: {0}": ("未核准：{0}", "未承認：{0}"),
    "would write the approved hashes, validate with {0}, keep the previous configuration and restart the bridge (never OpenCode)": (
        "預計：寫入核准的雜湊、用 {0} 驗證、保留原本的設定並重新啟動橋接（絕不重啟 OpenCode）",
        "予定：承認したハッシュを書き込み、{0} で検証し、元の設定を残してブリッジを再起動します（OpenCode は再起動しません）",
    ),
    "nothing was approved; the configuration is unchanged": (
        "沒有核准任何外掛；設定沒有變更",
        "何も承認しませんでした。設定は変わっていません",
    ),
    "{0} changed while you read it: run approve-plugin again": (
        "{0} 在你閱讀時變了：請再執行一次 approve-plugin",
        "読んでいる間に {0} が変わりました：もう一度 approve-plugin を実行してください",
    ),
    "wrote the approved hashes": ("已寫入核准的雜湊", "承認したハッシュを書き込みました"),
    "the approval is undone": ("核准已撤銷", "承認は取り消されました"),
    "with the previous configuration the bridge refuses the plugin, as before": (
        "用原本的設定時，橋接照舊拒絕這個外掛",
        "元の設定では、ブリッジはこれまでどおりプラグインを拒否します",
    ),
    "APPROVED {0}": ("已核准 {0}", "承認しました {0}"),
    "{0}: name its backend in the configuration by hand": (
        "{0}：請在設定裡手動指定它的後端",
        "{0}：設定でバックエンドを手で指定してください",
    ),
    "{0}: the id {1} is approved for another file": (
        "{0}：id {1} 已核准給另一個檔案",
        "{0}：id {1} は別のファイルに承認済みです",
    ),
    "=== OpenCode plugin {0}: {1}": (
        "=== OpenCode 外掛 {0}：{1}",
        "=== OpenCode プラグイン {0}：{1}",
    ),
    "size {0} bytes": ("大小 {0} 位元組", "サイズ {0} バイト"),
    "approved sha256: {0}": ("核准時 sha256：{0}", "承認時の sha256：{0}"),
    "(a new file, never approved)": ("（新檔案，從未核准）", "（新しいファイル、未承認）"),
    "current sha256:  {0}": ("目前 sha256：  {0}", "現在の sha256：  {0}"),
    "--- the whole file, exactly the bytes that would be approved:": (
        "--- 完整檔案，就是會被核准的內容：",
        "--- ファイル全体（承認される内容そのもの）：",
    ),
    "--- end of file": ("--- 檔案結束", "--- ファイルの終わり"),
    "--- what changed since the approved copy {0}:": (
        "--- 與核准時保留的副本 {0} 相比的變更：",
        "--- 承認時のコピー {0} からの変更点：",
    ),
    "--- end of changes": ("--- 變更結束", "--- 変更点の終わり"),
    "no copy of the approved version is kept, so there is no diff: read it all": (
        "沒有保留核准時的副本，所以沒有差異可看：請全部讀過",
        "承認時のコピーがないため差分はありません：全部読んでください",
    ),
    "no approved plugin table names {0}; edit the configuration by hand": (
        "沒有核准的外掛表指向 {0}；請手動編輯設定",
        "{0} を指す承認済みプラグインのテーブルがありません。設定を手で編集してください",
    ),
    "the [[opencode_backends]] tables cannot be found; edit the configuration by hand": (
        "找不到 [[opencode_backends]] 表；請手動編輯設定",
        "[[opencode_backends]] テーブルが見つかりません。設定を手で編集してください",
    ),
    "the plugin tables could not be edited safely; edit them by hand": (
        "外掛表無法安全地編輯；請手動編輯",
        "プラグインのテーブルを安全に編集できませんでした。手で編集してください",
    ),
    # applying a configuration
    "{0}; the previous configuration is {1}": ("{0}；原本的設定在 {1}", "{0}。元の設定は {1} です"),
    "{0} is stopped; start it when you are ready (the observer after /readyz)": (
        "{0} 是停止的；準備好再啟動（observer 在 /readyz 之後）",
        "{0} は停止しています。準備ができたら起動してください（オブザーバーは /readyz の後）",
    ),
    "the bridge did not come back ({0}): putting the previous configuration back": (
        "橋接沒有恢復（{0}）：正在放回原本的設定",
        "ブリッジが戻りませんでした（{0}）：元の設定に戻します",
    ),
    "{0} and the previous configuration is back; check journalctl -u jt-oz-bridge": (
        "{0}，原本的設定已放回；請查看 journalctl -u jt-oz-bridge",
        "{0}。元の設定に戻しました。journalctl -u jt-oz-bridge を確認してください",
    ),
    # settings
    "settings needs Python 3.11 or newer to read the configuration": (
        "settings 需要 Python 3.11 以上才能讀取設定",
        "settings には設定を読むために Python 3.11 以上が必要です",
    ),
    "--set takes KEY=VALUE, not {0}": (
        "--set 要用 KEY=VALUE，不是 {0}",
        "--set は KEY=VALUE の形です。{0} ではありません",
    ),
    "You can change these here (others: docs/OPERATIONS_SOP.md, section Settings):": (
        "以下可以在這裡修改（其他設定見 docs/OPERATIONS_SOP.md 的 Settings 一節）：",
        "ここで変更できるのは次の設定です（その他は docs/OPERATIONS_SOP.md の Settings 節）：",
    ),
    "change one with: sudo /opt/jt-oz-bridge/install.py settings --set KEY=VALUE": (
        "修改方式：sudo /opt/jt-oz-bridge/install.py settings --set KEY=VALUE",
        "変更するには：sudo /opt/jt-oz-bridge/install.py settings --set KEY=VALUE",
    ),
    "nothing to change": ("不需變更", "変更はありません"),
    "the configuration could not be edited safely; see {0}": (
        "設定無法安全地編輯；請看 {0}",
        "設定を安全に編集できませんでした。{0} を参照してください",
    ),
    "would change {0}: {1} -> {2}": ("預計修改 {0}：{1} -> {2}", "変更予定 {0}：{1} -> {2}"),
    "change {0}: {1} -> {2}": ("修改 {0}：{1} -> {2}", "変更 {0}：{1} -> {2}"),
    "would validate it with {0}, keep the previous configuration and restart the bridge (never OpenCode)": (
        "預計：用 {0} 驗證、保留原本的設定並重新啟動橋接（絕不重啟 OpenCode）",
        "予定：{0} で検証し、元の設定を残してブリッジを再起動します（OpenCode は再起動しません）",
    ),
    "Apply and restart the bridge? Type yes:": (
        "要套用並重新啟動橋接嗎？請輸入 yes：",
        "適用してブリッジを再起動しますか？yes と入力してください：",
    ),
    "nothing was changed": ("沒有做任何變更", "何も変更していません"),
    "wrote the new settings": ("已寫入新的設定", "新しい設定を書き込みました"),
    "the change is undone": ("變更已撤銷", "変更は取り消されました"),
    "the bridge did not come back with the previous configuration either": (
        "用原本的設定時橋接也沒有恢復",
        "元の設定でもブリッジは戻りませんでした",
    ),
    "CHANGED {0}": ("已修改 {0}", "変更しました {0}"),
    "Number to change (Enter to finish):": (
        "要修改的編號（按 Enter 結束）：",
        "変更する番号（Enter で終了）：",
    ),
    "type a number from 1 to {0}": (
        "請輸入 1 到 {0} 的數字",
        "1 から {0} の数字を入力してください",
    ),
    "New value [{0}]:": ("新的值 [{0}]：", "新しい値 [{0}]："),
    "on or off": ("on 或 off", "on か off"),
    "off (turning it on needs its qualification)": (
        "off（要開啟需先通過驗證）",
        "off（オンにするには認定が必要）",
    ),
    "a time zone name such as Asia/Taipei or UTC": (
        "時區名稱，例如 Asia/Taipei 或 UTC",
        "Asia/Taipei や UTC などのタイムゾーン名",
    ),
    "a whole number from {0} to {1}": ("{0} 到 {1} 的整數", "{0} から {1} の整数"),
    "{0} is {1}, not {2}": ("{0} 應為 {1}，不能是 {2}", "{0} は {1} です。{2} は使えません"),
    "{0} can only be turned off here: turning it on needs its own qualification first ({1}; for a project, install.py project)": (
        "{0} 在這裡只能關閉：要開啟需先通過它自己的驗證（{1}；專案請用 install.py project）",
        "{0} はここではオフにしかできません：オンにするには先に個別の認定が必要です（{1}。プロジェクトは install.py project）",
    ),
    "{0} is not a time zone this host knows": (
        "{0} 不是這台主機認得的時區",
        "{0} はこのホストが知らないタイムゾーンです",
    ),
    "{0} names a secret, which this command never shows or changes": (
        "{0} 是機密，這個指令絕不顯示也不修改",
        "{0} は秘密情報です。このコマンドは表示も変更もしません",
    ),
    "{0} is an approval: run install.py approve-plugin after reading the plugin": (
        "{0} 屬於核准：閱讀外掛後執行 install.py approve-plugin",
        "{0} は承認です：プラグインを読んでから install.py approve-plugin を実行してください",
    ),
    "{0} is part of the Zulip connection: run install.py zulip": (
        "{0} 屬於 Zulip 連線：請執行 install.py zulip",
        "{0} は Zulip の接続設定です：install.py zulip を実行してください",
    ),
    "{0} is part of what is connected to OpenCode: use install.py project": (
        "{0} 屬於與 OpenCode 的連接：請用 install.py project",
        "{0} は OpenCode との接続に関わります：install.py project を使ってください",
    ),
    "{0} is not one of the settings this command changes (install.py settings lists them); see {1}": (
        "{0} 不是這個指令可以修改的設定（install.py settings 會列出可修改的）；請看 {1}",
        "{0} はこのコマンドで変更できる設定ではありません（install.py settings で一覧できます）。{1} を参照してください",
    ),
    "the configuration needs exactly one [[{0}]] table; see {1}": (
        "設定裡必須剛好有一個 [[{0}]] 表；請看 {1}",
        "設定には [[{0}]] テーブルがちょうど 1 つ必要です。{1} を参照してください",
    ),
    "{0} is set more than once; see {1}": (
        "{0} 被設定了不只一次；請看 {1}",
        "{0} が複数回設定されています。{1} を参照してください",
    ),
    "language of the bridge's messages for people whose own language is not known": (
        "不知道對方語言時，橋接訊息使用的語言",
        "相手の言語が分からないときのブリッジのメッセージの言語",
    ),
    "time zone of schedules such as 'every day at 9:00'": (
        "排程（例如「每天 9:00」）使用的時區",
        "「毎日 9:00」のようなスケジュールのタイムゾーン",
    ),
    "days the bridge keeps the text of finished replies and messages": (
        "橋接保留已完成回覆與訊息文字的天數",
        "ブリッジが完了した返信とメッセージの本文を残す日数",
    ),
    "days uploaded and returned files are kept": (
        "上傳與回傳檔案保留的天數",
        "アップロード・返送したファイルを残す日数",
    ),
    "days the audit trail (who did what, without message text) is kept": (
        "稽核紀錄（誰做了什麼，不含訊息內容）保留的天數",
        "監査記録（誰が何をしたか、本文なし）を残す日数",
    ),
    "timed prompts: 'every 30 minutes check my mail', shown back and confirmed first": (
        "定時提示：例如「每 30 分鐘檢查我的信」，會先顯示並確認",
        "定時のプロンプト：「30 分ごとにメールを確認」など。先に表示して確認します",
    ),
    "ask each new conversation's AI to write for Zulip (short, lists)": (
        "請每個新對話的 AI 用適合 Zulip 的寫法（簡短、條列）",
        "新しい会話の AI に Zulip 向けの書き方（短く、箇条書き）を頼む",
    ),
    "copy each conversation's history into the bridge": (
        "把每個對話的歷史複製到橋接",
        "各会話の履歴をブリッジにコピー",
    ),
    "show a reply in progress as one message edited in place": (
        "把進行中的回覆顯示成一則原地更新的訊息",
        "作成中の返信を、その場で更新する 1 つのメッセージとして表示",
    ),
    "send files OpenCode names back to the topic": (
        "把 OpenCode 指名的檔案傳回話題",
        "OpenCode が示したファイルをトピックへ返送",
    ),
    "send files OpenCode writes back to the topic": (
        "把 OpenCode 寫出的檔案傳回話題",
        "OpenCode が書いたファイルをトピックへ返送",
    ),
    "pass files uploaded in Zulip to OpenCode": (
        "把 Zulip 上傳的檔案交給 OpenCode",
        "Zulip でアップロードしたファイルを OpenCode に渡す",
    ),
    "file menus in chat": ("聊天裡的檔案選單", "チャットのファイルメニュー"),
    "start new conversations from chat": ("從聊天開新對話", "チャットから新しい会話を始める"),
    "give a confirmed `!fork` its own topic": (
        "確認後的 `!fork` 開成自己的話題",
        "確認した `!fork` に専用のトピックを作る",
    ),
    "`!oz git commit` and `!oz git push`": (
        "`!oz git commit` 與 `!oz git push`",
        "`!oz git commit` と `!oz git push`",
    ),
    # describing the settings
    "not connected yet: sudo /opt/jt-oz-bridge/install.py zulip": (
        "尚未連接：sudo /opt/jt-oz-bridge/install.py zulip",
        "まだ接続されていません：sudo /opt/jt-oz-bridge/install.py zulip",
    ),
    "server {0}: {1}": ("伺服器 {0}：{1}", "サーバー {0}：{1}"),
    "channels (IDs): {0}": ("頻道（ID）：{0}", "チャンネル（ID）：{0}"),
    "people who may use it (user IDs): {0}": (
        "可以使用的人（使用者 ID）：{0}",
        "使ってよい人（ユーザー ID）：{0}",
    ),
    "channel {0} offers only: {1}": ("頻道 {0} 只提供：{1}", "チャンネル {0} で使えるのは：{1}"),
    "default language: {0}": ("預設語言：{0}", "既定の言語：{0}"),
    "Zulip requests: at most {0} per {1} s, {2} kept for replies": (
        "Zulip 請求：每 {1} 秒最多 {0} 次，保留 {2} 次給回覆",
        "Zulip へのリクエスト：{1} 秒あたり最大 {0} 回、うち {2} 回は返信用",
    ),
    "no OpenCode server configured": (
        "沒有設定 OpenCode 伺服器",
        "OpenCode サーバーが設定されていません",
    ),
    "server {0}: {1}, API {2}": ("伺服器 {0}：{1}，API {2}", "サーバー {0}：{1}、API {2}"),
    "approved plugin {0} ({1})": ("已核准外掛 {0}（{1}）", "承認済みプラグイン {0}（{1}）"),
    "{0}: {1}, OpenCode server {2}, Zulip server {3}, topic language {4}": (
        "{0}：{1}，OpenCode 伺服器 {2}，Zulip 伺服器 {3}，話題語言 {4}",
        "{0}：{1}、OpenCode サーバー {2}、Zulip サーバー {3}、トピックの言語 {4}",
    ),
    "yes, with a runtime manifest": (
        "是，有 runtime manifest",
        "はい、runtime manifest があります",
    ),
    "time zone: {0}": ("時區：{0}", "タイムゾーン：{0}"),
    "file space: {0} GiB for files, {1} GiB for uploads, at least {2} GiB of the disk left free": (
        "檔案空間：檔案 {0} GiB，上傳 {1} GiB，磁碟至少保留 {2} GiB",
        "ファイル領域：ファイル {0} GiB、アップロード {1} GiB、ディスクの空きを少なくとも {2} GiB 残す",
    ),
    "conversations working at once: {0} in all, {1} per OpenCode server": (
        "同時執行的對話：總共 {0} 個，每個 OpenCode 伺服器 {1} 個",
        "同時に動く会話：全体で {0}、OpenCode サーバーごとに {1}",
    ),
    "largest file: {0} MiB": ("最大檔案：{0} MiB", "最大ファイル：{0} MiB"),
    "admin console: {0}": ("管理主控台：{0}", "管理コンソール：{0}"),
    "metrics on this host: {0}": ("本機指標：{0}", "このホストのメトリクス：{0}"),
    # project
    "this bridge has no runtime manifest yet. `project` adds a project to a bridge that is already connected to OpenCode; connecting the first one needs the bootstrap tool, which is not released yet (docs/INSTALL.md, section 11)": (
        "這個橋接還沒有 runtime manifest。`project` 是替已連接 OpenCode 的橋接加專案；連接第一個專案需要 bootstrap 工具，目前尚未發布（docs/INSTALL.md 第 11 節）",
        "このブリッジにはまだ runtime manifest がありません。`project` は OpenCode に接続済みのブリッジにプロジェクトを加えるものです。最初の接続には bootstrap ツールが必要で、まだリリースされていません（docs/INSTALL.md 11 章）",
    ),
    "the tool printed no result": ("工具沒有輸出結果", "ツールが結果を出力しませんでした"),
    "the configuration needs exactly one [runtime] table": (
        "設定裡必須剛好有一個 [runtime] 表",
        "設定には [runtime] テーブルがちょうど 1 つ必要です",
    ),
    "[runtime] sets {0} more than once": (
        "[runtime] 設定了 {0} 不只一次",
        "[runtime] で {0} が複数回設定されています",
    ),
    "[runtime] has a value this tool cannot edit safely; edit it by hand": (
        "[runtime] 裡有這個工具無法安全編輯的值；請手動編輯",
        "[runtime] にこのツールでは安全に編集できない値があります。手で編集してください",
    ),
    "{0}: already done under tag {1}": ("{0}：已在標籤 {1} 下完成", "{0}：タグ {1} で完了済み"),
    "{0} is missing: run this from the installed release's bundle": (
        "缺少 {0}：請在已安裝版本的安裝包裡執行",
        "{0} がありません：インストール済みリリースのバンドルから実行してください",
    ),
    "project needs Python 3.11 or newer to read the configuration": (
        "project 需要 Python 3.11 以上才能讀取設定",
        "project には設定を読むために Python 3.11 以上が必要です",
    ),
    "the project ID may use letters, digits, '.', '_' and '-'": (
        "專案 ID 只能用英文字母、數字、'.'、'_' 與 '-'",
        "プロジェクト ID に使えるのは英字、数字、'.'、'_'、'-' です",
    ),
    "{0} is missing: the observer policy is needed": (
        "缺少 {0}：需要 observer 政策檔",
        "{0} がありません：オブザーバーのポリシーが必要です",
    ),
    "--tag may use a-z, 0-9 and '-', at most 40 characters": (
        "--tag 只能用 a-z、0-9 與 '-'，最多 40 個字元",
        "--tag に使えるのは a-z、0-9、'-' で、40 文字までです",
    ),
    "tag {0} belongs to project {1}": (
        "標籤 {0} 屬於專案 {1}",
        "タグ {0} はプロジェクト {1} のものです",
    ),
    "tag {0} was started with another release: use a new --tag": (
        "標籤 {0} 是用另一個版本開始的：請用新的 --tag",
        "タグ {0} は別のリリースで始めたものです：新しい --tag を使ってください",
    ),
    "project {0} (tag {1}): {2}": (
        "專案 {0}（標籤 {1}）：{2}",
        "プロジェクト {0}（タグ {1}）：{2}",
    ),
    "staged in {0}; nothing is active yet. Run again without --stage-only": (
        "已準備在 {0}；尚未啟用任何東西。請不加 --stage-only 再執行一次",
        "{0} に用意しました。まだ何も有効になっていません。--stage-only なしでもう一度実行してください",
    ),
    "{0} is not connected yet; name its existing conversation with {1}": (
        "{0} 尚未連接；請用 {1} 指定它現有的對話",
        "{0} はまだ接続されていません。{1} で既存の会話を指定してください",
    ),
    "--directory must be an absolute path": (
        "--directory 必須是絕對路徑",
        "--directory は絶対パスにしてください",
    ),
    "{0} is already connected: name what to turn on with --new-conversations, --subagents or --compact": (
        "{0} 已經連接：請用 --new-conversations、--subagents 或 --compact 指定要開啟的功能",
        "{0} は接続済みです：--new-conversations、--subagents、--compact で有効にするものを指定してください",
    ),
    "{0} already has {1}": ("{0} 已經開啟 {1}", "{0} ではすでに {1} が有効です"),
    "--new-conversations needs --permissions FILE: the new conversations' rules as a JSON list of {{action, resource, effect}}, normally the agent's own rules": (
        "--new-conversations 需要 --permissions FILE：新對話的規則，格式為 {{action, resource, effect}} 的 JSON 清單，通常就是該 agent 自己的規則",
        "--new-conversations には --permissions FILE が必要です：新しい会話のルールを {{action, resource, effect}} の JSON リストで。通常はエージェント自身のルールです",
    ),
    "--subagents needs --lineage-target ses_...: a disposable, childless conversation of the same project and directory that the bridge does not know": (
        "--subagents 需要 --lineage-target ses_...：同一專案與目錄、橋接不認得、沒有子對話、可拋棄的對話",
        "--subagents には --lineage-target ses_... が必要です：同じプロジェクトとディレクトリにある、ブリッジが知らない、子のない使い捨ての会話",
    ),
    "--compact needs --compact-evidence FILE: one compaction observed on a disposable conversation of this OpenCode (docs/OPERATIONS_SOP.md)": (
        "--compact 需要 --compact-evidence FILE：在這個 OpenCode 的一個可拋棄對話上觀察到的一次壓縮（docs/OPERATIONS_SOP.md）",
        "--compact には --compact-evidence FILE が必要です：この OpenCode の使い捨ての会話で観察した 1 回の圧縮（docs/OPERATIONS_SOP.md）",
    ),
    "{0} does not exist": ("{0} 不存在", "{0} は存在しません"),
    "would onboard: {0} (onboard_root.py; GET-only, controlled test files)": (
        "預計納管：{0}（onboard_root.py；只用 GET，受控的測試檔）",
        "登録予定：{0}（onboard_root.py。GET のみ、管理されたテストファイル）",
    ),
    "onboard: prepare controlled test files": (
        "納管：準備受控的測試檔",
        "登録：管理されたテストファイルを準備",
    ),
    "onboard: directory identity": ("納管：確認目錄身分", "登録：ディレクトリの識別"),
    "{0} and {1} must be installed first (docs/INSTALL.md, section 11, step 3)": (
        "必須先安裝 {0} 與 {1}（docs/INSTALL.md 第 11 節第 3 步）",
        "先に {0} と {1} をインストールしてください（docs/INSTALL.md 11 章の手順 3）",
    ),
    "onboard: private directory helper on {0}": (
        "納管：在 {0} 啟動私用的目錄小幫手",
        "登録：{0} に専用のディレクトリヘルパー",
    ),
    "onboard: probe (GET-only)": ("納管：探測（只用 GET）", "登録：プローブ（GET のみ）"),
    "onboard: clean up the test files": ("納管：清除測試檔", "登録：テストファイルを片付け"),
    "{0}; the test files are removed, start again with a new --tag": (
        "{0}；測試檔已清除，請用新的 --tag 重新開始",
        "{0}。テストファイルは削除しました。新しい --tag でやり直してください",
    ),
    "onboard: seal": ("納管：封存", "登録：封印"),
    "would plan subagents (certify_lineage.py plan, GET-only)": (
        "預計規劃子 agent（certify_lineage.py plan，只用 GET）",
        "サブエージェントを計画予定（certify_lineage.py plan、GET のみ）",
    ),
    "would send at most 2 operator prompts to {0} (certify_lineage.py certify) after your go-ahead": (
        "預計在你同意後，對 {0} 送出最多 2 則 operator 提示（certify_lineage.py certify）",
        "同意後に {0} へ最大 2 件のオペレーター用プロンプトを送る予定（certify_lineage.py certify）",
    ),
    "would stage the subagent switch (certify_lineage.py stage)": (
        "預計準備子 agent 的切換（certify_lineage.py stage）",
        "サブエージェントの切り替えを用意する予定（certify_lineage.py stage）",
    ),
    "subagents: plan (GET-only)": (
        "子 agent：規劃（只用 GET）",
        "サブエージェント：計画（GET のみ）",
    ),
    "prompt: {0}": ("提示：{0}", "プロンプト：{0}"),
    "subagents send at most 2 operator prompts to {0}, which keeps the subagents for good": (
        "子 agent 會對 {0} 送出最多 2 則 operator 提示，產生的子 agent 會永久保留",
        "サブエージェントでは {0} へ最大 2 件のオペレーター用プロンプトを送り、できたサブエージェントはずっと残ります",
    ),
    "subagents: certify": ("子 agent：驗證", "サブエージェント：認定"),
    "subagents: stage": ("子 agent：準備", "サブエージェント：用意"),
    "would plan new conversations (certify_creation.py plan, GET-only)": (
        "預計規劃開新對話（certify_creation.py plan，只用 GET）",
        "新しい会話を計画予定（certify_creation.py plan、GET のみ）",
    ),
    "would create one permanent conversation to prove it (certify_creation.py certify) after your go-ahead": (
        "預計在你同意後建立一個永久對話來驗證（certify_creation.py certify）",
        "同意後に確認用の永続的な会話を 1 つ作る予定（certify_creation.py certify）",
    ),
    "{0} is not JSON": ("{0} 不是 JSON", "{0} は JSON ではありません"),
    "new conversations: plan (GET-only)": (
        "開新對話：規劃（只用 GET）",
        "新しい会話：計画（GET のみ）",
    ),
    "would create: agent {0} in {1}": (
        "預計建立：agent {0}，位於 {1}",
        "作成予定：エージェント {0}、場所 {1}",
    ),
    "new conversations need one permanent proof conversation that chat cannot delete": (
        "開新對話需要一個聊天刪不掉的永久驗證對話",
        "新しい会話には、チャットからは消せない確認用の永続的な会話が 1 つ必要です",
    ),
    "new conversations: certify (creates one permanent conversation)": (
        "開新對話：驗證（建立一個永久對話）",
        "新しい会話：認定（永続的な会話を 1 つ作成）",
    ),
    "STOPPED for your go-ahead: {0}.": ("已停下等你同意：{0}。", "同意を待って止まりました：{0}。"),
    "Nothing is active yet. When you agree, run the same command again with:": (
        "目前還沒有啟用任何東西。你同意後，請在同一個指令加上：",
        "まだ何も有効になっていません。同意する場合は、同じコマンドに次を付けてもう一度実行してください：",
    ),
    "merge everything into one runtime manifest in {0}": (
        "把所有結果合併成一份 runtime manifest，放在 {0}",
        "すべてを {0} の 1 つの runtime manifest にまとめる",
    ),
    "would add !compact for {0} from {1}": (
        "預計依 {1} 替 {0} 開啟 !compact",
        "{1} をもとに {0} の !compact を有効にする予定",
    ),
    "would validate it with {0}": ("預計用 {0} 驗證", "{0} で検証する予定"),
    "{0} exists from an unfinished run: move it away first": (
        "{0} 是上次沒跑完留下的：請先移走",
        "{0} は途中で終わった実行の残りです：先に移動してください",
    ),
    "new conversations cannot be merged: {0}": (
        "開新對話無法合併：{0}",
        "新しい会話をまとめられません：{0}",
    ),
    "{0} has no runtime_enrollment_sha256 to repin": (
        "{0} 沒有可重新釘選的 runtime_enrollment_sha256",
        "{0} には付け直す runtime_enrollment_sha256 がありません",
    ),
    "check the manifest with the release's own loader": (
        "用版本自己的載入器檢查 manifest",
        "リリース自身のローダーで manifest を確認",
    ),
    "the merged manifest is refused: {0}": (
        "合併後的 manifest 被拒絕：{0}",
        "まとめた manifest が拒否されました：{0}",
    ),
    "the compaction evidence does not turn on !compact for this project": (
        "這份壓縮證據沒有替這個專案開啟 !compact",
        "この圧縮の証拠では、このプロジェクトの !compact は有効になりません",
    ),
    "{0} cannot be loaded": ("無法載入 {0}", "{0} を読み込めません"),
    "would wait for unfinished Zulip output": (
        "預計等待尚未送完的 Zulip 輸出",
        "送信途中の Zulip 出力を待つ予定",
    ),
    "would stop the observer and the bridge, and back up the database": (
        "預計停止 observer 與橋接，並備份資料庫",
        "オブザーバーとブリッジを止め、データベースをバックアップする予定",
    ),
    "would keep {0} for a restore": ("預計保留 {0} 以便還原", "復元用に {0} を残す予定"),
    "would install the new directory helper config and restart {0}": (
        "預計安裝新的目錄小幫手設定並重新啟動 {0}",
        "新しいディレクトリヘルパーの設定を入れて {0} を再起動する予定",
    ),
    "would run enroll-runtime with the new configuration": (
        "預計用新設定執行 enroll-runtime",
        "新しい設定で enroll-runtime を実行する予定",
    ),
    "would install the new config.toml and local-observer.json": (
        "預計安裝新的 config.toml 與 local-observer.json",
        "新しい config.toml と local-observer.json を入れる予定",
    ),
    "would start the bridge, wait for /readyz, then start the observer and watch it": (
        "預計啟動橋接、等 /readyz，再啟動 observer 並觀察",
        "ブリッジを起動して /readyz を待ち、オブザーバーを起動して見守る予定",
    ),
    "kept the current files in {0}": (
        "已把目前的檔案保留在 {0}",
        "現在のファイルを {0} に残しました",
    ),
    "stop the observer and the bridge": ("停止 observer 與橋接", "オブザーバーとブリッジを停止"),
    "back up the database to {0}": ("把資料庫備份到 {0}", "データベースを {0} にバックアップ"),
    "install the directory helper config and restart {0}": (
        "安裝目錄小幫手設定並重新啟動 {0}",
        "ディレクトリヘルパーの設定を入れて {0} を再起動",
    ),
    "enroll-runtime with the new configuration": (
        "用新設定執行 enroll-runtime",
        "新しい設定で enroll-runtime",
    ),
    "install the new config.toml and local-observer.json": (
        "安裝新的 config.toml 與 local-observer.json",
        "新しい config.toml と local-observer.json を入れる",
    ),
    "RESTORED the previous configuration from {0}; the database is in {1}": (
        "已從 {0} 還原原本的設定；資料庫備份在 {1}",
        "{0} から元の設定を復元しました。データベースは {1} にあります",
    ),
    "DONE: {0} is connected. The previous files are in {1}; copy them back and restart to undo.": (
        "完成：{0} 已連接。原本的檔案在 {1}；要復原就複製回去並重新啟動。",
        "完了：{0} を接続しました。元のファイルは {1} にあります。戻すにはコピーし直して再起動してください。",
    ),
    "DONE: {0} is updated. The previous files are in {1}; copy them back and restart to undo.": (
        "完成：{0} 已更新。原本的檔案在 {1}；要復原就複製回去並重新啟動。",
        "完了：{0} を更新しました。元のファイルは {1} にあります。戻すにはコピーし直して再起動してください。",
    ),
    "restore the previous files": ("還原原本的檔案", "元のファイルを復元"),
    "name the project: install.py project <project-id>": (
        "請指定專案：install.py project <project-id>",
        "プロジェクトを指定してください：install.py project <project-id>",
    ),
    "this bundle is release {0} but the bridge runs {1}: use the installed release's bundle": (
        "這個安裝包是版本 {0}，但橋接在跑 {1}：請用已安裝版本的安裝包",
        "このバンドルはリリース {0} ですが、ブリッジは {1} で動いています：インストール済みリリースのバンドルを使ってください",
    ),
    "onboard_root.py is not here: run this inside the installed release's bundle": (
        "這裡沒有 onboard_root.py：請在已安裝版本的安裝包裡執行",
        "ここに onboard_root.py がありません：インストール済みリリースのバンドルの中で実行してください",
    ),
    # status
    "jt-oz-bridge is not installed": (
        "jt-oz-bridge 尚未安裝",
        "jt-oz-bridge はインストールされていません",
    ),
    "running {0} ({1})": ("執行中：{0}（{1}）", "実行中：{0}（{1}）"),
    "rollback goes back to {0}: sudo /opt/jt-oz-bridge/install.py rollback": (
        "rollback 會回到 {0}：sudo /opt/jt-oz-bridge/install.py rollback",
        "rollback で {0} に戻ります：sudo /opt/jt-oz-bridge/install.py rollback",
    ),
    "Python 3.11 or newer is needed to read the settings": (
        "需要 Python 3.11 以上才能讀取設定",
        "設定を読むには Python 3.11 以上が必要です",
    ),
    "{0} cannot be read ({1})": ("無法讀取 {0}（{1}）", "{0} を読めません（{1}）"),
    "{0} is running": ("{0}在執行", "{0}は動いています"),
    "{0} is running, restarted {1} time(s) by systemd": (
        "{0}在執行，systemd 重新啟動過 {1} 次",
        "{0}は動いています（systemd による再起動 {1} 回）",
    ),
    "the local observer is not installed": (
        "本機 observer 沒有安裝",
        "ローカルのオブザーバーはインストールされていません",
    ),
    "the bridge answers /readyz as ready": (
        "橋接的 /readyz 回應已就緒",
        "ブリッジの /readyz は準備完了です",
    ),
    "the bridge runs but is not ready": (
        "橋接在執行但尚未就緒",
        "ブリッジは動いていますが準備ができていません",
    ),
    "the stand-in is answering topics while the bridge is down": (
        "橋接停止期間由代答服務回覆話題",
        "ブリッジの停止中は代理がトピックに返事しています",
    ),
    "the five-minute restart timer is on": (
        "每五分鐘的重啟計時器已開啟",
        "5 分ごとの再起動タイマーはオンです",
    ),
    "the five-minute restart timer is off, so a bridge systemd gave up on stays down": (
        "每五分鐘的重啟計時器已關閉，systemd 放棄重啟的橋接會一直停著",
        "5 分ごとの再起動タイマーがオフのため、systemd があきらめたブリッジは止まったままです",
    ),
    "the OpenCode service is {0}": (
        "OpenCode 服務狀態為 {0}",
        "OpenCode サービスの状態は {0} です",
    ),
    "no OpenCode server is configured yet": (
        "還沒有設定 OpenCode 伺服器",
        "OpenCode サーバーはまだ設定されていません",
    ),
    "OpenCode server {0} is listening": (
        "OpenCode 伺服器 {0} 正在接聽",
        "OpenCode サーバー {0} は待ち受けています",
    ),
    "OpenCode server {0} does not answer; the bridge waits for it": (
        "OpenCode 伺服器 {0} 沒有回應；橋接會等它",
        "OpenCode サーバー {0} が応答しません。ブリッジは待っています",
    ),
    "check the OpenCode service on its host (the bridge never starts it)": (
        "請到它的主機檢查 OpenCode 服務（橋接絕不會啟動它）",
        "そのホストで OpenCode サービスを確認してください（ブリッジは起動しません）",
    ),
    "Zulip is not connected yet": ("Zulip 尚未連接", "Zulip はまだ接続されていません"),
    "Zulip {0}: {1} channel(s), {2} allowed person(s)": (
        "Zulip {0}：{1} 個頻道，{2} 位允許的人",
        "Zulip {0}：チャンネル {1}、許可した人 {2}",
    ),
    "Zulip {0}: {1} channel(s), {2} allowed person(s); the bot's key file is missing or empty": (
        "Zulip {0}：{1} 個頻道，{2} 位允許的人；bot 的金鑰檔不存在或是空的",
        "Zulip {0}：チャンネル {1}、許可した人 {2}。bot のキーファイルがないか空です",
    ),
    "Zulip {0}: {1} channel(s), {2} allowed person(s); nobody can use it yet": (
        "Zulip {0}：{1} 個頻道，{2} 位允許的人；目前還沒有人能使用",
        "Zulip {0}：チャンネル {1}、許可した人 {2}。まだ誰も使えません",
    ),
    "OpenCode plugin {0} changed since it was approved; the bridge refuses to start with it": (
        "OpenCode 外掛 {0} 在核准後被改過；橋接會拒絕帶著它啟動",
        "OpenCode プラグイン {0} は承認後に変わりました。ブリッジはこのままでは起動しません",
    ),
    "read it, then: sudo /opt/jt-oz-bridge/install.py approve-plugin": (
        "先閱讀它，再執行：sudo /opt/jt-oz-bridge/install.py approve-plugin",
        "読んでから：sudo /opt/jt-oz-bridge/install.py approve-plugin",
    ),
    "a new OpenCode plugin {0} is not approved": (
        "新的 OpenCode 外掛 {0} 尚未核准",
        "新しい OpenCode プラグイン {0} は未承認です",
    ),
    "OpenCode plugin: {0}": ("OpenCode 外掛：{0}", "OpenCode プラグイン：{0}"),
    "every approved OpenCode plugin still has its approved bytes": (
        "每個已核准的 OpenCode 外掛內容都沒變",
        "承認済みの OpenCode プラグインはすべて承認時の内容のままです",
    ),
    "no OpenCode conversation is connected yet (no runtime manifest)": (
        "還沒有連接任何 OpenCode 對話（沒有 runtime manifest）",
        "OpenCode の会話はまだ接続されていません（runtime manifest なし）",
    ),
    "the runtime manifest {0} is missing": (
        "缺少 runtime manifest {0}",
        "runtime manifest {0} がありません",
    ),
    "the observer did not answer, so the projects' features are not listed": (
        "observer 沒有回應，所以無法列出各專案的功能",
        "オブザーバーが応答しないため、プロジェクトの機能は一覧できません",
    ),
    "{0}: {1} conversation(s); {2}": ("{0}：{1} 個對話；{2}", "{0}：会話 {1}。{2}"),
    "{0} (off): {1} conversation(s); {2}": (
        "{0}（關）：{1} 個對話；{2}",
        "{0}（オフ）：会話 {1}。{2}",
    ),
    "{0} message(s) being worked on, {1} reply part(s) still to send to Zulip": (
        "{0} 則訊息處理中，{1} 段回覆還要送到 Zulip",
        "処理中のメッセージ {0} 件、Zulip へ送る返信 {1} 件",
    ),
    "{0} message(s) wait in paused topics until someone there continues them (the bridge never does that for them)": (
        "{0} 則訊息停在已暫停的話題，要等話題裡的人繼續（橋接絕不代為繼續）",
        "{0} 件のメッセージが一時停止中のトピックで、そこにいる人が続けるのを待っています（ブリッジが代わりに続けることはありません）",
    ),
    "{0} topic(s) are paused (`!go` there continues them)": (
        "{0} 個話題已暫停（在話題裡送 `!go` 即可繼續）",
        "{0} 件のトピックが一時停止中です（そこで `!go` を送ると続きます）",
    ),
    "{0} message(s) may or may not have reached OpenCode; the topic asks the person to check": (
        "{0} 則訊息不確定是否已送到 OpenCode；話題會請當事人確認",
        "{0} 件のメッセージが OpenCode に届いたか不明です。トピックで本人に確認を求めています",
    ),
    "{0} time(s) today part of a conversation could not be read back; that topic says how to reconnect": (
        "今天有 {0} 次無法讀回部分對話；該話題會說明如何重新連接",
        "今日は {0} 回、会話の一部を読み戻せませんでした。そのトピックに再接続の方法があります",
    ),
    "nothing worth noting in the journal": (
        "記錄裡沒有值得注意的事",
        "ジャーナルに特に気になる点はありません",
    ),
    "{0} x{1}: {2} (normal)": ("{0} x{1}：{2}（正常）", "{0} x{1}：{2}（正常）"),
    "{0} x{1}: {2}; not every watch came back yet": (
        "{0} x{1}：{2}；還有監看沒有接回",
        "{0} x{1}：{2}。まだ戻っていない監視があります",
    ),
    "{0} x{1}: {2}; more than usual": (
        "{0} x{1}：{2}；比平常多",
        "{0} x{1}：{2}。いつもより多めです",
    ),
    "only {0} GiB free: the database and backups need room": (
        "只剩 {0} GiB：資料庫與備份需要空間",
        "空きは {0} GiB だけです：データベースとバックアップに空きが必要です",
    ),
    "{0} GiB free; keep at least 12 GiB for upgrades and backups": (
        "剩 {0} GiB；升級與備份至少要留 12 GiB",
        "空き {0} GiB。アップグレードとバックアップ用に 12 GiB 以上残してください",
    ),
    "{0} GiB free": ("剩 {0} GiB", "空き {0} GiB"),
    "next: {0}": ("下一步：{0}", "次に：{0}"),
    "All is well.": ("一切正常。", "すべて正常です。"),
    "{0} thing(s) need you: run the 'next:' command under each X.": (
        "有 {0} 件事需要你處理：請執行每個 X 下方「下一步」的指令。",
        "対応が必要なことが {0} 件あります：各 X の下にある「次に」のコマンドを実行してください。",
    ),
    # what journal codes mean
    "work put off and read again a moment later": (
        "工作延後，稍後重新讀取",
        "作業を後回しにし、少し後で読み直します",
    ),
    "the bridge lost its watch on a conversation (it reconnects by itself)": (
        "橋接對某個對話的監看斷線（會自動接回）",
        "ブリッジが会話の監視を失いました（自動で再接続します）",
    ),
    "the watch on a conversation came back": ("對話的監看已接回", "会話の監視が戻りました"),
    "OpenCode refused one request; the bridge tries again (0-2 an hour is usual)": (
        "OpenCode 拒絕了一次請求；橋接會重試（每小時 0–2 次屬正常）",
        "OpenCode がリクエストを 1 回拒否しました。ブリッジはやり直します（1 時間に 0〜2 回は普通）",
    ),
    "a routine check of a conversation's rules": ("例行檢查對話的規則", "会話のルールの定期確認"),
    "topics picked up again after a restart": (
        "重新啟動後話題已接續",
        "再起動後にトピックを再開しました",
    ),
    "a Zulip change paused the topics it touches until it is read again": (
        "Zulip 有變更，相關話題先暫停到重新讀取為止",
        "Zulip の変更により、関係するトピックを読み直すまで一時停止しました",
    ),
    "an approved OpenCode plugin changed and the bridge refuses to run with it": (
        "已核准的 OpenCode 外掛被改過，橋接拒絕帶著它執行",
        "承認済みの OpenCode プラグインが変わり、ブリッジはこのままでは動きません",
    ),
    "read the plugin, then: sudo /opt/jt-oz-bridge/install.py approve-plugin": (
        "先閱讀外掛，再執行：sudo /opt/jt-oz-bridge/install.py approve-plugin",
        "プラグインを読んでから：sudo /opt/jt-oz-bridge/install.py approve-plugin",
    ),
    "a part of the bridge failed": ("橋接的某個部分失敗", "ブリッジの一部が失敗しました"),
    "a new conversation could not be restored yet": (
        "有個新對話暫時無法還原",
        "新しい会話をまだ復元できていません",
    ),
    "a program error": ("程式錯誤", "プログラムのエラー"),
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "action",
        nargs="?",
        default="install",
        choices=(
            "install",
            "stage",
            "rollback",
            "zulip",
            "approve-plugin",
            "project",
            "status",
            "settings",
            "topics",
            "access",
            "download",
            "bundle",
        ),
    )
    parser.add_argument(
        "project_id",
        nargs="?",
        help="project: the project to connect or update; topics, access: only this project",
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
    parser.add_argument("--json", action="store_true", help="status: one JSON object")
    parser.add_argument(
        "--no-names",
        action="store_true",
        help="status, settings, topics, access: IDs only, without asking Zulip for names",
    )
    parser.add_argument("--all", action="store_true", help="topics: also unbound topics")
    parser.add_argument(
        "--lang",
        choices=LANGUAGES,
        help="language of the output (default: JTOZ_LANG, LC_ALL, LC_MESSAGES or LANG)",
    )
    parser.add_argument("--url", help="zulip: the Zulip server, https://chat.example.com")
    parser.add_argument("--bot-email", help="zulip: the bot's email address")
    parser.add_argument(
        "--channel",
        action="append",
        default=[],
        help="zulip: a private channel (repeatable); topics: one channel's ID",
    )
    parser.add_argument(
        "--api-key-file", type=Path, help="zulip: read the bot's API key from this file"
    )
    parser.add_argument(
        "--set",
        dest="sets",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="settings: change one reviewed setting (repeatable)",
    )
    for name in ("wheel", "sbom", "requirements", "source", "out"):
        parser.add_argument(f"--{name}", type=Path, help=f"bundle: the {name}")
    project = parser.add_argument_group("project")
    project.add_argument("--tag", help="project: name of this run; finished steps are kept")
    project.add_argument("--session", help="project: the existing conversation to connect")
    project.add_argument("--directory", type=Path, help="project: its workspace directory")
    project.add_argument("--native-project", help="project: OpenCode's project ID for it")
    project.add_argument("--locale", default="zh-TW", help="project: topic language")
    project.add_argument(
        "--new-conversations", action="store_true", help="project: allow `!new` in chat"
    )
    project.add_argument(
        "--permissions", type=Path, help="project: JSON rules for new conversations"
    )
    project.add_argument("--creation-template-sha256", help="project: from the plan")
    project.add_argument(CREATION_FLAG, dest="confirm_create", action="store_true")
    project.add_argument("--subagents", action="store_true", help="project: allow subagents")
    project.add_argument("--lineage-target", help="project: disposable conversation to observe")
    project.add_argument("--lineage-plan-sha256", help="project: from the plan")
    project.add_argument(LINEAGE_FLAG, dest="confirm_prompts", action="store_true")
    project.add_argument("--compact", action="store_true", help="project: allow `!compact`")
    project.add_argument(
        "--compact-evidence", type=Path, help="project: the sealed compaction observation"
    )
    project.add_argument(
        "--stage-only", action="store_true", help="project: build and check, switch nothing"
    )
    args = parser.parse_args(argv)
    global LANGUAGE
    LANGUAGE = language_from(args.lang, os.environ)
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
            say_raw(
                str(make_bundle(args.wheel, args.sbom, args.requirements, args.source, args.out))
            )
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
        installer.names = not args.no_names
        if args.action == "rollback":
            return installer.rollback()
        if args.action == "zulip":
            return installer.connect_zulip(
                args.url, args.bot_email, args.channel, args.api_key_file
            )
        if args.action == "approve-plugin":
            return installer.approve_plugins()
        if args.action == "project":
            return connect_project(installer, args, here)
        if args.action == "status":
            return show_status(installer, args.json)
        if args.action == "settings":
            return installer.change_settings(args.sets)
        if args.action == "topics":
            if len(args.channel) > 1 or not all(c.isdigit() for c in args.channel):
                raise Stop("topics takes one --channel, by its ID")
            channel = int(args.channel[0]) if args.channel else None
            return show_topics(installer, args.project_id, channel, args.all)
        if args.action == "access":
            return show_access(installer, args.project_id)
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
        print(localize(f"STOPPED: {stop}"), file=sys.stderr, flush=True)
        return EXIT_FAILED


if __name__ == "__main__":
    sys.exit(main())
