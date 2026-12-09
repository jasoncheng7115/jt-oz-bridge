"""ops/server/install.py against a recording fake host; no root, systemd, network or OpenCode.

The bundle is built from this checkout's own config example and ops files. The fake host
answers systemctl, runuser and the venv tools from a small state model, so these tests
check the order and the decisions of a first install, an upgrade and a rollback, not an
installed service.
"""

import hashlib
import importlib.util
import json
import sqlite3
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from jt_oz_bridge.config import load_settings

ROOT = Path(__file__).parents[2]
TOOL = ROOT / "ops" / "server" / "install.py"
SPEC = importlib.util.spec_from_file_location("install_tool", TOOL)
tool = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = tool  # dataclasses look the module up while it loads
SPEC.loader.exec_module(tool)

VERSION = "0.1.5"
COMPONENTS = [("aiosqlite", "0.21.0"), ("SQLAlchemy", "2.0.41")]
OLD = "a" * 64


def sbom(wheel_sha, components=COMPONENTS):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"component": {"hashes": [{"alg": "SHA-256", "content": wheel_sha}]}},
        "components": [{"name": name, "version": version} for name, version in components],
    }


def make_bundle(tmp_path, components=COMPONENTS):
    source = tmp_path / "build"
    source.mkdir(parents=True)
    wheel = source / f"jt_oz_bridge-{VERSION}-py3-none-any.whl"
    wheel.write_bytes(b"wheel bytes")
    wheel_sha = hashlib.sha256(wheel.read_bytes()).hexdigest()
    bom = source / "bom.json"
    bom.write_text(json.dumps(sbom(wheel_sha, components)))
    requirements = source / "requirements.txt"
    requirements.write_text("aiosqlite==0.21.0 --hash=sha256:" + "0" * 64 + "\n")
    out = tmp_path / "dist"
    out.mkdir()
    archive = tool.make_bundle(wheel, bom, requirements, ROOT, out)
    unpacked = tmp_path / "unpacked"
    with tarfile.open(archive) as handle:
        handle.extractall(unpacked, filter="data")
    return unpacked / f"jt-oz-bridge-{VERSION}", wheel_sha


def layout(tmp_path):
    base = tmp_path / "host"
    return tool.Layout(
        prefix=base / "opt/jt-oz-bridge",
        etc=base / "etc/jt-oz-bridge",
        state=base / "var/lib/jt-oz-bridge",
        backups=base / "var/backups/jt-oz-bridge",
        units=base / "etc/systemd/system",
        cli=base / "usr/local/bin/jt-oz-bridge",
    )


class FakeHost(tool.Host):
    def __init__(self, layout, schemas=None, components=COMPONENTS):
        self.layout = layout
        self.commands = []
        self.clock = 1_000_000.0
        self.schemas = schemas or {}
        self.components = components
        self.active = set()
        self.user_exists = False
        self.journal = ""
        self.ready_after_start = True
        self.opencode = "MainPID=42\nNRestarts=0\nInvocationID=x\n"
        self.loaded = {"jt-oz-bridge.service", "jt-oz-observer.service", "opencode.service"}
        self.zulip = {}
        self.secret = ""
        self.terminal = False
        self.answers = []
        self.prompts = []

    def zulip_get(self, url, auth):
        self.commands.append(["GET", url, auth])
        path = url.split("/api/v1/")[1]
        if path not in self.zulip:
            raise tool.Stop(f"Zulip answered 400 BAD_REQUEST for {path}")
        return self.zulip[path]

    def zulip_lookup(self, url, auth):
        return self.zulip_get(url, auth)

    def read_key(self, path):
        # Never a real key file: a test's key is the fake host's.
        if not self.secret:
            raise FileNotFoundError(path)
        return self.secret

    def ask_secret(self, prompt):
        return self.secret

    def ask(self, prompt):
        self.prompts.append(prompt)
        return self.answers.pop(0)

    def interactive(self):
        return self.terminal

    def run(self, command, *, check=True, env=None):
        self.commands.append(command)
        out, code = self.answer(command)
        if check and code:
            raise tool.Stop(f"{command[0]} failed")
        return subprocess.CompletedProcess(command, code, out, "")

    def release_of(self, command):
        for part in command:
            if "/releases/" in part:
                return part.split("/releases/")[1][:64]
        return None

    def answer(self, command):
        head = command[0]
        joined = " ".join(command)
        if head == "id":
            return "", 0 if self.user_exists else 1
        if "sys.version_info" in joined:
            return "3 13\n", 0
        if "CURRENT_REVISION" in joined:
            return self.schemas.get(self.release_of(command), "0038_prompt_schedules") + "\n", 0
        if "importlib.metadata" in joined:
            listed = [*self.components, ("jt-oz-bridge", VERSION), ("pip", "25.0")]
            return json.dumps(listed), 0
        if head.endswith("uv") and command[1] == "venv":
            venv = Path(command[-1])
            (venv / "bin").mkdir(parents=True)
            (venv / "bin/python").write_text("")
            return "", 0
        if head.endswith("uv") and "--no-deps" in command:
            (Path(command[command.index("--python") + 1]).parent / "jt-oz-bridge").write_text("")
            return "", 0
        if head == "runuser":
            verb = command[command.index("--config") + 2]
            if verb == "generate-key":
                Path(command[-1]).write_text("key")
            return "{}", 0
        if head == "systemctl":
            return self.systemctl(command[1:])
        if head == "journalctl":
            return self.journal, 0
        return "", 0

    def selected(self, unit):
        directory = self.layout.dropins(unit)
        for conf in sorted(directory.glob("*.conf")) if directory.is_dir() else []:
            if "ExecStart=" in conf.read_text():
                return conf.read_text()
        return ""

    def systemctl(self, args):
        verb = args[0]
        if verb == "show":
            unit = args[1]
            if unit == "opencode.service" and args[3] == "MainPID":
                return self.opencode, 0
            prop = args[3]
            if prop == "LoadState":
                return ("loaded" if unit in self.loaded else "not-found") + "\n", 0
            if prop == "ActiveState":
                return ("active" if unit in self.active else "inactive") + "\n", 0
            if prop == "NRestarts":
                return "0\n", 0
            if prop == "ExecStart":
                return self.selected(unit), 0
        if verb in ("start", "enable"):
            units = [unit for unit in args[1:] if unit.endswith(".service")]
            self.active.update(units)
        if verb == "stop":
            self.active.difference_update(args[1:])
        return "", 0

    def ready(self, url):
        return self.ready_after_start and "jt-oz-bridge.service" in self.active

    def chown(self, path, user, group):
        pass

    def sleep(self, seconds):
        self.clock += seconds

    def now(self):
        return self.clock

    def is_root(self):
        return True

    def verbs(self):
        """The mutating systemctl and runuser steps, in order."""
        found = []
        for command in self.commands:
            if command[0] == "systemctl" and command[1] != "show":
                found.append(" ".join(command[1:]))
            elif command[0] == "runuser":
                verb = command[command.index("--config") + 2]
                found.append(f"{verb}@{self.release_of(command)[:4]}")
        return found


def installer(tmp_path, bundle_root, host=None, plan=False):
    place = layout(tmp_path)
    host = host or FakeHost(place)
    built = tool.Installer(place, host, plan=plan)
    bundle = tool.read_bundle(bundle_root)
    built.uv = Path("/usr/bin/uv")
    built.python = Path("/usr/bin/python3.13")
    return built, bundle, host, place


def existing(place, sha=OLD, observer=True, database=None):
    """A host that already runs release `sha`, with the observer, config and database."""
    release = place.releases / sha
    (release / "venv/bin").mkdir(parents=True)
    (release / "venv/bin/jt-oz-bridge").write_text("")
    (release / "venv/bin/python").write_text("")
    place.etc.mkdir(parents=True)
    url = f"sqlite+aiosqlite:///{database}" if database else "sqlite+aiosqlite:///missing.db"
    place.config.write_text(f'[database]\nurl = "{url}"\n')
    place.state.mkdir(parents=True)
    for unit in (tool.MAIN, tool.OBSERVER) if observer else (tool.MAIN,):
        directory = place.dropins(unit)
        directory.mkdir(parents=True)
        (directory / "10-guard.conf").write_text("[Service]\nEnvironment=A=1\n")
        args = "serve" if unit == tool.MAIN else "observe-serve --policy /etc/p.json"
        (directory / "90-qualified-release.conf").write_text(
            f"[Service]\nExecStart=\nExecStart={release}/venv/bin/jt-oz-bridge --config c {args}\n"
        )
    place.cli.parent.mkdir(parents=True)
    place.cli.symlink_to(release / "venv/bin/jt-oz-bridge")


def database(path, pending=0):
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE deliveries (state TEXT)")
    connection.execute("CREATE TABLE actions (state TEXT)")
    connection.executemany("INSERT INTO deliveries VALUES (?)", [("pending",)] * pending)
    connection.execute("INSERT INTO actions VALUES ('running')")
    connection.commit()
    connection.close()
    return path


def test_a_bundle_carries_every_part_and_its_checksums_hold(tmp_path):
    root, wheel_sha = make_bundle(tmp_path)
    bundle = tool.read_bundle(root)
    assert (bundle.version, bundle.sha, bundle.offline) == (VERSION, wheel_sha, False)
    names = {path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()}
    assert {
        "install.py",
        "config.example.toml",
        "requirements.txt",
        f"jt-oz-bridge-{VERSION}.sbom.cdx.json",
        "ops/jt-oz-bridge.service",
        "ops/jt-oz-observer.service",
        "ops/owner-probe.py",
        "SHA256SUMS",
    } <= names
    # Evidence and host records next to the units never travel in a bundle.
    assert not [
        name
        for name in names
        if name.endswith((".json", ".md", ".nft", ".conf")) and "sbom" not in name
    ]
    assert (root / "install.py").stat().st_mode & 0o111


def test_a_changed_or_unlisted_file_stops_before_anything_happens(tmp_path):
    root, _ = make_bundle(tmp_path)
    (root / "ops/jt-oz-bridge.service").write_text("[Service]\nUser=root\n")
    with pytest.raises(tool.Stop, match="does not match SHA256SUMS"):
        tool.read_bundle(root)
    root2, _ = make_bundle(tmp_path / "second")
    (root2 / "ops/extra.py").write_text("print()")
    with pytest.raises(tool.Stop, match="not covered by SHA256SUMS"):
        tool.read_bundle(root2)


def test_a_first_install_sets_up_everything_and_starts_the_service(tmp_path):
    root, wheel_sha = make_bundle(tmp_path)
    built, bundle, host, place = installer(tmp_path, root)
    assert built.first_install(bundle) == tool.EXIT_OK
    release = place.releases / wheel_sha
    assert host.verbs() == [
        f"validate@{wheel_sha[:4]}",
        f"generate-key@{wheel_sha[:4]}",
        f"migrate@{wheel_sha[:4]}",
        "daemon-reload",
        f"enable --now {tool.MAIN}",
    ]
    assert ["useradd"] == [c[0] for c in host.commands if c[0] == "useradd"]
    install = next(c for c in host.commands if "--require-hashes" in c)
    assert install[-1] == str(release / "requirements.txt")
    key = place.secrets / "master.key"
    assert place.config.read_text() == tool.CONFIG_TEMPLATE.format(key=key)
    assert oct(place.config.stat().st_mode & 0o777) == "0o640"
    # Without a terminal nothing is asked.
    assert host.prompts == []
    dropin = (place.dropins(tool.MAIN) / tool.RELEASE_DROPIN).read_text()
    assert f"ExecStart={release}/venv/bin/jt-oz-bridge --config {place.config} serve" in dropin
    assert (place.units / tool.MAIN).read_bytes() == (ROOT / "ops/server" / tool.MAIN).read_bytes()
    assert place.cli.resolve() == (release / "venv/bin/jt-oz-bridge").resolve()
    assert (place.prefix / "install.py").read_bytes() == TOOL.read_bytes()
    history = [json.loads(line) for line in place.history.read_text().splitlines()]
    assert history[-1]["action"] == "install" and history[-1]["new"] == wheel_sha


def test_the_short_first_configuration_is_the_defaults_with_the_key_file(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(tool.CONFIG_TEMPLATE.format(key="/etc/jt-oz-bridge/secrets/master.key"))
    settings = load_settings(path)
    assert settings.security.secret_key_ref == "file:/etc/jt-oz-bridge/secrets/master.key"
    assert settings.database.url is None and settings.database.url_ref is None
    assert settings.app.state_dir == Path("/var/lib/jt-oz-bridge")
    assert not settings.runtime.enabled
    assert (settings.zulip_realms, settings.opencode_backends, settings.projects) == ([], [], [])


def test_a_first_install_at_a_terminal_offers_to_connect_zulip(tmp_path):
    root, _ = make_bundle(tmp_path)
    built, bundle, host, place = installer(tmp_path, root)
    host.terminal, host.secret, host.zulip = True, KEY, zulip_answers()
    host.answers = ["", "https://chat.example.com", "bot@example.com", ""]
    assert built.first_install(bundle) == tool.EXIT_OK
    assert host.prompts[0] == "Connect Zulip now? [Y/n] "
    assert "[jt-oz-bridge]" in host.prompts[-1]
    realm = load_settings(place.config).zulip_realms[0]
    assert (realm.id, realm.enabled, realm.allowed_channel_ids) == ("primary", True, [4])
    assert (realm.allowed_user_ids, realm.bot_email) == ([8, 9], "bot@example.com")


def test_a_first_install_leaves_zulip_for_later_when_told_no_or_when_zulip_refuses(
    tmp_path, capsys
):
    root, _ = make_bundle(tmp_path)
    built, bundle, host, place = installer(tmp_path, root)
    host.terminal, host.answers = True, ["n"]
    assert built.first_install(bundle) == tool.EXIT_OK
    assert "[[zulip_realms]]" not in place.config.read_text()
    assert "install.py zulip" in capsys.readouterr().out
    root2, _ = make_bundle(tmp_path / "second")
    built, bundle, host, place = installer(tmp_path / "second", root2)
    host.terminal, host.secret, host.zulip = True, KEY, zulip_answers(private=False)
    host.answers = ["y", "https://chat.example.com", "bot@example.com", "jt-oz-bridge"]
    assert built.first_install(bundle) == tool.EXIT_OK
    out = capsys.readouterr().out
    assert "Zulip is not connected yet" in out and "is public" in out
    assert "[[zulip_realms]]" not in place.config.read_text()
    assert not (place.secrets / "zulip-api-key").exists()


def test_a_first_install_keeps_a_configuration_and_key_that_exist(tmp_path):
    root, wheel_sha = make_bundle(tmp_path)
    built, bundle, host, place = installer(tmp_path, root)
    host.user_exists = True
    place.secrets.mkdir(parents=True)
    place.config.write_text("[app]\n")
    (place.secrets / "master.key").write_text("old key")
    built.first_install(bundle)
    assert place.config.read_text() == "[app]\n"
    assert (place.secrets / "master.key").read_text() == "old key"
    assert not [c for c in host.commands if c[0] == "useradd"]
    assert f"generate-key@{wheel_sha[:4]}" not in host.verbs()


def test_a_plan_changes_nothing(tmp_path):
    root, _ = make_bundle(tmp_path)
    built, bundle, host, place = installer(tmp_path, root, plan=True)
    assert built.first_install(bundle) == tool.EXIT_OK
    assert not (tmp_path / "host").exists()
    assert host.verbs() == []


def test_an_upgrade_backs_up_with_the_old_release_then_migrates_and_switches(tmp_path):
    root, new = make_bundle(tmp_path)
    built, bundle, host, place = installer(tmp_path, root)
    existing(place, database=database(tmp_path / "bridge.db"))
    host.active = {tool.MAIN, tool.OBSERVER}
    assert built.upgrade(bundle, tool.installed(place), 0) == tool.EXIT_OK
    assert host.verbs() == [
        f"validate@{new[:4]}",
        f"stop {tool.OBSERVER} {tool.MAIN}",
        f"backup@{OLD[:4]}",
        f"migrate@{new[:4]}",
        "daemon-reload",
        f"reset-failed {tool.MAIN} {tool.OBSERVER}",
        f"start {tool.MAIN}",
        f"start {tool.OBSERVER}",
    ]
    for unit in (tool.MAIN, tool.OBSERVER):
        selected = (place.dropins(unit) / "90-qualified-release.conf").read_text()
        assert new in selected and OLD not in selected
        assert (place.dropins(unit) / "10-guard.conf").read_text() == "[Service]\nEnvironment=A=1\n"
    assert place.cli.resolve() == (place.releases / new / "venv/bin/jt-oz-bridge").resolve()
    assert (place.releases / OLD / "venv/bin/jt-oz-bridge").exists()
    last = json.loads(place.history.read_text().splitlines()[-1])
    assert (last["action"], last["old"], last["new"]) == ("upgrade", OLD, new)
    assert last["backup"].startswith(str(place.backups / "pre-upgrade-"))


def test_an_upgrade_waits_for_output_owed_to_zulip_and_changes_nothing_meanwhile(tmp_path):
    root, _ = make_bundle(tmp_path)
    built, bundle, host, place = installer(tmp_path, root)
    existing(place, database=database(tmp_path / "bridge.db", pending=2))
    host.active = {tool.MAIN, tool.OBSERVER}
    with pytest.raises(tool.Stop, match="2 message"):
        built.upgrade(bundle, tool.installed(place), 1)
    assert not [verb for verb in host.verbs() if verb.startswith(("stop", "migrate", "backup"))]
    assert OLD in (place.dropins(tool.MAIN) / "90-qualified-release.conf").read_text()
    assert host.clock >= 1_000_000 + 60


def test_without_a_database_url_the_wait_reads_bridge_db_in_state_dir(tmp_path):
    root, _ = make_bundle(tmp_path)
    built, bundle, host, place = installer(tmp_path, root)
    existing(place)
    state = tmp_path / "service"
    state.mkdir()
    database(state / "bridge.db", pending=1)
    place.config.write_text(
        f'[app]\n"state_dir" = "{state}"\n\n[database]\nsqlite_busy_timeout_ms = 5\n'
    )
    host.active = {tool.MAIN, tool.OBSERVER}
    with pytest.raises(tool.Stop, match="1 message"):
        built.upgrade(bundle, tool.installed(place), 1)
    assert not [verb for verb in host.verbs() if verb.startswith(("stop", "migrate", "backup"))]


def test_a_database_behind_url_ref_is_not_read_as_sqlite(tmp_path, capsys):
    root, _ = make_bundle(tmp_path)
    built, _, _, place = installer(tmp_path, root)
    existing(place)
    database(place.state / "bridge.db", pending=1)
    place.config.write_text(
        f'[app]\nstate_dir = "{place.state}"\n\n[database]\nurl_ref = "env:DB"\n'
    )
    assert built.unfinished() is None
    built.wait_idle(60)
    assert "no SQLite database to read" in capsys.readouterr().out


def test_a_failed_watch_switches_back_when_the_schema_did_not_change(tmp_path):
    root, _ = make_bundle(tmp_path)
    built, bundle, host, place = installer(tmp_path, root)
    existing(place, database=database(tmp_path / "bridge.db"))
    before = {
        u: (place.dropins(u) / "90-qualified-release.conf").read_text()
        for u in (tool.MAIN, tool.OBSERVER)
    }
    host.active = {tool.MAIN, tool.OBSERVER}
    host.journal = "runtime_component_failed component=x\n"
    assert built.upgrade(bundle, tool.installed(place), 0) == tool.EXIT_ROLLED_BACK
    for unit, text in before.items():
        assert (place.dropins(unit) / "90-qualified-release.conf").read_text() == text
    assert place.cli.resolve() == (place.releases / OLD / "venv/bin/jt-oz-bridge").resolve()
    assert host.verbs()[-2:] == [f"start {tool.MAIN}", f"start {tool.OBSERVER}"]
    assert json.loads(place.history.read_text().splitlines()[-1])["action"] == "upgrade-rolled-back"


def test_an_opencode_restart_during_the_upgrade_fails_the_watch(tmp_path):
    root, _ = make_bundle(tmp_path)
    built, bundle, host, place = installer(tmp_path, root)
    existing(place)
    host.active = {tool.MAIN}

    original = host.systemctl

    def restarted(args):
        if args[0] == "start" and args[1] == tool.MAIN:
            host.opencode = "MainPID=43\nNRestarts=0\nInvocationID=y\n"
        return original(args)

    host.systemctl = restarted
    assert built.upgrade(bundle, tool.installed(place), 0) == tool.EXIT_ROLLED_BACK
    # The installer reports it; it never starts, stops or restarts OpenCode itself.
    assert not [
        c
        for c in host.commands
        if c[0] == "systemctl" and c[1] != "show" and "opencode.service" in c
    ]


def test_a_failure_after_a_schema_change_stops_and_asks_for_a_restore(tmp_path):
    root, new = make_bundle(tmp_path)
    host_layout = layout(tmp_path)
    host = FakeHost(host_layout, schemas={OLD: "0038_prompt_schedules", new: "0039_next"})
    built, bundle, host, place = installer(tmp_path, root, host=host)
    existing(place)
    host.active = {tool.MAIN, tool.OBSERVER}
    host.ready_after_start = False
    assert built.upgrade(bundle, tool.installed(place), 0) == tool.EXIT_NEEDS_RESTORE
    assert host.verbs()[-1] == f"stop {tool.OBSERVER} {tool.MAIN}"
    assert f"start {tool.MAIN}" == host.verbs()[-2]
    last = json.loads(place.history.read_text().splitlines()[-1])
    assert (last["action"], last["schema_after"]) == ("upgrade-failed", "0039_next")


def test_a_failed_backup_restarts_the_release_that_was_running(tmp_path):
    root, _ = make_bundle(tmp_path)
    built, bundle, host, place = installer(tmp_path, root)
    existing(place)
    host.active = {tool.MAIN, tool.OBSERVER}
    original = host.answer

    def failing(command):
        if command[0] == "runuser" and "backup" in command:
            return "", 1
        return original(command)

    host.answer = failing
    with pytest.raises(tool.Stop, match="backup failed"):
        built.upgrade(bundle, tool.installed(place), 0)
    assert host.verbs()[-2:] == [f"start {tool.MAIN}", f"start {tool.OBSERVER}"]
    assert not [verb for verb in host.verbs() if verb.startswith("migrate")]
    assert OLD in (place.dropins(tool.MAIN) / "90-qualified-release.conf").read_text()


def test_rollback_goes_back_only_over_an_unchanged_schema(tmp_path):
    root, new = make_bundle(tmp_path)
    built, bundle, host, place = installer(tmp_path, root)
    existing(place)
    host.active = {tool.MAIN, tool.OBSERVER}
    built.upgrade(bundle, tool.installed(place), 0)
    assert built.rollback() == tool.EXIT_OK
    assert OLD in (place.dropins(tool.OBSERVER) / "90-qualified-release.conf").read_text()
    assert place.cli.resolve() == (place.releases / OLD / "venv/bin/jt-oz-bridge").resolve()
    with pytest.raises(tool.Stop, match="no upgrade to undo"):
        built.rollback()


def test_rollback_refuses_after_a_schema_change(tmp_path):
    root, new = make_bundle(tmp_path)
    place = layout(tmp_path)
    host = FakeHost(place, schemas={new: "0039_next"})
    built, bundle, host, place = installer(tmp_path, root, host=host)
    existing(place)
    host.active = {tool.MAIN}
    assert built.upgrade(bundle, tool.installed(place), 0) == tool.EXIT_OK
    with pytest.raises(tool.Stop, match="changed the schema"):
        built.rollback()


def test_an_sbom_that_does_not_match_the_venv_stops_the_install(tmp_path):
    root, _ = make_bundle(tmp_path, components=[("aiosqlite", "0.20.0")])
    built, bundle, host, place = installer(tmp_path, root)
    with pytest.raises(tool.Stop, match="SBOM does not match"):
        built.first_install(bundle)
    assert not (place.dropins(tool.MAIN)).exists()


def test_the_release_in_use_again_is_a_no_op(tmp_path):
    root, new = make_bundle(tmp_path)
    built, bundle, host, place = installer(tmp_path, root)
    existing(place, sha=new)
    assert built.upgrade(bundle, tool.installed(place), 0) == tool.EXIT_OK
    assert host.verbs() == []


def test_units_that_select_different_releases_stop_the_installer(tmp_path):
    place = layout(tmp_path)
    existing(place)
    observer = place.dropins(tool.OBSERVER) / "90-qualified-release.conf"
    observer.write_text(observer.read_text().replace(OLD, "b" * 64))
    with pytest.raises(tool.Stop, match="different releases"):
        tool.installed(place)


def test_a_python_under_home_is_never_used(tmp_path):
    root, _ = make_bundle(tmp_path)
    built, bundle, host, place = installer(tmp_path, root)
    assert not built.usable_python(Path("/home/someone/python3.13"))
    assert not built.usable_python(Path("/root/.local/python3.13"))


def test_stage_installs_beside_the_running_release_and_switches_nothing(tmp_path, capsys):
    root, new = make_bundle(tmp_path)
    built, bundle, host, place = installer(tmp_path, root)
    existing(place)
    host.active = {tool.MAIN, tool.OBSERVER}
    assert built.stage(bundle) == tool.EXIT_OK
    assert (place.releases / new / "venv/bin/jt-oz-bridge").is_file()
    assert host.verbs() == [f"validate@{new[:4]}"]
    assert OLD in (place.dropins(tool.MAIN) / "90-qualified-release.conf").read_text()
    # A plan over the staged release can name its schema.
    planned = tool.Installer(place, host, plan=True)
    planned.uv, planned.python = built.uv, built.python
    assert planned.upgrade(bundle, tool.installed(place), 0) == tool.EXIT_OK
    assert "back up, no schema change, switch" in capsys.readouterr().out
    # The staged release is reused by the switch, not built again.
    host.commands.clear()
    assert built.upgrade(bundle, tool.installed(place), 0) == tool.EXIT_OK
    assert not [c for c in host.commands if c[0].endswith("uv")]


KEY = "abcdefghijklmnopqrstuvwxyz012345"


def zulip_host(tmp_path, **kwargs):
    """An installed bridge with the example configuration, and a Zulip server that answers."""
    place = layout(tmp_path)
    existing(place)
    place.config.write_text((ROOT / "config.example.toml").read_text())
    host = FakeHost(place)
    host.secret = KEY
    host.zulip = zulip_answers(**kwargs)
    return place, host


def zulip_answers(private=True, bot_in=True, admin=False):
    def person(name, bot=False):
        return {"user": {"full_name": name, "is_active": True, "is_bot": bot}}

    return {
        "server_settings": {"zulip_version": "12.5", "zulip_feature_level": 501},
        "users/me": {"is_bot": True, "is_admin": admin, "user_id": 11, "full_name": "OZ bot"},
        "get_stream_id?stream=jt-oz-bridge": {"stream_id": 4},
        "streams/4": {"stream": {"invite_only": private, "history_public_to_subscribers": False}},
        "streams/4/members": {"subscribers": [9, 8, 12, *([11] if bot_in else [])]},
        "users/8": person("Person A"),
        "users/9": person("Person B"),
        "users/12": person("Other bot", bot=True),
    }


def connect(place, host, plan=False, channels=("jt-oz-bridge",)):
    built = tool.Installer(place, host, plan=plan)
    return built.connect_zulip("https://chat.example.com/", "bot@example.com", list(channels), None)


def test_connecting_zulip_fills_in_the_realm_from_the_channel_with_get_requests_only(
    tmp_path, capsys
):
    place, host = zulip_host(tmp_path)
    before = place.config.read_text()
    assert connect(place, host) == tool.EXIT_OK
    realm = tool.tomllib.loads(place.config.read_text())["zulip_realms"][0]
    assert realm["enabled"] is True
    assert realm["url"] == "https://chat.example.com"
    assert realm["bot_email"] == "bot@example.com"
    assert realm["api_key_ref"] == f"file:{place.secrets / 'zulip-api-key'}"
    assert (realm["allowed_user_ids"], realm["allowed_channel_ids"]) == ([8, 9], [4])
    # Only the realm's lines changed; the rest of the file is byte for byte the same.
    changed = set(place.config.read_text().splitlines()) ^ set(before.splitlines())
    assert all(line.split(" =")[0] in realm for line in changed)
    key = place.secrets / "zulip-api-key"
    assert key.read_text() == KEY + "\n"
    assert key.stat().st_mode & 0o777 == 0o600
    assert [c[1].split("/api/v1/")[1] for c in host.commands if c[0] == "GET"][:2] == [
        "server_settings",
        "users/me",
    ]
    assert host.verbs() == ["validate@aaaa"]
    assert next(place.etc.glob("config.toml.[0-9]*")).read_text() == before
    assert not (place.etc / ".config.toml.check").exists()
    out = capsys.readouterr().out
    assert KEY not in out and KEY not in place.history.read_text()
    assert "not allowed: Other bot" in out
    # Run again: nothing left to change.
    assert connect(place, host) == tool.EXIT_OK
    assert "nothing to change" in capsys.readouterr().out


def test_zulip_adds_the_realm_to_the_short_first_configuration(tmp_path):
    place, host = zulip_host(tmp_path)
    key = place.secrets / "master.key"
    place.config.write_text(tool.CONFIG_TEMPLATE.format(key=key))
    assert connect(place, host) == tool.EXIT_OK
    text = place.config.read_text()
    assert text.startswith(tool.CONFIG_TEMPLATE.format(key=key))
    settings = load_settings(place.config)
    realm = settings.zulip_realms[0]
    assert (realm.id, realm.url, realm.allowed_channel_ids) == (
        "primary",
        "https://chat.example.com",
        [4],
    )
    assert settings.security.secret_key_ref == f"file:{key}"


def test_zulip_asks_for_what_the_command_line_left_out_and_only_at_a_terminal(tmp_path):
    place, host = zulip_host(tmp_path)
    built = tool.Installer(place, host)
    with pytest.raises(tool.Stop, match="--url, --bot-email and --channel"):
        built.connect_zulip("https://chat.example.com", None, [], None)
    assert host.prompts == [] and not host.commands
    host.terminal = True
    host.answers = ["bot@example.com", "jt-oz-bridge"]
    assert built.connect_zulip("https://chat.example.com", None, [], None) == tool.EXIT_OK
    assert len(host.prompts) == 2
    assert tool.tomllib.loads(place.config.read_text())["zulip_realms"][0]["bot_email"] == (
        "bot@example.com"
    )


def test_a_zulip_plan_writes_nothing(tmp_path):
    place, host = zulip_host(tmp_path)
    before = place.config.read_text()
    assert connect(place, host, plan=True) == tool.EXIT_OK
    assert place.config.read_text() == before
    assert not (place.secrets / "zulip-api-key").exists()
    assert host.verbs() == []
    assert not place.history.exists()


@pytest.mark.parametrize(
    ("kwargs", "channels", "message"),
    [
        ({"private": False}, ("jt-oz-bridge",), "is public"),
        ({"bot_in": False}, ("jt-oz-bridge",), "add the bot"),
        ({"admin": True}, ("jt-oz-bridge",), "administrator"),
        ({}, ("other",), "cannot see channel 'other'"),
    ],
)
def test_zulip_refuses_a_public_channel_an_admin_bot_or_a_channel_it_cannot_see(
    tmp_path, kwargs, channels, message
):
    place, host = zulip_host(tmp_path, **kwargs)
    before = place.config.read_text()
    with pytest.raises(tool.Stop, match=message):
        connect(place, host, channels=channels)
    assert place.config.read_text() == before
    assert not (place.secrets / "zulip-api-key").exists()


def test_a_managed_bridge_gets_the_change_beside_its_configuration(tmp_path):
    place, host = zulip_host(tmp_path)
    place.config.write_text(
        place.config.read_text().replace("[runtime]\nenabled = false", "[runtime]\nenabled = true")
    )
    before = place.config.read_text()
    assert connect(place, host) == tool.EXIT_OK
    assert place.config.read_text() == before
    new = tool.tomllib.loads((place.etc / "config.toml.new").read_text())
    assert new["zulip_realms"][0]["allowed_channel_ids"] == [4]


def test_a_multi_line_realm_value_is_left_for_a_person():
    text = '[[zulip_realms]]\nid = "p"\nallowed_user_ids = [\n  8,\n]\n'
    with pytest.raises(tool.Stop, match="multi-line"):
        tool.set_realm(text, {"allowed_user_ids": [9]})


def test_a_sealed_configuration_with_quoted_names_is_edited_in_place():
    realm = '[["zulip_realms"]]\n"id" = "p"\n"allowed_user_ids" = [8]\n\n'
    text = f'[app]\n{realm}["zulip_realms"."request_budget"]\n"requests" = 180\n'
    updated = tool.set_realm(text, {"allowed_user_ids": [8, 9], "enabled": True})
    assert updated == text.replace(
        '"allowed_user_ids" = [8]\n', "allowed_user_ids = [8, 9]\nenabled = true\n"
    )


APPROVED = b"export default async () => ({ event: async () => {} })\n// line kept\n"
CHANGED = b"export default async () => ({ event: async () => send() })\n// line kept\n"


def digest(content):
    return hashlib.sha256(content).hexdigest()


def plugin_host(tmp_path, content=CHANGED, keep=True, sealed=False):
    """An installed, running bridge whose approved OpenCode plugin now has other bytes."""
    place = layout(tmp_path)
    existing(place)
    place.opencode_plugins = tmp_path / "opencode-plugins"
    place.opencode_plugins.mkdir()
    plugin = place.opencode_plugins / "jt-audit.js"
    plugin.write_bytes(content)
    q = '"' if sealed else ""
    backend = (
        f'[[{q}opencode_backends{q}]]\n{q}id{q} = "local"\n'
        f'{q}base_url{q} = "http://127.0.0.1:4096"\n'
        f'{q}credential_ref{q} = "file:/etc/jt-oz-bridge/secrets/opencode"\n\n'
    )
    table = (
        f'[[opencode_backends.observer_plugins]]\n{q}id{q} = "jt-audit"\n'
        f'{q}path{q} = "{plugin}"\n{q}sha256{q} = "{digest(APPROVED)}"\n\n'
    )
    place.config.write_text(
        place.config.read_text() + "\n" + backend + table + '[[projects]]\nid = "p"\n'
    )
    if keep:
        place.approved_plugins.mkdir()
        (place.approved_plugins / digest(APPROVED)).write_bytes(APPROVED)
    host = FakeHost(place)
    host.terminal = True
    host.active = {tool.MAIN, tool.OBSERVER}
    return place, host, plugin


def plugins_in(place):
    return tool.tomllib.loads(place.config.read_text())["opencode_backends"][0]["observer_plugins"]


def test_approving_a_plugin_shows_it_whole_with_a_diff_then_writes_the_hash_and_restarts(
    tmp_path, capsys
):
    place, host, plugin = plugin_host(tmp_path)
    before = place.config.read_text()
    host.answers = [digest(CHANGED)[:8]]
    assert tool.Installer(place, host).approve_plugins() == tool.EXIT_OK
    out = capsys.readouterr().out
    # The whole current file, both hashes and what changed since the kept approved copy.
    assert CHANGED.decode() in out
    assert digest(APPROVED) in out and digest(CHANGED) in out
    assert "-export default async () => ({ event: async () => {} })" in out
    assert "+export default async () => ({ event: async () => send() })" in out
    assert plugins_in(place) == [{"id": "jt-audit", "path": str(plugin), "sha256": digest(CHANGED)}]
    # Only the hash line changed; the previous file is kept.
    changed = set(place.config.read_text().splitlines()) ^ set(before.splitlines())
    assert changed == {f'sha256 = "{digest(APPROVED)}"', f'sha256 = "{digest(CHANGED)}"'}
    assert next(place.etc.glob("config.toml.[0-9]*")).read_text() == before
    # Validate first, then the observer stops, the bridge restarts, /readyz, the observer.
    assert host.verbs() == [
        "validate@aaaa",
        f"stop {tool.OBSERVER}",
        f"reset-failed {tool.MAIN} {tool.OBSERVER}",
        f"restart {tool.MAIN}",
        f"start {tool.OBSERVER}",
    ]
    assert not [c for c in host.commands if c[0] == "systemctl" and "opencode" in " ".join(c)]
    assert plugin.read_bytes() == CHANGED  # a plugin file is never changed
    kept = place.approved_plugins / digest(CHANGED)
    assert kept.read_bytes() == CHANGED and kept.stat().st_mode & 0o777 == 0o640
    history = [json.loads(line) for line in place.history.read_text().splitlines()]
    assert history[-1]["action"] == "approve-plugin"
    assert history[-1]["plugins"] == [
        {"id": "jt-audit", "path": str(plugin), "old": digest(APPROVED), "new": digest(CHANGED)}
    ]
    # Once approved there is nothing left to approve.
    assert tool.Installer(place, host).approve_plugins() == tool.EXIT_OK
    assert "nothing to approve" in capsys.readouterr().out


def test_a_plugin_plan_shows_the_same_and_changes_nothing(tmp_path, capsys):
    place, host, _ = plugin_host(tmp_path, keep=False)
    host.terminal = False
    before = place.config.read_text()
    assert tool.Installer(place, host, plan=True).approve_plugins() == tool.EXIT_OK
    out = capsys.readouterr().out
    assert CHANGED.decode() in out and "there is no diff: read it all" in out
    assert f"would ask you to type {digest(CHANGED)[:8]}" in out
    assert place.config.read_text() == before
    assert host.prompts == [] and host.verbs() == []
    assert not place.approved_plugins.exists() and not place.history.exists()


def test_a_wrong_confirmation_approves_nothing(tmp_path):
    place, host, _ = plugin_host(tmp_path)
    before = place.config.read_text()
    host.answers = ["yes"]
    with pytest.raises(tool.Stop, match="nothing was approved"):
        tool.Installer(place, host).approve_plugins()
    assert len(host.prompts) == 1
    assert place.config.read_text() == before and host.verbs() == []
    assert not (place.approved_plugins / digest(CHANGED)).exists()


def test_approving_needs_a_terminal_and_offers_no_way_around_reading(tmp_path):
    place, host, _ = plugin_host(tmp_path)
    host.terminal = False
    before = place.config.read_text()
    with pytest.raises(tool.Stop, match="at a terminal"):
        tool.Installer(place, host).approve_plugins()
    assert host.prompts == [] and place.config.read_text() == before and host.verbs() == []
    help_text = subprocess.run(
        [sys.executable, str(TOOL), "--help"], capture_output=True, text=True, check=True
    ).stdout
    assert "approve-plugin" in help_text
    assert "--yes" not in help_text and "--force" not in help_text


def test_a_configuration_the_release_refuses_is_never_written(tmp_path):
    place, host, _ = plugin_host(tmp_path)
    before = place.config.read_text()
    host.answers = [digest(CHANGED)[:8]]
    answer = host.answer

    def refuse_validate(command):
        if command[0] == "runuser" and "validate" in command:
            return "", 1
        return answer(command)

    host.answer = refuse_validate
    with pytest.raises(tool.Stop):
        tool.Installer(place, host).approve_plugins()
    assert place.config.read_text() == before
    assert not (place.etc / ".config.toml.check").exists()
    assert host.verbs() == ["validate@aaaa"]


def test_a_bridge_that_does_not_come_back_gets_the_previous_configuration(tmp_path, capsys):
    place, host, _ = plugin_host(tmp_path)
    before = place.config.read_text()
    host.answers = [digest(CHANGED)[:8]]
    host.ready_after_start = False
    with pytest.raises(tool.Stop, match="approval is undone"):
        tool.Installer(place, host).approve_plugins()
    assert place.config.read_text() == before
    restart = [
        f"stop {tool.OBSERVER}",
        f"reset-failed {tool.MAIN} {tool.OBSERVER}",
        f"restart {tool.MAIN}",
    ]
    # Restarted the same way twice, and the observer is not started without /readyz.
    assert host.verbs() == ["validate@aaaa", *restart, *restart]
    assert not (place.approved_plugins / digest(CHANGED)).exists()
    assert not place.history.exists()
    assert "refuses the plugin, as before" in capsys.readouterr().out


def test_a_stopped_bridge_is_left_stopped(tmp_path, capsys):
    place, host, _ = plugin_host(tmp_path)
    host.active = set()
    host.answers = [digest(CHANGED)[:8]]
    assert tool.Installer(place, host).approve_plugins() == tool.EXIT_OK
    assert host.verbs() == ["validate@aaaa"]
    assert "start it when you are ready" in capsys.readouterr().out


def test_a_new_plugin_beside_the_approved_one_is_shown_and_added_to_its_backend(tmp_path, capsys):
    place, host, plugin = plugin_host(tmp_path, content=APPROVED, sealed=True)
    extra = place.opencode_plugins / "jt-extra.js"
    extra.write_bytes(b"export default {}\n")
    (place.opencode_plugins / "notes.txt").write_text("not a plugin")
    (place.opencode_plugins / "jt-link.js").symlink_to(extra)
    host.answers = [digest(extra.read_bytes())[:8]]
    assert tool.Installer(place, host).approve_plugins() == tool.EXIT_OK
    out = capsys.readouterr().out
    assert "(a new file, never approved)" in out and "export default {}" in out
    assert "jt-link.js is a symlink" in out and "notes.txt" not in out
    assert len(host.prompts) == 1
    assert plugins_in(place) == [
        {"id": "jt-audit", "path": str(plugin), "sha256": digest(APPROVED)},
        {"id": "jt-extra", "path": str(extra), "sha256": digest(extra.read_bytes())},
    ]
    # The unchanged approved plugin keeps a copy for the next diff.
    assert (place.approved_plugins / digest(APPROVED)).read_bytes() == APPROVED


def test_terminal_control_characters_in_a_plugin_are_shown_not_run(tmp_path, capsys):
    hostile = b"export default {}\n// \x1b[2J\x1b]0;title\x07 \xe2\x80\xae\n"
    place, host, _ = plugin_host(tmp_path, content=hostile)
    tool.Installer(place, host, plan=True).approve_plugins()
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out and "‮" not in out
    assert "\\x1b[2J" in out and "\\x202e" in out


def test_a_plugin_the_bridge_could_not_read_is_never_approved(tmp_path):
    place, host, plugin = plugin_host(tmp_path)
    plugin.write_bytes(b"x" * (tool.PLUGIN_LIMIT + 1))
    with pytest.raises(tool.Stop, match="nothing can be approved"):
        tool.Installer(place, host).approve_plugins()
    plugin.unlink()
    with pytest.raises(tool.Stop, match="nothing can be approved"):
        tool.Installer(place, host).approve_plugins()
    assert host.prompts == [] and host.verbs() == []


def test_a_sealed_plugin_table_keeps_its_quoted_names():
    path = "/etc/opencode/plugins/a.js"
    text = (
        '[["opencode_backends"]]\n"id" = "b"\n\n[[opencode_backends.observer_plugins]]\n'
        f'"id" = "a"\n"path" = "{path}"\n"sha256" = "{"1" * 64}"\n\n[["projects"]]\n"id" = "p"\n'
    )
    updated = tool.set_plugin_sha(text, path, "2" * 64)
    assert updated == text.replace("1" * 64, "2" * 64)
    with pytest.raises(tool.Stop, match="by hand"):
        tool.set_plugin_sha(text, "/other.js", "2" * 64)
