"""`install.py status` against a fake host: read-only, plain answers, a next command per problem.

No root, systemd, network, OpenCode or Zulip: the fake host answers systemctl, journalctl,
the local CLI's `access --json`, TCP reachability and free disk space.
"""

import hashlib
import importlib.util
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parents[2]
TOOL = ROOT / "ops" / "server" / "install.py"
SPEC = importlib.util.spec_from_file_location("install_tool_status", TOOL)
tool = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = tool  # dataclasses look the module up while it loads
SPEC.loader.exec_module(tool)

NEW, OLD = "b" * 64, "a" * 64
PLUGIN = b"export default async () => ({})\n"
ACCESS = {
    "status": "ok",
    "access": {
        "realm_id": "primary",
        "realm_url": "https://chat.example",
        "projects": [
            {
                "project_id": "mcp-agent",
                "backend_id": "dev",
                "enabled": True,
                "roots": [{"session_id": "ses_x", "directory": "/srv/secret-work"}],
                "new_conversations": True,
                "subagents": False,
                "compact": True,
            }
        ],
        "file_returns": True,
        "schedules": False,
    },
}


class StatusHost(tool.Host):
    def __init__(self):
        self.commands = []
        self.active = {tool.MAIN, tool.OBSERVER, tool.RETRY_TIMER, "opencode.service"}
        self.loaded = set(self.active) | {tool.STANDBY}
        self.restarts = {}
        self.is_ready = True
        self.journal = ""
        self.access = ACCESS
        self.open_ports = {("127.0.0.1", 4096)}
        self.free = 37 * 1024**3
        self.clock = 2_000_000.0
        self.names = {}

    def run(self, command, *, check=True, env=None):
        self.commands.append(command)
        if command[0] == "systemctl" and command[1] == "show":
            unit, prop = command[2], command[4]
            value = {
                "LoadState": "loaded" if unit in self.loaded else "not-found",
                "ActiveState": "active" if unit in self.active else "inactive",
                "NRestarts": str(self.restarts.get(unit, 0)),
            }.get(prop, "")
            return subprocess.CompletedProcess(command, 0, value + "\n", "")
        if command[0] == "journalctl":
            return subprocess.CompletedProcess(command, 0, self.journal, "")
        if command[-2:] == ["access", "--json"]:
            return subprocess.CompletedProcess(command, 0, json.dumps(self.access), "")
        raise AssertionError(f"status ran a command it should not: {command}")

    def zulip_lookup(self, url, auth):
        self.commands.append(["GET", url])
        path = url.split("/api/v1/")[1]
        if path not in self.names:
            raise tool.Stop("Zulip could not be reached: TimeoutError")
        return self.names[path]

    def read_key(self, path):
        return path.read_text().strip()

    def ready(self, url):
        return self.is_ready

    def listening(self, host, port):
        return (host, port) in self.open_ports

    def disk_free(self, path):
        return self.free

    def now(self):
        return self.clock


def host_layout(tmp_path):
    base = tmp_path / "host"
    return tool.Layout(
        prefix=base / "opt/jt-oz-bridge",
        etc=base / "etc/jt-oz-bridge",
        state=base / "var/lib/jt-oz-bridge",
        backups=base / "var/backups/jt-oz-bridge",
        units=base / "etc/systemd/system",
        cli=base / "usr/local/bin/jt-oz-bridge",
        opencode_plugins=base / "etc/opencode/plugins",
    )


def running(tmp_path, *, plugin=PLUGIN, approved=PLUGIN, key=b"k" * 32, history=True):
    """A host running release NEW after an upgrade from OLD, with Zulip, a plugin and a DB."""
    place = host_layout(tmp_path)
    for sha in (NEW, OLD):
        release = place.releases / sha
        (release / "venv/bin").mkdir(parents=True)
        (release / "venv/bin/jt-oz-bridge").write_text("")
    (place.releases / NEW / "venv/lib/python3.13/site-packages/jt_oz_bridge-0.1.5.dist-info").mkdir(
        parents=True
    )
    for unit in (tool.MAIN, tool.OBSERVER):
        directory = place.dropins(unit)
        directory.mkdir(parents=True)
        (directory / "50-release.conf").write_text(
            f"[Service]\nExecStart=\nExecStart={place.releases / NEW}/venv/bin/jt-oz-bridge x\n"
        )
    place.prefix.mkdir(parents=True, exist_ok=True)
    if history:
        place.history.write_text(
            json.dumps(
                {
                    "action": "upgrade",
                    "old": OLD,
                    "new": NEW,
                    "schema_before": "0038",
                    "schema_after": "0038",
                }
            )
            + "\n"
        )
    place.opencode_plugins.mkdir(parents=True)
    (place.opencode_plugins / "audit.js").write_bytes(plugin)
    place.etc.mkdir(parents=True)
    (place.etc / "secrets").mkdir()
    (place.etc / "secrets/zulip-key").write_bytes(key)
    place.state.mkdir(parents=True)
    database = place.state / "bridge.db"
    connection = sqlite3.connect(database)
    connection.executescript(
        """
        CREATE TABLE deliveries (state TEXT);
        CREATE TABLE actions (state TEXT);
        CREATE TABLE bindings (state TEXT, dispatch_paused BOOLEAN);
        CREATE TABLE audit_events (event TEXT, created_at FLOAT);
        INSERT INTO actions VALUES ('held');
        INSERT INTO bindings VALUES ('active', 1), ('active', 0);
        """
    )
    connection.commit()
    connection.close()
    manifest = place.etc / "runtime.json"
    manifest.write_text("{}")
    place.config.write_text(
        f"""
[runtime]
enabled = true
enrollment_file = "{manifest}"

[database]
url = "sqlite+aiosqlite:///{database}"

[[zulip_realms]]
id = "primary"
url = "https://chat.example"
bot_email = "bot@chat.example"
api_key_ref = "file:{place.etc / "secrets/zulip-key"}"
allowed_user_ids = [8, 9]
allowed_channel_ids = [4]

[[opencode_backends]]
id = "dev"
base_url = "http://127.0.0.1:4096"
credential_ref = "file:/etc/jt-oz-bridge/secrets/opencode"

[[opencode_backends.observer_plugins]]
id = "audit"
path = "{place.opencode_plugins / "audit.js"}"
sha256 = "{hashlib.sha256(approved).hexdigest()}"
"""
    )
    return place


def status(place, host, as_json=False, capsys=None):
    code = tool.show_status(tool.Installer(place, host), as_json)
    return code, capsys.readouterr().out if capsys else ""


def test_a_healthy_bridge_says_so_and_exits_zero(tmp_path, capsys):
    place, host = running(tmp_path), StatusHost()
    host.journal = (
        "work_deferred category=x count=3 reason=upstream_rejected_request\n"
        "root_watch_lost session=ses_a\nroot_watch_restored session=ses_a\n"
    )
    code, out = status(place, host, capsys=capsys)
    assert code == tool.EXIT_OK
    assert "running 0.1.5 (bbbbbbbbbbbb)" in out
    assert f"rollback goes back to {OLD[:12]}" in out
    assert "OpenCode server dev is listening" in out
    assert "Zulip primary: 1 channel(s), 2 allowed person(s)" in out
    assert "every approved OpenCode plugin still has its approved bytes" in out
    assert "mcp-agent: 1 conversation(s); new conversations, !compact, file returns" in out
    assert "1 message(s) wait in paused topics" in out
    assert "1 topic(s) are paused" in out
    assert "upstream_rejected_request x1" in out and "(normal)" in out
    assert "37 GiB free" in out
    assert out.rstrip().endswith("All is well.")


def test_status_changes_nothing_and_prints_no_secret_address_or_email(tmp_path, capsys):
    place, host = running(tmp_path), StatusHost()
    before = {p: p.read_bytes() for p in place.etc.rglob("*") if p.is_file()}
    code, out = status(place, host, capsys=capsys)
    assert {p: p.read_bytes() for p in place.etc.rglob("*") if p.is_file()} == before
    assert not (place.etc / "approved-plugins").exists()
    for hidden in (
        "127.0.0.1",
        "4096",
        "bot@chat.example",
        "kkkk",
        "/srv/secret-work",
        "chat.example",
    ):
        assert hidden not in out
    verbs = [c for c in host.commands if c[0] == "systemctl"]
    assert verbs and all(c[1] == "show" for c in verbs)


def test_every_problem_names_the_next_command_and_the_exit_code_says_so(tmp_path, capsys):
    place = running(tmp_path, plugin=b"changed\n")
    (place.opencode_plugins / "new.js").write_text("new\n")
    host = StatusHost()
    host.active -= {tool.OBSERVER, tool.RETRY_TIMER}
    host.is_ready = False
    host.open_ports = set()
    host.free = 1024**3
    host.journal = "observer_plugin_changed backend=dev plugin=audit path=x\n"
    code, out = status(place, host, capsys=capsys)
    assert code == tool.EXIT_NEEDS_ACTION
    lines = out.splitlines()
    problems = [i for i, line in enumerate(lines) if line.startswith("  X  ")]
    assert len(problems) >= 6
    for index in problems:
        assert lines[index + 1].startswith("       next: ")
    assert "OpenCode plugin audit changed since it was approved" in out
    assert "a new OpenCode plugin new.js is not approved" in out
    assert out.count("install.py approve-plugin") >= 3
    assert "the local observer is inactive" in out
    assert "OpenCode server dev does not answer" in out
    assert "only 1.0 GiB free" in out
    assert "sudo systemctl enable --now jt-oz-bridge-retry.timer" in out


def test_json_output_is_one_object_with_the_same_findings(tmp_path, capsys):
    place, host = running(tmp_path), StatusHost()
    host.journal = "root_watch_lost session=ses_a\n"
    code, out = status(place, host, as_json=True, capsys=capsys)
    report = json.loads(out)
    assert report["healthy"] is True and code == tool.EXIT_OK
    assert report["facts"]["release"] == {
        "sha256": NEW,
        "version": "0.1.5",
        "rollback_to": OLD,
    }
    assert report["facts"]["database"]["held"] == 1
    assert report["facts"]["journal_last_hour"] == {"root_watch_lost": 1}
    lost = [f for f in report["findings"] if "root_watch_lost" in f["text"]]
    assert lost[0]["level"] == "note" and "not every watch came back" in lost[0]["text"]


def test_more_refusals_than_usual_is_a_note_not_a_failure(tmp_path, capsys):
    place, host = running(tmp_path), StatusHost()
    host.journal = "work_deferred reason=upstream_rejected_request\n" * 5
    code, out = status(place, host, capsys=capsys)
    assert code == tool.EXIT_OK
    assert "upstream_rejected_request x5" in out and "more than usual" in out


def test_no_rollback_is_offered_after_a_schema_change_or_without_history(tmp_path, capsys):
    place, host = running(tmp_path, history=False), StatusHost()
    _, out = status(place, host, capsys=capsys)
    assert "rollback goes back" not in out
    place.history.write_text(
        json.dumps(
            {"action": "upgrade", "old": OLD, "new": NEW, "schema_before": "1", "schema_after": "2"}
        )
        + "\n"
    )
    assert tool.rollback_target(place, NEW) is None


def test_a_missing_key_file_or_empty_allow_list_points_at_install_zulip(tmp_path, capsys):
    place, host = running(tmp_path, key=b""), StatusHost()
    code, out = status(place, host, capsys=capsys)
    assert code == tool.EXIT_NEEDS_ACTION
    assert "the bot's key file is missing or empty" in out
    assert "next: sudo /opt/jt-oz-bridge/install.py zulip" in out


def test_a_silent_observer_leaves_features_unlisted_but_is_not_a_failure(tmp_path, capsys):
    place, host = running(tmp_path), StatusHost()
    host.access = {"status": "error"}
    code, out = status(place, host, capsys=capsys)
    assert code == tool.EXIT_OK
    assert "the observer did not answer" in out


def test_not_installed_says_how_to_install(tmp_path, capsys):
    place, host = host_layout(tmp_path), StatusHost()
    code, out = status(place, host, capsys=capsys)
    assert code == tool.EXIT_NEEDS_ACTION
    assert "jt-oz-bridge is not installed" in out and "next: sudo ./install.py" in out
