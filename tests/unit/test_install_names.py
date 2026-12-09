"""Zulip's names next to IDs in `install.py status`, `settings`, `topics` and `access`.

The bridge keeps IDs only. The installer asks the configured Zulip server for the names with
the bot's key, read-only: a person's full_name and a channel's name, never an email. A fake
host answers; no network, root, systemd or real key file is involved.
"""

import json
import subprocess

import pytest

from tests.unit.test_install_settings import place_with
from tests.unit.test_install_status import ACCESS, StatusHost, running, status, tool

NAMES = {
    "users/8": {"user": {"full_name": "Ann Example", "email": "ann@chat.example"}},
    "users/9": {"user": {"full_name": "Ben‮elpmaxE\x1b[31m", "email": "ben@chat.example"}},
    "users/11": {"user": {"full_name": "Oz Bot", "email": "bot@chat.example"}},
    "streams/4": {"stream": {"name": "oz-work", "description": "not shown"}},
}
TOPICS = {
    "status": "ok",
    "topics": [
        {
            "realm_id": "primary",
            "channel_id": 4,
            "topic": "release notes‮",
            "project_id": "mcp-agent",
            "backend_id": "dev",
            "session_id": "ses_abc",
            "title": "Write the notes",
            "state": "active_record",
            "paused": True,
            "conversation_url": "https://chat.example/#narrow/secret",
            "counts": {"held": 1, "queued": 0},
            "created_at": 1_700_000_000.0,
            "last_activity_at": 1_700_000_600.0,
        }
    ],
}
FULL_ACCESS = {
    "status": "ok",
    "access": {
        **ACCESS["access"],
        "bot": {"user_id": 11, "owner_id": 8, "zulip_version": "12.5", "feature_level": 501},
        "allowed_user_ids": [8, 9],
        "channels": [{"channel_id": 4, "projects": []}],
        "grants": [{"user_id": 9, "project_id": "mcp-agent", "roles": ["operator"]}],
    },
}


class NamesHost(StatusHost):
    """The status fake host, also answering the observer's `topics --json`."""

    def __init__(self):
        super().__init__()
        self.names = dict(NAMES)
        self.topics = TOPICS
        self.access = FULL_ACCESS

    def run(self, command, *, check=True, env=None):
        if "topics" in command and command[-1] == "--json":
            self.commands.append(command)
            return subprocess.CompletedProcess(command, 0, json.dumps(self.topics), "")
        if "access" in command and command[-1] == "--json":
            self.commands.append(command)
            return subprocess.CompletedProcess(command, 0, json.dumps(self.access), "")
        return super().run(command, check=check, env=env)


def lookups(host):
    return [c[1].split("/api/v1/")[1] for c in host.commands if c[0] == "GET"]


@pytest.fixture
def language(monkeypatch):
    def use(value):
        monkeypatch.setattr(tool, "LANGUAGE", value)

    return use


def test_a_name_someone_chose_cannot_steer_the_terminal():
    assert tool.clean_name("Ben‮elpmaxE\x1b[31m​") == "BenelpmaxE[31m"
    assert tool.clean_name("a\n\tb   c") == "a b c"
    assert tool.clean_name("x" * 100) == "x" * 59 + "…"
    assert tool.clean_name(None) == ""


def test_status_shows_names_but_never_an_email_and_json_asks_nothing(tmp_path, capsys):
    place, host = running(tmp_path), NamesHost()
    code, out = status(place, host, capsys=capsys)
    assert code == tool.EXIT_OK
    assert "channels: 4 (oz-work)" in out
    assert "allowed people: 8 (Ann Example), 9 (BenelpmaxE[31m)" in out
    assert "@" not in out and "‮" not in out and "\x1b" not in out
    assert sorted(lookups(host)) == ["streams/4", "users/8", "users/9"]
    host.commands.clear()
    code, out = status(place, host, as_json=True, capsys=capsys)
    assert lookups(host) == [] and "Ann" not in out


def test_without_names_status_asks_zulip_nothing(tmp_path, capsys):
    place, host = running(tmp_path), NamesHost()
    installer = tool.Installer(place, host)
    installer.names = False
    tool.show_status(installer, False)
    out = capsys.readouterr().out
    assert lookups(host) == [] and "Ann" not in out and "channels: 4" not in out


def test_zulip_not_answering_leaves_ids_with_one_note(tmp_path, capsys):
    place, host = running(tmp_path), NamesHost()
    host.names = {}
    code, out = status(place, host, capsys=capsys)
    assert code == tool.EXIT_OK  # names are a convenience: never a problem
    assert out.count("Zulip names are not shown") == 1
    assert "IDs only" in out and "Ann" not in out


def test_an_unreadable_key_leaves_ids_and_asks_nothing(tmp_path, capsys):
    place, host = running(tmp_path, key=b""), NamesHost()
    names = tool.lookup_names(host, tool.read_config(place), [8], [4])
    assert names.users == {} and names.channels == {}
    assert names.note == "Zulip names are not shown (the bot's key cannot be read); IDs only"
    assert lookups(host) == []


def test_two_zulip_servers_are_not_guessed_between(tmp_path):
    host = NamesHost()
    config = {"zulip_realms": [{"id": "a"}, {"id": "b"}]}
    names = tool.lookup_names(host, config, [8], [4])
    assert names.note and names.users == {} and lookups(host) == []


def test_settings_shows_ids_with_names(tmp_path, capsys):
    place, host = place_with(tmp_path)
    host.secret = "k" * 32
    host.zulip = dict(NAMES)
    assert tool.Installer(place, host).change_settings([]) == tool.EXIT_OK
    out = capsys.readouterr().out
    assert "channels (IDs): 4 (oz-work)" in out
    assert "people who may use it (user IDs): 8 (Ann Example), 9 (BenelpmaxE[31m)" in out
    assert "@" not in out
    assert sorted(lookups_of(host)) == ["streams/4", "users/8", "users/9"]


def lookups_of(host):
    return [c[1].split("/api/v1/")[1] for c in host.commands if c[0] == "GET"]


def test_topics_names_the_channel_and_shows_what_the_bridge_keeps(tmp_path, capsys, language):
    place, host = running(tmp_path), NamesHost()
    installer = tool.Installer(place, host)
    assert tool.show_topics(installer, "mcp-agent", 4, True) == tool.EXIT_OK
    out = capsys.readouterr().out
    command = next(c for c in host.commands if "topics" in c)
    assert command[-7:] == [
        "topics",
        "--project",
        "mcp-agent",
        "--channel",
        "4",
        "--all",
        "--json",
    ]
    assert "channel 4 (oz-work)" in out
    assert "  release notes  [connected]  paused" in out
    assert "    conversation ses_abc: Write the notes" in out
    assert "    waiting: held 1" in out
    assert "secret" not in out and "‮" not in out
    language("zh-TW")
    tool.show_topics(installer, None, None, False)
    out = capsys.readouterr().out
    assert "Zulip 頻道與話題" in out and "頻道 4 (oz-work)" in out
    assert "[已連接]  已暫停" in out and "    對話 ses_abc：Write the notes" in out


def test_access_names_people_and_never_shows_a_directory_or_address(tmp_path, capsys, language):
    place, host = running(tmp_path), NamesHost()
    installer = tool.Installer(place, host)
    assert tool.show_access(installer, None) == tool.EXIT_OK
    out = capsys.readouterr().out
    assert "  bot 11 (Oz Bot), owned by 8 (Ann Example), Zulip 12.5 (feature level 501)" in out
    assert "  allowed people: 8 (Ann Example), 9 (BenelpmaxE[31m)" in out
    assert "    4 (oz-work): every project" in out
    assert "  mcp-agent: 9 (BenelpmaxE[31m), roles operator" in out
    assert "    on: new conversations, !compact, file returns" in out
    assert "    conversation ses_x: 0 operation(s) the bridge may ask OpenCode for" in out
    for hidden in ("/srv/secret-work", "chat.example", "@"):
        assert hidden not in out
    language("ja")
    tool.show_access(installer, None)
    out = capsys.readouterr().out
    assert (
        "jt-oz-bridge を使える人" in out and "    有効：新しい会話、!compact、ファイル返送" in out
    )


def test_an_observer_that_does_not_answer_says_what_to_run(tmp_path, capsys):
    place, host = running(tmp_path), NamesHost()
    host.access = {"status": "error", "issues": [{"code": "observer_unreachable"}]}
    assert tool.show_access(tool.Installer(place, host), None) == tool.EXIT_NEEDS_ACTION
    out = capsys.readouterr().out
    assert "the local observer gave no answer (observer_unreachable)" in out
    assert "next: sudo systemctl status jt-oz-observer" in out
    assert lookups(host) == []
