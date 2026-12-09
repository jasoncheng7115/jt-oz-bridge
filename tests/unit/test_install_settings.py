"""`install.py settings` against a recording fake host; no root, systemd or network.

It checks what the overview shows and never shows, which keys may change and how, and that a
change is validated, kept beside the previous file and put back when the bridge does not
come back. The fake host is the one tests/unit/test_install_tool.py uses.
"""

import json
import subprocess
import sys

import pytest

from jt_oz_bridge.config import Settings
from tests.unit.test_install_tool import TOOL, FakeHost, existing, layout, tool

SECRET_LOOKING = (
    "https://chat.example.com",
    "oz-bot@example.com",
    "file:/etc/jt-oz-bridge/secrets/zulip-api-key",
    "http://127.0.0.1:4096",
    "file:/etc/jt-oz-bridge/secrets/opencode",
    "/home/opencode/workspaces/secret-project",
)
SEALED = """\
["runtime"]
"enabled" = true
"native_mirror_enabled" = true
"file_returns_enabled" = true
"generated_returns_enabled" = true
"prompt_schedules_enabled" = true
"enrollment_file" = "/etc/jt-oz-bridge/runtime.json"

["i18n"]
"default_timezone" = "Asia/Taipei"

[["zulip_realms"]]
"id" = "z"
"enabled" = true
"url" = "https://chat.example.com"
"bot_email" = "oz-bot@example.com"
"api_key_ref" = "file:/etc/jt-oz-bridge/secrets/zulip-api-key"
"default_locale" = "zh-TW"
"allowed_user_ids" = [8, 9]
"allowed_channel_ids" = [4]

["zulip_realms"."request_budget"]
"requests" = 1800
"window_seconds" = 60.0
"reserved_requests" = 64

[["opencode_backends"]]
"id" = "local-opencode"
"enabled" = true
"base_url" = "http://127.0.0.1:4096"
"credential_ref" = "file:/etc/jt-oz-bridge/secrets/opencode"

[["opencode_backends"."observer_plugins"]]
"id" = "jt-audit"
"path" = "/etc/opencode/plugins/jt-audit.js"
"sha256" = "6c5adcf21dc9ade3aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[["projects"]]
"id" = "sample-project"
"enabled" = true
"backend_id" = "local-opencode"
"workspace_root" = "/home/opencode/workspaces/secret-project"
"realm_id" = "z"
"default_topic_locale" = "zh-TW"
"""


def place_with(tmp_path, text=SEALED, running=True):
    place = layout(tmp_path)
    existing(place)
    place.config.write_text(text)
    host = FakeHost(place)
    if running:
        host.active = {tool.MAIN, tool.OBSERVER}
    return place, host


def history(place):
    return [json.loads(line) for line in place.history.read_text().splitlines()]


def test_the_overview_shows_ids_and_switches_and_never_an_address_email_or_secret(tmp_path, capsys):
    place, host = place_with(tmp_path)
    assert tool.Installer(place, host).change_settings([]) == tool.EXIT_OK
    out = capsys.readouterr().out
    for line in (
        "channels (IDs): 4",
        "people who may use it (user IDs): 8, 9",
        "default language: zh-TW",
        "at most 1800 per 60.0 s, 64 kept for replies",
        "server local-opencode: on, API auto",
        "approved plugin jt-audit (6c5adcf21dc9)",
        "sample-project: on, OpenCode server local-opencode",
        "prompt_schedules_enabled: on",
        "native_drafts_enabled: off",
        "time zone: Asia/Taipei",
        "change one with: sudo /opt/jt-oz-bridge/install.py settings --set KEY=VALUE",
    ):
        assert line in out
    for value in SECRET_LOOKING:
        assert value not in out
    # Showing changes nothing and asks nothing away from a terminal.
    assert host.prompts == [] and host.verbs() == [] and not place.history.exists()


def test_a_reviewed_setting_changes_only_its_line_then_the_bridge_restarts(tmp_path, capsys):
    place, host = place_with(tmp_path)
    before = place.config.read_text()
    sets = [
        "retention.finalized_payload_days=14",
        "zulip.default_locale=en",
        "runtime.native_mirror_enabled=off",
    ]
    assert tool.Installer(place, host).change_settings(sets) == tool.EXIT_OK
    after = place.config.read_text()
    # Quoted names stay quoted; an absent table is appended; nothing else moves.
    assert set(after.splitlines()) ^ set(before.splitlines()) == {
        '"default_locale" = "zh-TW"',
        '"default_locale" = "en"',
        '"native_mirror_enabled" = true',
        '"native_mirror_enabled" = false',
        "[retention]",
        "finalized_payload_days = 14",
    }
    parsed = tool.tomllib.loads(after)
    assert parsed["retention"] == {"finalized_payload_days": 14}
    assert parsed["zulip_realms"][0]["request_budget"]["requests"] == 1800
    assert next(place.etc.glob("config.toml.[0-9]*")).read_text() == before
    assert host.verbs() == [
        "validate@aaaa",
        f"stop {tool.OBSERVER}",
        f"reset-failed {tool.MAIN} {tool.OBSERVER}",
        f"restart {tool.MAIN}",
        f"start {tool.OBSERVER}",
    ]
    assert not [c for c in host.commands if "opencode.service" in " ".join(c)]
    assert history(place)[-1]["changed"] == {
        "retention.finalized_payload_days": 14,
        "runtime.native_mirror_enabled": False,
        "zulip.default_locale": "en",
    }
    assert "change zulip.default_locale: zh-TW -> en" in capsys.readouterr().out


def test_a_plan_shows_the_change_and_changes_nothing(tmp_path, capsys):
    place, host = place_with(tmp_path)
    before = place.config.read_text()
    installer = tool.Installer(place, host, plan=True)
    assert installer.change_settings(["i18n.default_timezone=UTC"]) == tool.EXIT_OK
    out = capsys.readouterr().out
    assert "would change i18n.default_timezone: Asia/Taipei -> UTC" in out
    assert place.config.read_text() == before
    assert host.verbs() == [] and not place.history.exists()
    assert not list(place.etc.glob("config.toml.*")) and not list(place.etc.glob(".config*"))


@pytest.mark.parametrize(
    "item,reason",
    [
        ("execution.max_active_sessions_global=8", "not one of the settings"),
        ("attachments.max_file_bytes=1", "not one of the settings"),
        ("zulip_realms.request_budget.requests=99999", "Zulip connection"),
        ("zulip.allowed_user_ids=[1]", "Zulip connection"),
        ("opencode_backends.observer_plugins.sha256=00", "approve-plugin"),
        ("projects.enabled=true", "install.py project"),
        ("runtime.enabled=false", "install.py project"),
        ("security.secret_key_ref=file:/x", "secret"),
        ("admin.bootstrap_token_ref=env:X", "secret"),
        ("runtime.native_drafts_enabled=on", "only be turned off here"),
        ("runtime.session_creation_enabled=true", "only be turned off here"),
        ("retention.audit_metadata_days=1", "from 30 to 3650"),
        ("retention.finalized_payload_days=seven", "whole number"),
        ("zulip.default_locale=fr", "en or zh-TW"),
        ("i18n.default_timezone=Mars/Olympus", "not a time zone"),
        ("i18n.default_timezone=../../etc/passwd", "time zone name"),
        ("runtime.prompt_schedules_enabled=maybe", "on or off"),
        ("no-equals-sign", "KEY=VALUE"),
    ],
)
def test_anything_outside_the_reviewed_settings_is_refused_with_where_to_go(tmp_path, item, reason):
    place, host = place_with(tmp_path)
    before = place.config.read_text()
    with pytest.raises(tool.Stop, match=reason):
        tool.Installer(place, host).change_settings([item])
    assert place.config.read_text() == before and host.verbs() == []


def test_a_feature_without_its_own_qualification_may_be_turned_on(tmp_path):
    place, host = place_with(tmp_path, SEALED.replace('"prompt_schedules_enabled" = true\n', ""))
    sets = ["runtime.prompt_schedules_enabled=on"]
    assert tool.Installer(place, host).change_settings(sets) == tool.EXIT_OK
    assert tool.tomllib.loads(place.config.read_text())["runtime"]["prompt_schedules_enabled"]


def test_a_value_it_already_has_changes_nothing(tmp_path, capsys):
    place, host = place_with(tmp_path)
    before = place.config.read_text()
    sets = ["i18n.default_timezone=Asia/Taipei", "runtime.native_drafts_enabled=off"]
    assert tool.Installer(place, host).change_settings(sets) == tool.EXIT_OK
    assert "nothing to change" in capsys.readouterr().out
    assert place.config.read_text() == before and host.verbs() == []


def test_at_a_terminal_it_asks_by_number_and_applies_only_after_yes(tmp_path, capsys):
    place, host = place_with(tmp_path)
    host.terminal = True
    number = [s.key for s in tool.SETTINGS].index("retention.audit_metadata_days") + 1
    # A wrong number and a value out of bounds are explained and asked again.
    host.answers = ["99", str(number), "5", str(number), "180", "", "yes"]
    assert tool.Installer(place, host).change_settings([]) == tool.EXIT_OK
    out = capsys.readouterr().out
    assert "type a number from 1 to" in out and "from 30 to 3650, not 5" in out
    assert tool.tomllib.loads(place.config.read_text())["retention"]["audit_metadata_days"] == 180
    assert host.prompts[-1] == "Apply and restart the bridge? Type yes: "


def test_without_yes_at_the_terminal_nothing_is_written(tmp_path):
    place, host = place_with(tmp_path)
    host.terminal = True
    before = place.config.read_text()
    host.answers = ["1", "en", "", "no"]
    with pytest.raises(tool.Stop, match="nothing was changed"):
        tool.Installer(place, host).change_settings([])
    assert place.config.read_text() == before and host.verbs() == []


def test_a_setting_the_release_refuses_is_never_written(tmp_path):
    place, host = place_with(tmp_path)
    before = place.config.read_text()
    answer = host.answer

    def refuse_validate(command):
        if command[0] == "runuser" and "validate" in command:
            return "", 1
        return answer(command)

    host.answer = refuse_validate
    with pytest.raises(tool.Stop):
        tool.Installer(place, host).change_settings(["runtime.file_returns_enabled=off"])
    assert place.config.read_text() == before
    assert not (place.etc / ".config.toml.check").exists()
    assert host.verbs() == ["validate@aaaa"]


def test_a_bridge_that_does_not_come_back_gets_the_previous_settings(tmp_path):
    place, host = place_with(tmp_path)
    before = place.config.read_text()
    host.ready_after_start = False
    with pytest.raises(tool.Stop, match="change is undone"):
        tool.Installer(place, host).change_settings(["retention.temporary_artifact_days=3"])
    assert place.config.read_text() == before
    restart = [
        f"stop {tool.OBSERVER}",
        f"reset-failed {tool.MAIN} {tool.OBSERVER}",
        f"restart {tool.MAIN}",
    ]
    assert host.verbs() == ["validate@aaaa", *restart, *restart]
    assert not place.history.exists()


def test_a_stopped_bridge_is_left_stopped(tmp_path, capsys):
    place, host = place_with(tmp_path, running=False)
    sets = ["retention.temporary_artifact_days=3"]
    assert tool.Installer(place, host).change_settings(sets) == tool.EXIT_OK
    assert host.verbs() == ["validate@aaaa"]
    assert "start it when you are ready" in capsys.readouterr().out


def test_the_short_first_configuration_gets_the_table_it_lacks(tmp_path):
    place, host = place_with(tmp_path, '[security]\nsecret_key_ref = "file:/k"\n')
    assert tool.Installer(place, host).change_settings(["i18n.default_timezone=Asia/Taipei"]) == 0
    text = place.config.read_text()
    assert text.startswith('[security]\nsecret_key_ref = "file:/k"\n')
    assert tool.tomllib.loads(text)["i18n"] == {"default_timezone": "Asia/Taipei"}
    # The Zulip language needs the Zulip connection first.
    with pytest.raises(tool.Stop, match=r"exactly one \[\[zulip_realms\]\]"):
        tool.Installer(place, host).change_settings(["zulip.default_locale=zh-TW"])


def test_a_key_set_twice_or_a_multi_line_value_is_left_for_a_person(tmp_path):
    twice = '[retention]\nfinalized_payload_days = 7\n"finalized_payload_days" = 8\n'
    with pytest.raises(tool.Stop, match="more than once"):
        tool.set_setting(twice, tool.SETTING_BY_KEY["retention.finalized_payload_days"], 9)
    # A value continued on the next line would not survive a one-line edit.
    multi = '[i18n]\ndefault_timezone = """\nUTC"""\n'
    place, host = place_with(tmp_path, multi)
    with pytest.raises(tool.Stop, match="could not be edited safely"):
        tool.Installer(place, host).change_settings(["i18n.default_timezone=Asia/Taipei"])


def test_the_reviewed_settings_are_what_the_bridge_reads_with_its_defaults():
    defaults = Settings().model_dump(mode="json")
    defaults["zulip_realms"] = [{"default_locale": "en"}]
    for setting in tool.SETTINGS:
        table = defaults[setting.table[0]]
        table = table[0] if isinstance(table, list) else table
        assert table[setting.name] == setting.default, setting.key
    keys = {s.key for s in tool.SETTINGS}
    # Never a safety limit, a secret, a budget, a plugin approval or the runtime switch.
    for forbidden in ("max_file_bytes", "reserve_free_disk", "request_budget", "_ref", "sha256"):
        assert not [key for key in keys if forbidden in key]
    assert "runtime.enabled" not in keys
    on = {s.name for s in tool.SETTINGS if s.flag and s.switch_on}
    assert on == {"prompt_schedules_enabled", "zulip_format_instructions_enabled"}


def test_the_command_line_names_settings_and_set():
    help_text = subprocess.run(
        [sys.executable, str(TOOL), "--help"], capture_output=True, text=True, check=True
    ).stdout
    assert "settings" in help_text and "--set KEY=VALUE" in help_text
