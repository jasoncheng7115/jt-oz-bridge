"""Host lookups of ops/server/onboard_root.py; no host, Native or Zulip is touched."""

import importlib.util
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

TOOL = Path(__file__).parents[2] / "ops" / "server" / "onboard_root.py"
SPEC = importlib.util.spec_from_file_location("onboard_root_tool", TOOL)
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)


def settings(url=None, url_ref=None, state_dir="/var/lib/jt-oz-bridge"):
    return SimpleNamespace(
        database=SimpleNamespace(url=url, url_ref=url_ref),
        app=SimpleNamespace(state_dir=Path(state_dir)),
    )


def test_without_a_url_the_bridge_database_is_bridge_db_in_state_dir():
    found = tool.bridge_database(settings(state_dir="/var/lib/jt-oz-bridge/service"))
    assert found == Path("/var/lib/jt-oz-bridge/service/bridge.db")


def test_a_sqlite_url_names_the_bridge_database():
    found = tool.bridge_database(settings(url="sqlite+aiosqlite:////srv/oz/bridge.db"))
    assert found == Path("/srv/oz/bridge.db")


def test_a_database_behind_url_ref_is_refused():
    with pytest.raises(RuntimeError, match="bridge_database_sqlite_required"):
        tool.bridge_database(settings(url_ref="file:/etc/jt-oz-bridge/secrets/database-url"))


@pytest.mark.parametrize(("user", "allowed"), [("opencode", True), ("root", False), ("", False)])
def test_the_native_account_is_the_user_its_unit_runs_as(monkeypatch, user, allowed):
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout=f"{user}\n")

    monkeypatch.setattr(tool.subprocess, "run", run)
    monkeypatch.setattr(tool.pwd, "getpwnam", lambda name: SimpleNamespace(pw_uid=4321))
    tool.native_uid.cache_clear()
    try:
        if allowed:
            assert tool.native_uid() == 4321
        else:
            with pytest.raises(RuntimeError, match="native_unit_user_required"):
                tool.native_uid()
    finally:
        tool.native_uid.cache_clear()
    assert calls == [["systemctl", "show", tool.NATIVE_UNIT, "-p", "User", "--value"]]


def test_the_bridge_account_is_looked_up_by_name(monkeypatch):
    names = []
    monkeypatch.setattr(
        tool.pwd, "getpwnam", lambda name: names.append(name) or SimpleNamespace(pw_uid=998)
    )
    tool.bridge_uid.cache_clear()
    try:
        assert tool.bridge_uid() == 998
    finally:
        tool.bridge_uid.cache_clear()
    assert names == [tool.SERVICE_USER]
