"""install.py speaks English, Traditional Chinese or Japanese; commands, IDs and --json do not change.

Messages are written in English and translated on the way out, so every message the installer
can say needs an entry in MESSAGES with both translations and the same values; English output
stays exactly as written.
"""

import ast
import json
import string

import pytest

from tests.unit.test_install_status import OLD, StatusHost, host_layout, running, status, tool

# Said as they are in every language: commands to run, data, and names.
UNTRANSLATED = {
    "en",
    "zh-TW",
    "ja",
    "true",
    "false",
    "Zulip",
    "OpenCode",
    "[Service]\nExecStart=\nExecStart={0}/venv/bin/jt-oz-bridge --config {1} {2}",
    "--tag {0} {1}",
    "--creation-template-sha256 {0} {1}",
    "--lineage-plan-sha256 {0} {1}",
    "sudo ./install.py",
    "sudo /opt/jt-oz-bridge/install.py zulip",
    "sudo systemctl status jt-oz-observer",
    "sudo /usr/local/bin/jt-oz-bridge topics",
    "du -sh {0}/* | sort -h | tail",
    "sudo -u {0} /usr/local/bin/jt-oz-bridge --config {1} validate",
    "sudo journalctl -u jt-oz-bridge -n 50",
    "sudo systemctl enable --now {0}",
    "sudo journalctl -u {0} -n 50; then: sudo systemctl start {1}",
    "{0}: {1}",  # a plugin's id and why it cannot be approved, each already a message
}
# Calls whose text argument an operator reads.
SAID = {"say", "Stop", "step", "say_step", "ask", "ask_secret", "append", "needs_go_ahead"}


def fields(template):
    return sorted(
        {name for _, name, _, _ in string.Formatter().parse(template) if name is not None}
    )


def templates(node):
    """The message(s) an expression says, with `{0}`, `{1}` for its values."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value.replace("{", "{{").replace("}", "}}")]
    if isinstance(node, ast.JoinedStr):
        text, count = "", 0
        for value in node.values:
            if isinstance(value, ast.Constant):
                text += value.value.replace("{", "{{").replace("}", "}}")
            else:
                text += "{" + str(count) + "}"
                count += 1
        return [text]
    if isinstance(node, ast.IfExp):
        return templates(node.body) + templates(node.orelse)
    return []


def said_messages():
    """Every message install.py says, found in its source, with where it is said."""
    tree = ast.parse(tool.__spec__.loader.get_source(tool.__spec__.name))
    found, named = {}, {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if name == "tr" and isinstance(node.args[0], ast.Constant):
                named[node.args[0].value] = node.lineno
            if name == "tr_data" and isinstance(node.args[0], ast.Constant):
                # Indented for the terminal; translated without the indent.
                named[node.args[0].value.lstrip()] = node.lineno
            if name in SAID:
                for argument in node.args[:2]:
                    for text in templates(argument):
                        found[text.strip()] = node.lineno
            if name == "add":
                for argument in node.args[2:4]:
                    for text in templates(argument):
                        found[text.strip()] = node.lineno
            if name in ("Setting", "_feature"):
                index = 4 if name == "Setting" else 1
                for text in templates(node.args[index]):
                    found[text] = node.lineno
            for keyword in node.keywords:
                if keyword.arg in ("written", "undone", "refused"):
                    for text in templates(keyword.value):
                        found[text] = node.lineno
        if isinstance(node, ast.Return) and node.value is not None:
            for text in templates(node.value):
                found[text.strip()] = node.lineno
    for meaning, command in tool.JOURNAL_CODES.values():
        found[meaning] = 0
        if command and not command.startswith(("journalctl", "sudo")):
            found[command] = 0
    return {text: line for text, line in found.items() if text}, named


def without_prefix(text):
    for prefix in tool.PREFIXES:
        if text.startswith(prefix):
            return text[len(prefix) :]
    return text


def test_every_message_has_both_translations_with_the_same_values():
    assert len(tool.MESSAGES) > 300
    for english, translations in tool.MESSAGES.items():
        assert len(translations) == len(tool.LANGUAGES) - 1, english
        for translated in translations:
            assert translated.strip() and translated != "", english
            assert fields(translated) == fields(english), english
            values = [f"V{index}" for index in range(len(fields(english)))]
            translated.format(*values)


def test_every_message_the_installer_says_has_a_translation():
    found, named = said_messages()
    missing = [
        f"line {line}: {text!r}"
        for text, line in found.items()
        if text not in UNTRANSLATED
        and text not in tool.MESSAGES
        and without_prefix(text) not in tool.MESSAGES
        and without_prefix(text).replace("{{", "{").replace("}}", "}") not in tool.MESSAGES
    ]
    assert not missing, "\n".join(missing)
    assert not [
        f"line {line}: {text!r}" for text, line in named.items() if text not in tool.MESSAGES
    ]


@pytest.mark.parametrize("language", ["zh-TW", "ja"])
def test_a_said_message_comes_back_as_exactly_its_own_translation(monkeypatch, language):
    monkeypatch.setattr(tool, "LANGUAGE", language)
    matched = {template for template, _ in tool._patterns()}
    index = tool.LANGUAGES.index(language) - 1
    for english, translations in tool.MESSAGES.items():
        values = [f"V{i}" for i in range(len(fields(english)))]
        want = translations[index].format(*values)
        if fields(english) and english not in matched:
            assert tool.tr(english, *values) == want, english
        else:
            assert tool.localize(english.format(*values)) == want, english


def test_english_is_said_exactly_as_written(monkeypatch):
    monkeypatch.setattr(tool, "LANGUAGE", "en")
    for english in tool.MESSAGES:
        values = [f"V{i}" for i in range(len(fields(english)))]
        assert tool.localize(english.format(*values)) == english.format(*values)
        assert tool.tr(english, *values) == english.format(*values)


@pytest.mark.parametrize(
    ("given", "environ", "language"),
    [
        ("ja", {"LANG": "zh_TW.UTF-8"}, "ja"),
        (None, {"JTOZ_LANG": "zh-TW", "LANG": "ja_JP.UTF-8"}, "zh-TW"),
        (None, {"LC_ALL": "ja_JP.UTF-8", "LANG": "zh_TW.UTF-8"}, "ja"),
        (None, {"LC_MESSAGES": "zh_TW.UTF-8", "LANG": "C.UTF-8"}, "zh-TW"),
        (None, {"LANG": "zh_Hant_TW.UTF-8"}, "zh-TW"),
        (None, {"LANG": "zh_CN.UTF-8"}, "en"),
        (None, {"LC_ALL": "C", "LANG": "ja_JP.UTF-8"}, "en"),
        (None, {"LANG": ""}, "en"),
        (None, {}, "en"),
    ],
)
def test_the_language_is_lang_else_the_first_locale_variable_set(given, environ, language):
    assert tool.language_from(given, environ) == language


def test_status_in_traditional_chinese_keeps_codes_ids_and_the_json_english(
    tmp_path, capsys, monkeypatch
):
    place, host = running(tmp_path), StatusHost()
    host.journal = "work_deferred category=x count=3 reason=upstream_rejected_request\n"
    _, english_json = status(place, host, as_json=True, capsys=capsys)
    monkeypatch.setattr(tool, "LANGUAGE", "zh-TW")
    code, out = status(place, host, capsys=capsys)
    assert code == tool.EXIT_OK
    assert "版本：" in out and "服務：" in out and "最近一小時：" in out
    assert "執行中：0.1.5（bbbbbbbbbbbb）" in out
    assert f"rollback 會回到 {OLD[:12]}：sudo /opt/jt-oz-bridge/install.py rollback" in out
    assert "橋接在執行" in out and "本機觀察服務（observer）在執行" in out
    assert "OpenCode 伺服器 dev 正在接聽" in out
    assert "mcp-agent：1 個對話；開新對話、!compact、檔案回傳" in out
    assert "upstream_rejected_request x1：OpenCode 拒絕了一次請求" in out
    assert "（正常）" in out
    assert out.rstrip().endswith("一切正常。")
    _, chinese_json = status(place, host, as_json=True, capsys=capsys)
    assert json.loads(chinese_json) == json.loads(english_json)


def test_problems_in_japanese_still_end_with_the_command_to_run(tmp_path, capsys, monkeypatch):
    place, host = running(tmp_path, plugin=b"changed\n"), StatusHost()
    host.active -= {tool.OBSERVER, tool.RETRY_TIMER}
    host.journal = "observer_plugin_changed backend=dev plugin=audit path=x\n"
    monkeypatch.setattr(tool, "LANGUAGE", "ja")
    code, out = status(place, host, capsys=capsys)
    assert code == tool.EXIT_NEEDS_ACTION
    assert "ローカルのオブザーバーの状態は 停止中" in out
    assert "次に：sudo journalctl -u jt-oz-observer.service -n 50" in out
    assert "次に：sudo systemctl enable --now jt-oz-bridge-retry.timer" in out
    assert "次に：読んでから：sudo /opt/jt-oz-bridge/install.py approve-plugin" in out
    assert "observer_plugin_changed x1：承認済みの OpenCode プラグインが変わり" in out
    assert "対応が必要なことが" in out


def test_a_plugin_is_shown_byte_for_byte_in_any_language(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(tool, "LANGUAGE", "zh-TW")
    installer = tool.Installer(host_layout(tmp_path), StatusHost())
    content = b"// nothing to change\nnothing to change\n"
    installer.show_plugin(
        {
            "id": "audit",
            "path": tmp_path / "audit.js",
            "old": None,
            "new": "c" * 64,
            "content": content,
        }
    )
    out = capsys.readouterr().out
    assert "=== OpenCode 外掛 audit：" in out
    assert "核准時 sha256：（新檔案，從未核准）" in out
    assert "// nothing to change\nnothing to change\n" in out


def test_steps_stops_and_lists_in_chinese(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(tool, "LANGUAGE", "zh-TW")
    installer = tool.Installer(host_layout(tmp_path), StatusHost(), plan=True)
    assert installer.step("validate the configuration") is False
    assert capsys.readouterr().out == "預計：驗證設定\n"
    assert tool.localize("STOPPED: run it as root (sudo)") == "已停止：請用 root 執行（sudo）"
    assert tool.localize("== FAILED: /readyz is no longer ready") == "== 失敗：/readyz 不再就緒"
    assert (
        tool.localize("project p1 (tag t1): connect it, new conversations")
        == "專案 p1（標籤 t1）：連接、開新對話"
    )
    assert (
        tool.localize("STOPPED: something no message says") == "已停止：something no message says"
    )
    assert tool.localize("a line no message says") == "a line no message says"
