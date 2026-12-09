"""`jt-oz-bridge topics` and `access` through the CLI, a real AF_UNIX observer and own DB.

Bindings and grants live in an isolated Bridge database; the access summary is
built from synthetic settings and enrollment objects. No Native or Zulip
endpoint exists here. This is automated synthetic coverage, not installed
acceptance or evidence about a real channel, person or project.
"""

import json
import time
from types import SimpleNamespace

import pytest
from pydantic import ValidationError
from sqlalchemy import event, update

from jt_oz_bridge.domain.inspection import (
    InspectionAccess,
    InspectionBot,
    InspectionChannelAccess,
    InspectionListingResponse,
    InspectionProjectAccess,
    InspectionQuery,
    InspectionQueryV2,
    InspectionResponse,
    InspectionResponseV2,
    InspectionRootAccess,
    inspection_response_type,
)
from jt_oz_bridge.services import inspection_runtime
from jt_oz_bridge.services.inspection_socket import error
from jt_oz_bridge.storage.control_models import Binding
from jt_oz_bridge.storage.durable import DurableStore
from tests.integration.test_local_cli_cases import (  # noqa: F401 - fixtures
    Observer,
    assert_terminal_safe,
    run,
    scenario,
    socket_path,
)
from tests.support import REF

FINGERPRINT = "d" * 64


def summary(**changes):
    return InspectionAccess(
        realm_id="realm",
        realm_url="https://zulip.invalid",
        bot=InspectionBot(user_id=11, owner_id=8, zulip_version="12.5", feature_level=501),
        allowed_user_ids=(7, 8),
        channels=(
            InspectionChannelAccess(channel_id=10),
            InspectionChannelAccess(channel_id=11, projects=("project",)),
        ),
        projects=(
            InspectionProjectAccess(
                project_id="project",
                backend_id="backend",
                enabled=True,
                roots=(
                    InspectionRootAccess(
                        session_id="ses_original",
                        directory=REF.canonical_directory,
                        operations=("permission.reply", "prompt"),
                        policy_fingerprint=FINGERPRINT,
                    ),
                ),
                new_conversations=True,
                compact=True,
            ),
        ),
        file_returns=True,
        **changes,
    )


async def test_topics_list_every_binding_from_bridge_records_without_native_or_payload_reads(db):
    s = await scenario(
        db, (("ses_original", 10, "Original work", 501), ("ses_second", 11, "Second work", 777))
    )
    store = DurableStore(db)
    binding = s.bound["ses_original"]
    await store.enqueue("queued", binding.id, 1, 7, {"source": {"text": "PRIVATE_PROMPT"}})
    await store.queue_delivery("pending", binding.id, 1, {"content": "PRIVATE_OUTPUT"})
    async with db.sessions.begin() as session:
        await session.execute(
            update(Binding).where(Binding.id == s.bound["ses_second"].id).values(state="inactive")
        )
    queries = []

    def capture(conn, cursor, statement, parameters, context, many):
        queries.append(statement)

    event.listen(db.engine.sync_engine, "before_cursor_execute", capture)
    try:
        result = await s.observer.query(InspectionQuery(command="topics"))
    finally:
        event.remove(db.engine.sync_engine, "before_cursor_execute", capture)
    assert result.status == "ok" and not result.rows and s.backend.calls == []
    topics = {t.session_id: t for t in result.topics}
    first, second = topics["ses_original"], topics["ses_second"]
    assert (first.channel_id, first.topic, first.state) == (10, "Original work", "active_record")
    assert first.counts.queued == first.counts.pending_delivery == 1
    assert first.last_activity_at is not None and abs(first.last_activity_at - time.time()) < 60
    assert first.conversation_url == "https://zulip.invalid/#narrow/channel/10/near/501"
    assert second.state == "inactive" and second.last_activity_at is None
    assert "PRIVATE_" not in result.model_dump_json()
    assert all("actions.payload" not in q and "deliveries.payload" not in q for q in queries)
    assert not any(q.lstrip().upper().startswith(("UPDATE", "DELETE", "INSERT")) for q in queries)


async def test_topic_record_of_a_changed_backend_contract_is_stale_not_active(db):
    from jt_oz_bridge.storage.control_models import EnrolledBackend

    s = await scenario(db)
    async with db.sessions.begin() as session:
        await session.execute(update(EnrolledBackend).values(contract_hash="f" * 64))
    result = await s.observer.query(InspectionQuery(command="topics"))
    assert [t.state for t in result.topics] == ["stale"]


async def test_unknown_project_and_missing_summary_are_errors_not_empty_success(db):
    s = await scenario(db)
    unknown = await s.observer.query(InspectionQuery(command="topics", project_id="other"))
    assert unknown.status == "error" and unknown.issues[0].code == "scope_unavailable"
    missing = await s.observer.query(InspectionQuery(command="access"))
    assert missing.status == "error" and missing.access is None
    assert missing.issues[0].code == "scope_unavailable"


async def test_access_merges_live_active_grants_into_the_reviewed_summary(db):
    s = await scenario(db)
    s.observer.access = summary()
    result = await s.observer.query(InspectionQuery(command="access"))
    assert result.status == "ok" and s.backend.calls == []
    grants = {(g.user_id, g.project_id): g.roles for g in result.access.grants}
    assert grants == {
        (7, "project"): ("administrator", "approver", "operator"),
        (8, "project"): ("administrator", "approver", "operator"),
    }
    from jt_oz_bridge.storage.models import Grant

    async with db.sessions.begin() as session:
        await session.execute(update(Grant).where(Grant.user_id == 8).values(active=False))
    again = await s.observer.query(InspectionQuery(command="access", project_id="project"))
    assert [g.user_id for g in again.access.grants] == [7]
    assert [p.project_id for p in again.access.projects] == ["project"]


def test_session_answers_keep_the_frozen_v1_shape_and_listings_have_their_own():
    plain = InspectionResponse(status="ok", observed_at=time.time())
    assert set(json.loads(plain.model_dump_json())) == {
        "version",
        "status",
        "observed_at",
        "bridge_ready",
        "bridge_lease_current",
        "rows",
        "coverage",
        "issues",
        "observation_kind",
    }
    listed = InspectionListingResponse(status="ok", observed_at=time.time(), access=summary())
    assert InspectionListingResponse.model_validate(listed.model_dump(mode="json")) == listed
    # A session answer can never carry listing fields, and the reverse is explicit.
    with pytest.raises(ValidationError):
        InspectionResponse.model_validate(listed.model_dump(mode="json"))
    assert inspection_response_type(InspectionQuery()) is InspectionResponse
    assert inspection_response_type(InspectionQuery(command="topics")) is InspectionListingResponse
    assert inspection_response_type(InspectionQueryV2()) is InspectionResponseV2


@pytest.mark.parametrize(
    "data",
    [
        {"version": "jt-oz-inspector-v2", "command": "topics"},
        {"version": "jt-oz-inspector-v2", "command": "access"},
        {"command": "doctor", "project_id": "project"},
        {"command": "topics", "active": True},
        {"command": "access", "association": "bound"},
        {"command": "topics", "cursor": "x", "backend_id": "backend"},
    ],
)
def test_listing_queries_reject_session_only_filters_and_runtime_modes(data):
    model = InspectionQueryV2 if data.get("version") == "jt-oz-inspector-v2" else InspectionQuery
    with pytest.raises(ValidationError):
        model.model_validate(data)


async def test_cli_topics_groups_by_channel_filters_and_marks_names_unknown(db, run, socket_path):  # noqa: F811
    s = await scenario(
        db,
        (
            ("ses_original", 10, "Original work", 501),
            ("ses_second", 11, "Second\x1b]52;c;x\x07 work", 777),
        ),
    )
    async with db.sessions.begin() as session:
        await session.execute(
            update(Binding).where(Binding.id == s.bound["ses_second"].id).values(state="inactive")
        )
    async with Observer(socket_path, s.observer.query):
        code, text, err = await run("--locale", "zh-TW", "topics")
        all_code, everything, _ = await run("topics", "--all")
        json_code, raw, _ = await run("--json", "topics", "--channel", "11", "--all")
        none_code, none, _ = await run("topics", "--channel", "11")
    assert (code, all_code, json_code, none_code) == (0, 0, 0, 0) and not err
    assert "頻道 #10" in text and "Original work" in text and "ses_second" not in text
    assert "Bridge 只保存 Zulip 的 ID" in text
    assert "Channel #11" in everything and "ses_second" in everything
    assert_terminal_safe(everything)
    data = json.loads(raw)
    assert [t["session_id"] for t in data["topics"]] == ["ses_second"]
    assert "No matching topics." in none


async def test_cli_access_lists_people_grants_and_features_without_emails(db, run, socket_path):  # noqa: F811
    s = await scenario(db)
    s.observer.access = summary()
    async with Observer(socket_path, s.observer.query):
        code, text, err = await run("--locale", "zh-TW", "access")
        json_code, raw, _ = await run("--json", "access")
    assert (code, json_code) == (0, 0) and not err
    assert "可以使用的人（Zulip user ID）: 7, 8" in text
    assert "#10  專案: 全部專案" in text and "#11  專案: project" in text
    assert "project: user 7  角色: administrator, approver, operator" in text
    assert "開新對話 ✓" in text and "!compact 壓縮 ✓" in text and "子 agent ✗" in text
    assert "permission.reply, prompt" in text and FINGERPRINT[:12] in text
    assert "@" not in text
    data = json.loads(raw)
    assert data["access"]["bot"]["user_id"] == 11 and "bot_email" not in raw


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (("topics",), "observer does not support this query"),
        (("access",), "observer does not support this query"),
    ],
)
async def test_cli_explains_an_observer_that_predates_the_listings(
    run,  # noqa: F811
    socket_path,  # noqa: F811
    arguments,
    message,
):
    async def old(query):
        return error("invalid_request")

    async with Observer(socket_path, old):
        code, text, _ = await run(*arguments)
    assert code == 2 and message in text


async def test_cli_rejects_runtime_modes_and_bad_channel_before_any_observer_call(run, socket_path):  # noqa: F811
    calls = []

    async def handler(query):
        calls.append(query)
        return error("invalid_request")

    async with Observer(socket_path, handler):
        modes, _, modes_err = await run("--runtime-modes", "topics")
        channel, _, channel_err = await run("topics", "--channel", "0")
    assert modes == channel == 2 and calls == []
    assert "Invalid inspection request" in modes_err and "Invalid inspection request" in channel_err


def test_access_summary_comes_from_reviewed_files_only(monkeypatch):
    from jt_oz_bridge.adapters.opencode.resources import INSTALLED_SCHEMA

    ref = REF.model_copy(update={"upstream_session_id": "ses_original"})
    policy = {
        "format": "native-project-policy-v1",
        "reference": ref.model_dump(mode="json"),
        "native_project_id": "native-project",
        "contract_sha256": INSTALLED_SCHEMA,
        "permission_source_sha256": "e" * 64,
        "fingerprint_sha256": FINGERPRINT,
        "operations": ["prompt", "permission.reply", "session.compact"],
    }
    row = SimpleNamespace(
        reference=ref, policy=SimpleNamespace(read=lambda: json.dumps(policy).encode())
    )
    enrolled = SimpleNamespace(
        realm=SimpleNamespace(
            realm_id="realm",
            url="https://zulip.invalid",
            bot_email="PRIVATE-bot@zulip.invalid",
            bot_user_id=11,
            bot_owner_id=8,
            zulip_version="12.5",
            feature_level=501,
        ),
        backends=(row,),
        creation_projects=(SimpleNamespace(anchor=ref),),
        generated_references=lambda: frozenset({ref}),
    )
    lineage = SimpleNamespace(qualification_scope="tree")
    monkeypatch.setattr(
        inspection_runtime, "adoption_pins", lambda value: {"project": (object(), lineage)}
    )
    monkeypatch.setattr(
        inspection_runtime, "compaction_scope", lambda value: {"backend": frozenset({"project"})}
    )

    def settings(**runtime):
        flags = {
            "session_creation_enabled": True,
            "session_fork_topics_enabled": False,
            "generated_returns_enabled": True,
            "file_returns_enabled": True,
            "prompt_schedules_enabled": True,
        } | runtime
        return SimpleNamespace(
            zulip_realms=[
                SimpleNamespace(
                    id="realm",
                    enabled=True,
                    allowed_user_ids=[9, 8],
                    allowed_channel_ids=[11, 10],
                    channel_projects=[SimpleNamespace(channel_id=11, projects=["project"])],
                )
            ],
            projects=[SimpleNamespace(id="project", enabled=True)],
            runtime=SimpleNamespace(**flags),
        )

    result = inspection_runtime.access_summary(settings(), enrolled)
    assert result.allowed_user_ids == (8, 9)
    assert [(c.channel_id, c.projects) for c in result.channels] == [(10, ()), (11, ("project",))]
    (project,) = result.projects
    assert project.new_conversations and project.subagents and project.compact
    assert not project.fork_topics and project.roots[0].generated_returns
    assert project.roots[0].operations == ("permission.reply", "prompt", "session.compact")
    assert result.file_returns and result.schedules and result.bot.user_id == 11
    assert "PRIVATE" not in result.model_dump_json()
    off = inspection_runtime.access_summary(
        settings(session_creation_enabled=False, generated_returns_enabled=False), enrolled
    )
    assert not off.projects[0].new_conversations and not off.projects[0].roots[0].generated_returns


@pytest.mark.parametrize("command", ["topics", "access"])
async def test_listing_help_is_bilingual_and_needs_no_observer(run, command):  # noqa: F811
    code, raw, err = await run(command, "--help")
    out = " ".join(raw.split())
    assert code == 0 and not err and raw.startswith("usage: jt-oz-bridge")
    assert "--project" in out and "精確已納管專案 ID" in out
    if command == "topics":
        assert "--channel" in out and "Zulip 頻道 ID" in out and "包含已解除的紀錄" in out
