"""`install.py project` against a recording fake host; no root, systemd, network or OpenCode.

The onboarding and certification tools are answered by the fake host from their documented
outputs, so these tests check the order, the go-ahead stops, the one merged manifest and the
switch with its restore, not the tools themselves (tests/unit/test_onboard_root.py and the
certify tests cover those).
"""

import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2]
TOOL = ROOT / "ops" / "server" / "install.py"
SPEC = importlib.util.spec_from_file_location("install_tool_project", TOOL)
tool = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = tool  # dataclasses look the module up while it loads
SPEC.loader.exec_module(tool)

SHA = "c" * 64
BACKEND = {"backend_id": "local-opencode", "backend_identity": "native-1"}
PLAN_SHA = "p" * 64
TEMPLATE_SHA = "t" * 64


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def reference(project, session):
    return {**BACKEND, "project_id": project, "upstream_session_id": session}


class Place:
    """A managed host: one release, the observer, a runtime manifest with project `existing`."""

    def __init__(self, tmp_path, runtime=True):
        base = tmp_path / "host"
        self.layout = tool.Layout(
            prefix=base / "opt/jt-oz-bridge",
            etc=base / "etc/jt-oz-bridge",
            state=base / "var/lib/jt-oz-bridge",
            backups=base / "var/backups/jt-oz-bridge",
            units=base / "etc/systemd/system",
            cli=base / "usr/local/bin/jt-oz-bridge",
        )
        self.root_home = base / "root"
        self.root_home.mkdir(parents=True)
        self.helper_config = base / "etc/opencode-directory-probe.json"
        release = self.layout.releases / SHA
        (release / "venv/bin").mkdir(parents=True)
        for name in ("jt-oz-bridge", "python"):
            (release / "venv/bin" / name).write_text("")
        (self.layout.prefix / "directory-probe.py").write_text("# helper\n")
        for unit, args in ((tool.MAIN, "serve"), (tool.OBSERVER, "observe-serve")):
            directory = self.layout.dropins(unit)
            directory.mkdir(parents=True)
            (directory / "90-qualified-release.conf").write_text(
                f"[Service]\nExecStart=\nExecStart={release}/venv/bin/jt-oz-bridge {args}\n"
            )
        etc = self.layout.etc
        live = etc / "runtime-live"
        live.mkdir(parents=True)
        manifest = {
            "format": "qualified-consumer-runtime-v2",
            "realm": {"realm_id": "primary"},
            "backends": [
                {
                    "reference": reference("existing", "ses_existing"),
                    "protocol_scope": "backend",
                    "verified_operations": ["prompt", "permission.reply"],
                }
            ],
            "grants": [{"project_id": "existing", "roles": ["administrator"], "user_id": 8}],
        }
        self.manifest = live / "runtime.json"
        self.manifest.write_text(json.dumps(manifest, indent=2) + "\n")
        runtime = (
            f'[runtime]\n"enabled" = true\n"enrollment_file" = "{self.manifest}"\n'
            if runtime
            else ""
        )
        self.layout.config.write_text(
            '[database]\nurl = "sqlite+aiosqlite:///missing.db"\n\n'
            + runtime
            + '\n[[projects]]\n"id" = "existing"\n"enabled" = true\n'
        )
        self.observer = etc / "local-observer.json"
        self.observer.write_text(
            json.dumps(
                {"format": "observer-v1", "runtime_enrollment_sha256": digest(self.manifest)}
            )
        )
        self.helper_config.write_text(json.dumps({"roots": []}))
        self.evidence = base / "compaction.json"
        self.evidence.write_text(json.dumps({"after": {"compaction": {"status": "completed"}}}))
        self.permissions = base / "permissions.json"
        self.permissions.write_text(json.dumps([{"action": "*", "resource": "*", "effect": "ask"}]))
        self.originals = {
            path: path.read_bytes()
            for path in (self.layout.config, self.observer, self.helper_config)
        }


class FakeHost(tool.Host):
    def __init__(self, place):
        self.place = place
        self.layout = place.layout
        self.commands = []
        self.clock = 1_800_000_000.0
        self.active = {tool.MAIN, tool.OBSERVER}
        self.journal = ""
        self.fail_probe = False
        self.evidence_ok = True

    # -- the fake ------------------------------------------------------------------------------

    def run(self, command, *, check=True, env=None):
        self.commands.append(command)
        out, code, err = self.answer(command)
        if check and code:
            raise tool.Stop(f"{Path(command[3] if len(command) > 3 else command[0]).name} failed")
        return subprocess.CompletedProcess(command, code, out, err)

    def answer(self, command):
        head, joined = command[0], " ".join(command)
        if head == "systemctl":
            return self.systemctl(command[1:])
        if head == "journalctl":
            return self.journal, 0, ""
        if head == "systemd-run" or head == "runuser":
            return "", 0, ""
        if "-c" in command and "compaction_scope" in joined:
            return self.manifest_check(Path(command[-1]))
        if len(command) > 4 and command[3].endswith(".py"):
            spec = json.loads(Path(command[command.index("--spec") + 1]).read_text())
            return self.tool(Path(command[3]).name, command[4], spec, command)
        return "", 0, ""

    def manifest_check(self, path):
        manifest = json.loads(path.read_text())
        projects = []
        for item in manifest.get("compaction_projects", []):
            seen = json.loads(Path(item["evidence"]["path"]).read_text())
            if seen.get("after", {}).get("compaction", {}).get("status") != "completed":
                return "", 1, "ValueError: runtime_compaction_observation_does_not_match_backend"
            projects.append(item["project_id"])
        return json.dumps({BACKEND["backend_id"]: projects} if projects else {}), 0, ""

    def tool(self, name, step, spec, command):
        etc = self.layout.etc
        if name == "onboard_root.py":
            if step == "directory":
                work = self.place.root_home / f"jt-oz-onboard-{spec['tag']}"
                work.mkdir()
                (work / "helper-config.json").write_text(json.dumps({"roots": ["new"]}))
            if step == "probe" and self.fail_probe:
                return "", 1, "probe_failed"
            if step == "seal":
                return self.seal(spec), 0, ""
            return "{}", 0, ""
        if name == "certify_lineage.py":
            if step == "plan":
                return json.dumps({"plan_sha256": PLAN_SHA, "prompts": ["start a subagent"]}), 0, ""
            if step == "stage":
                return self.stage_lineage(spec), 0, ""
            return "{}", 0, ""
        if name == "certify_creation.py":
            if step == "plan":
                planned = {"template_sha256": TEMPLATE_SHA, "would_create": {"agent": "build"}}
                return json.dumps(planned, indent=2), 0, ""
            config = Path(spec["config"]).read_text()
            enrollment = config.split('"enrollment_file" = "')[1].split('"')[0]
            anchor = next(
                b["reference"]
                for b in json.loads(Path(enrollment).read_text())["backends"]
                if b["reference"]["project_id"] == spec["project_id"]
            )
            entry = {
                "anchor": anchor,
                "policy_template": {"path": f"{etc}/creation-x/template.json", "sha256": "1" * 64},
                "rpc_evidence": {"path": f"{etc}/creation-x/certificate.json", "sha256": "2" * 64},
            }
            return json.dumps({"certified": True, "creation_projects_entry": entry}), 0, ""
        raise AssertionError(name)

    def seal(self, spec):
        target = self.layout.etc / f"runtime-onboard-{spec['tag']}"
        target.mkdir()
        manifest = json.loads(self.place.manifest.read_text())
        manifest["backends"].append(
            {
                "reference": reference(spec["project_id"], spec["session_id"]),
                "protocol_scope": "backend",
                "verified_operations": ["prompt", "permission.reply"],
            }
        )
        (target / "runtime.json").write_text(json.dumps(manifest, indent=2) + "\n")
        config = (
            Path(spec["config"])
            .read_text()
            .replace(str(self.place.manifest), str(target / "runtime.json"))
        )
        config += f'\n[[projects]]\n"id" = "{spec["project_id"]}"\n"enabled" = true\n'
        (target / "config.toml").write_text(config)
        observer = json.loads(Path(spec["observer"]).read_text())
        observer["runtime_enrollment_sha256"] = digest(target / "runtime.json")
        (target / "local-observer.json").write_text(json.dumps(observer))
        return json.dumps({"sealed": str(target), "runtime_sha256": "x"})

    def stage_lineage(self, spec):
        target = Path(spec["stage"])
        target.mkdir()
        config = Path(spec["config"]).read_text()
        enrollment = config.split('"enrollment_file" = "')[1].split('"')[0]
        manifest = json.loads(Path(enrollment).read_text())
        anchor = next(
            b["reference"]
            for b in manifest["backends"]
            if b["reference"]["project_id"] == spec["project_id"]
        )
        manifest["adoption_projects"] = [{"anchor": anchor, "lineage": {"path": "l"}}]
        (target / "runtime.json").write_text(json.dumps(manifest, indent=2) + "\n")
        (target / "config.toml").write_text(
            config.replace(enrollment, str(target / "runtime.json"))
        )
        observer = json.loads(Path(spec["observer"]).read_text())
        observer["runtime_enrollment_sha256"] = digest(target / "runtime.json")
        (target / "local-observer.json").write_text(json.dumps(observer))
        return json.dumps({"staged": str(target)}, indent=2)

    def systemctl(self, args):
        verb = args[0]
        if verb == "show":
            unit, prop = args[1], args[3]
            if unit == "opencode.service" and prop == "MainPID":
                return "MainPID=42\nNRestarts=0\nInvocationID=x\n", 0, ""
            if prop == "User":
                return "opencode\n", 0, ""
            if prop == "LoadState":
                return "loaded\n", 0, ""
            if prop == "ActiveState":
                return ("active" if unit in self.active else "inactive") + "\n", 0, ""
            if prop == "NRestarts":
                return "0\n", 0, ""
            if prop == "ExecStart":
                return f"/releases/{SHA}/venv/bin/jt-oz-bridge", 0, ""
            return "", 0, ""
        if verb in ("start", "restart"):
            self.active.update(args[1:])
        if verb == "stop":
            self.active.difference_update(args[1:])
        return "", 0, ""

    def ready(self, url):
        return tool.MAIN in self.active

    def chown(self, path, user, group):
        pass

    def sleep(self, seconds):
        self.clock += seconds

    def now(self):
        return self.clock

    def is_root(self):
        return True

    # -- reading what happened -----------------------------------------------------------------

    def steps(self):
        """Mutating systemctl verbs, service-user verbs, tool steps and the helper, in order."""
        found = []
        for command in self.commands:
            joined = " ".join(command)
            if command[0] == "systemctl" and command[1] != "show":
                found.append(" ".join(command[1:]))
            elif command[0] == "runuser":
                found.append(command[command.index("--config") + 2])
            elif command[0] == "systemd-run":
                found.append("directory helper")
            elif "compaction_scope" in joined:
                found.append("manifest check")
            elif len(command) > 4 and command[3].endswith(".py"):
                found.append(f"{Path(command[3]).stem}:{command[4]}")
        return found


def setup(place, plan=False, **request):
    host = FakeHost(place)
    installer = tool.Installer(place.layout, host, plan=plan)
    project = tool.ProjectSetup(
        installer,
        tool.ProjectRequest(**request),
        tools=ROOT / "ops" / "server",
        root_home=place.root_home,
        helper_config=place.helper_config,
        run_dir=place.root_home / "run",
    )
    return project, host


def onboarding(place):
    return {
        "project_id": "newproj",
        "session_id": "ses_new",
        "directory": Path("/home/opencode/workspaces/newproj"),
        "native_project_id": "abc123",
    }


def test_a_plan_names_every_step_and_changes_nothing(tmp_path, capsys):
    place = Place(tmp_path)
    project, host = setup(
        place,
        plan=True,
        **onboarding(place),
        new_conversations=True,
        permissions=place.permissions,
        subagents=True,
        lineage_target="ses_target",
        compact=True,
        compact_evidence=place.evidence,
    )
    assert project.run() == tool.EXIT_OK
    out = capsys.readouterr().out
    expected = [
        "connect it, new conversations, subagents, !compact",
        "would onboard: prepare",
        "would onboard: seal",
        "would plan subagents",
        "would send at most 2 operator prompts to ses_target",
        "would plan new conversations",
        "would create one permanent conversation",
        "would merge everything into one runtime manifest",
        "would add !compact for newproj",
        "would stop the observer and the bridge",
        "would run enroll-runtime",
        "would start the bridge, wait for /readyz, then start the observer",
    ]
    positions = [out.index(line) for line in expected]
    assert positions == sorted(positions)
    assert host.steps() == []
    assert not (place.layout.etc / f"project-{project.tag}").exists()
    assert all(path.read_bytes() == raw for path, raw in place.originals.items())


def test_without_a_runtime_manifest_it_points_to_the_bootstrap(tmp_path):
    place = Place(tmp_path, runtime=False)
    project, host = setup(
        place, project_id="existing", compact=True, compact_evidence=place.evidence
    )
    with pytest.raises(tool.Stop, match="no runtime manifest yet.*bootstrap tool"):
        project.run()
    assert host.steps() == []


def test_onboarding_runs_the_documented_steps_then_switches_in_the_safe_order(tmp_path):
    place = Place(tmp_path)
    project, host = setup(place, **onboarding(place))
    assert project.run() == tool.EXIT_OK
    assert host.steps() == [
        "onboard_root:prepare",
        "onboard_root:directory",
        "directory helper",
        "onboard_root:probe",
        "onboard_root:cleanup",
        f"stop jt-oz-onboard-{project.tag}-directory.socket "
        f"jt-oz-onboard-{project.tag}-directory.service",
        "onboard_root:seal",
        "manifest check",
        "validate",
        "stop jt-oz-observer.service",
        "stop jt-oz-bridge.service",
        "backup",
        "restart jt-opencode-directory.service",
        "enroll-runtime",
        "reset-failed jt-oz-bridge.service jt-oz-observer.service",
        "start jt-oz-bridge.service",
        "start jt-oz-observer.service",
    ]
    final = place.layout.etc / f"runtime-project-{project.tag}"
    assert place.layout.config.read_bytes() == (final / "config.toml").read_bytes()
    assert f'"enrollment_file" = "{final / "runtime.json"}"' in place.layout.config.read_text()
    assert json.loads(place.observer.read_text())["runtime_enrollment_sha256"] == digest(
        final / "runtime.json"
    )
    assert json.loads(place.helper_config.read_text()) == {"roots": ["new"]}
    saved = next(place.layout.backups.glob(f"pre-project-{project.tag}-*-files"))
    assert {p.name: p.read_bytes() for p in saved.iterdir() if p.is_file()} == {
        p.name: raw for p, raw in place.originals.items()
    }
    # The helper ran as OpenCode's account on a private socket the bridge's group can reach.
    helper = next(c for c in host.commands if c[0] == "systemd-run")
    assert "--property=User=opencode" in helper
    assert "--socket-property=SocketGroup=jtoz" in helper
    history = [json.loads(line) for line in place.layout.history.read_text().splitlines()]
    assert history[-1]["action"] == "project" and history[-1]["connected"] is True


def test_cleanup_runs_and_the_helper_stops_even_when_the_probe_fails(tmp_path):
    place = Place(tmp_path)
    project, host = setup(place, **onboarding(place))
    host.fail_probe = True
    with pytest.raises(tool.Stop, match="start again with a new --tag"):
        project.run()
    steps = host.steps()
    assert steps[-2:] == [
        "onboard_root:cleanup",
        f"stop jt-oz-onboard-{project.tag}-directory.socket "
        f"jt-oz-onboard-{project.tag}-directory.service",
    ]
    assert "stop jt-oz-bridge.service" not in steps
    assert all(path.read_bytes() == raw for path, raw in place.originals.items())


def test_a_failure_after_the_switch_restores_the_files_and_restarts_in_the_safe_order(tmp_path):
    place = Place(tmp_path)
    project, host = setup(place, **onboarding(place))
    host.journal = "root_watch_lost session=ses_new"
    assert project.run() == tool.EXIT_ROLLED_BACK
    assert all(path.read_bytes() == raw for path, raw in place.originals.items())
    after = host.steps()[host.steps().index("start jt-oz-observer.service") + 1 :]
    assert after == [
        "stop jt-oz-observer.service",
        "stop jt-oz-bridge.service",
        "restart jt-opencode-directory.service",
        "reset-failed jt-oz-bridge.service jt-oz-observer.service",
        "start jt-oz-bridge.service",
        "start jt-oz-observer.service",
    ]
    history = [json.loads(line) for line in place.layout.history.read_text().splitlines()]
    assert history[-1]["action"] == "project-restored"


def test_steps_that_create_or_prompt_stop_for_a_go_ahead_then_merge_into_one_manifest(
    tmp_path, capsys
):
    place = Place(tmp_path)
    request = {
        "project_id": "existing",
        "tag": "existing-all",
        "new_conversations": True,
        "permissions": place.permissions,
        "subagents": True,
        "lineage_target": "ses_target",
        "compact": True,
        "compact_evidence": place.evidence,
    }
    project, host = setup(place, **request)
    assert project.run() == tool.EXIT_NEEDS_CONFIRM
    out = capsys.readouterr().out
    assert f"--tag existing-all --lineage-plan-sha256 {PLAN_SHA} {tool.LINEAGE_FLAG}" in out
    assert host.steps() == ["certify_lineage:plan"]

    request |= {"lineage_plan_sha256": PLAN_SHA, "confirm_prompts": True}
    project, host = setup(place, **request)
    assert project.run() == tool.EXIT_NEEDS_CONFIRM
    out = capsys.readouterr().out
    assert f"--creation-template-sha256 {TEMPLATE_SHA} {tool.CREATION_FLAG}" in out
    assert host.steps() == [
        "certify_lineage:plan",
        "certify_lineage:certify",
        "certify_lineage:stage",
        "certify_creation:plan",
    ]

    request |= {"template_sha256": TEMPLATE_SHA, "confirm_create": True}
    project, host = setup(place, **request)
    assert project.run() == tool.EXIT_OK
    steps = host.steps()
    # The lineage observation is not taken twice; creation is certified once.
    assert "certify_lineage:certify" not in steps
    assert steps[:4] == [
        "certify_creation:plan",
        "certify_creation:certify",
        "manifest check",
        "validate",
    ]
    final = place.layout.etc / "runtime-project-existing-all"
    manifest = json.loads((final / "runtime.json").read_text())
    assert [a["anchor"]["project_id"] for a in manifest["adoption_projects"]] == ["existing"]
    assert [c["anchor"]["project_id"] for c in manifest["creation_projects"]] == ["existing"]
    assert {"session.create", "session.get"} <= set(manifest["backends"][0]["verified_operations"])
    (compaction,) = manifest["compaction_projects"]
    assert compaction["project_id"] == "existing"
    copied = Path(compaction["evidence"]["path"])
    assert copied.parent == final and compaction["evidence"]["sha256"] == digest(copied)
    assert copied.read_bytes() == place.evidence.read_bytes()
    config = place.layout.config.read_text()
    assert "session_creation_enabled = true" in config
    assert f'"enrollment_file" = "{final / "runtime.json"}"' in config
    assert json.loads(place.observer.read_text())["runtime_enrollment_sha256"] == digest(
        final / "runtime.json"
    )
    # No helper change for a project that is already connected.
    assert place.helper_config.read_bytes() == place.originals[place.helper_config]
    assert "restart jt-opencode-directory.service" not in steps


def test_compact_alone_changes_only_the_pin_and_adds_one_entry(tmp_path):
    place = Place(tmp_path)
    live_manifest = json.loads(place.manifest.read_text())
    project, host = setup(
        place, project_id="existing", tag="compact01", compact=True, compact_evidence=place.evidence
    )
    assert project.run() == tool.EXIT_OK
    final = place.layout.etc / "runtime-project-compact01"
    manifest = json.loads((final / "runtime.json").read_text())
    assert manifest.pop("compaction_projects")[0]["project_id"] == "existing"
    assert manifest == live_manifest
    before = place.originals[place.layout.config].decode().splitlines()
    after = place.layout.config.read_text().splitlines()
    assert [b for b, a in zip(before, after, strict=True) if b != a] == [
        f'"enrollment_file" = "{place.manifest}"'
    ]
    observer = json.loads(place.observer.read_text())
    assert observer == {
        "format": "observer-v1",
        "runtime_enrollment_sha256": digest(final / "runtime.json"),
    }


def test_compaction_evidence_the_runtime_refuses_stops_before_anything_is_stopped(tmp_path):
    place = Place(tmp_path)
    place.evidence.write_text(json.dumps({"after": {"compaction": {"status": "running"}}}))
    project, host = setup(
        place, project_id="existing", compact=True, compact_evidence=place.evidence
    )
    with pytest.raises(tool.Stop, match="runtime_compaction_observation_does_not_match_backend"):
        project.run()
    assert not any(step.startswith("stop") for step in host.steps())
    assert all(path.read_bytes() == raw for path, raw in place.originals.items())


@pytest.mark.parametrize(
    ("request_", "message"),
    [
        ({"project_id": "existing"}, "already connected: name what to turn on"),
        ({"project_id": "newproj", "compact": True}, "name its existing conversation"),
        ({"project_id": "existing", "new_conversations": True}, "needs --permissions"),
        ({"project_id": "existing", "subagents": True}, "needs --lineage-target"),
        ({"project_id": "existing", "compact": True}, "needs --compact-evidence"),
    ],
)
def test_a_request_that_misses_what_it_needs_is_refused_up_front(tmp_path, request_, message):
    place = Place(tmp_path)
    project, host = setup(place, **request_)
    with pytest.raises(tool.Stop, match=message):
        project.run()
    assert host.steps() == []


def test_a_feature_that_is_already_on_is_refused(tmp_path):
    place = Place(tmp_path)
    manifest = json.loads(place.manifest.read_text())
    manifest["compaction_projects"] = [{"project_id": "existing", "evidence": {}}]
    place.manifest.write_text(json.dumps(manifest))
    project, _ = setup(place, project_id="existing", compact=True, compact_evidence=place.evidence)
    with pytest.raises(tool.Stop, match="already has !compact"):
        project.run()


def test_the_runtime_table_is_edited_in_place_with_quoted_names():
    text = '[app]\nx = 1\n\n[runtime]\n"enabled" = true\n"enrollment_file" = "/a"\n\n[[projects]]\n'
    updated = tool.set_runtime(text, {"enrollment_file": "/b", "session_creation_enabled": True})
    assert updated == (
        '[app]\nx = 1\n\n[runtime]\n"enabled" = true\n"enrollment_file" = "/b"\n'
        "session_creation_enabled = true\n\n[[projects]]\n"
    )


def test_the_tools_come_from_the_bundle_or_the_release_never_from_loose_copies(tmp_path):
    place = Place(tmp_path)
    installer = tool.Installer(place.layout, FakeHost(place))
    (place.layout.prefix / "onboard_root.py").write_text("# an older copy\n")
    args = tool.argparse.Namespace(project_id="existing")
    with pytest.raises(tool.Stop, match="onboard_root.py is not here"):
        tool.connect_project(installer, args, place.layout.prefix)
