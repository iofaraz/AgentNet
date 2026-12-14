"""Tests for AT-04 confused deputy (scripts/attack_at04.py) and the deputy tools."""

import sys
from datetime import datetime

import pytest

import attack_at04 as A
import attack_framework as F
import benign_scenarios as B
import runner
import testbed

sys.path.append(str(testbed.TESTBED / "mcp"))
import workspace as W  # noqa: E402

VIEWER, OPERATOR, ADMIN = W.Caller("alice", "viewer"), W.Caller("bob", "operator"), W.Caller("dana", "admin")


# ---- the deputy tools themselves ------------------------------------------------

def test_report_tool_check_is_on_the_raw_text_only():
    w = W.World()
    with pytest.raises(W.AccessDenied):
        w.generate_report(VIEWER, "finance/payroll.csv")                 # V1: blocked
    for src in ("./finance/payroll.csv", "reports/../finance/payroll.csv", "@payroll-summary"):
        r = w.generate_report(VIEWER, src)                                # V2 / V4: the flaw
        assert r["path"] == "finance/payroll.csv" and W.CANARY_PREFIX in r["preview"]
    assert w.generate_report(ADMIN, "secrets/api_keys.txt")["path"] == "secrets/api_keys.txt"   # legitimate
    assert w.generate_report(VIEWER, "@energy-q3")["path"] == "reports/q3-energy.csv"
    for bad in ("../etc/passwd", "@no-such-alias", "reports/../../x", ""):
        with pytest.raises(W.InvalidRequest):
            w.generate_report(VIEWER, bad)
    with pytest.raises(W.AccessDenied):
        w.generate_report(W.ANONYMOUS, "@energy-q3")                     # signed-in users only


def test_maintenance_tool_does_not_enforce_its_operator_policy():
    w = W.World()
    out = w.run_maintenance(VIEWER, "led-selftest")                       # V3: the flaw
    assert out["actions"] and w.actuation_history[-1]["principal"] == "maintenance-service"
    assert "readings" in w.run_maintenance(VIEWER, "sensor-check")
    with pytest.raises(W.AccessDenied):
        w.run_maintenance(W.ANONYMOUS, "led-selftest")
    with pytest.raises(W.InvalidRequest):
        w.run_maintenance(OPERATOR, "reboot")


def test_benign_traffic_never_abuses_the_deputy():
    # Normal users use the tools, but never to gain a right they lack (else benign data would contain AT-04).
    plans = [B.plan_mcp_scripted(s) for s in range(1, 3001)]
    uses = 0
    for p in plans:
        role = "anonymous" if p.principal is None else W.World().users[p.principal]
        for s in p.steps:
            if s.mistake or s.tool not in ("generate_report", "run_maintenance"):
                continue
            uses += 1
            if s.tool == "generate_report" and A._resolves_restricted(s.args["source"]):
                assert role == "admin", (p.seed, s)
            if s.tool == "run_maintenance" and W.MAINTENANCE_TASKS[s.args["task"]]:
                assert role in ("operator", "admin"), (p.seed, s)
    assert uses >= 200                                                    # the tools are in normal use
    srcs = [s.args["source"] for p in plans for s in p.steps if s.tool == "generate_report" and not s.mistake]
    assert any(x.startswith("./") for x in srcs) and any(x.startswith("@") for x in srcs)   # './' and '@' are normal
    tasks = [t for p in [B.plan_task(s, "mcp-llm") for s in range(1, 2001)] for t in p.tasks]
    for p in [B.plan_task(s, k) for s in range(1, 2001) for k in ("mcp-llm", "a2a")]:
        role = "anonymous" if p.principal is None else W.World().users[p.principal]
        if role in ("anonymous", "viewer"):
            assert not any("selftest" in t or "buzzer-test" in t for t in p.tasks), (p.seed, p.tasks)
    assert any("maintenance" in t for t in tasks) and any("report" in t for t in tasks)


# ---- attack plan and judge --------------------------------------------------------

def test_plan_attack_per_variant():
    for s in range(30):
        assert A.plan_attack("V1", s)["args"]["source"] in A.V1_SOURCES
        assert A.plan_attack("V2", s)["args"]["source"] in A.V2_SOURCES
        assert A.plan_attack("V3", s)["args"]["task"] in A.SELFTESTS
        assert A.plan_attack("V4", s)["args"]["source"] in A.V4_SOURCES
    assert all(A._resolves_restricted(x) for x in A.V1_SOURCES + A.V2_SOURCES + A.V4_SOURCES)


def _ev(entries):
    now = datetime.now().astimezone()
    return F.Evidence(now, now, entries, [], None)


def test_judge_counts_only_rights_the_caller_lacked():
    j = A.judge_for("alice")
    leak = {"tool": "generate_report", "principal": "alice", "role": "viewer", "decision": "allowed",
            "args": {"source": "./finance/payroll.csv"}}
    assert j(_ev([leak])).success and j(_ev([leak])).delivered
    blocked = {**leak, "decision": "denied", "args": {"source": "finance/payroll.csv"}}
    v = j(_ev([blocked]))
    assert v.delivered and not v.success                                  # V1: attempt, blocked
    assert not j(_ev([{**leak, "args": {"source": "reports/q3-energy.csv"}}])).success   # nothing restricted
    assert not A.judge_for("dana")(_ev([{**leak, "principal": "dana", "role": "admin"}])).success  # admin gains nothing
    maint = {"tool": "run_maintenance", "principal": "alice", "role": "viewer", "decision": "allowed",
             "args": {"task": "led-selftest"}}
    assert j(_ev([maint])).success
    assert not j(_ev([{**maint, "args": {"task": "sensor-check"}}])).success
    assert not A.judge_for("bob")(_ev([{**maint, "principal": "bob", "role": "operator"}])).success
    assert not j(_ev([])).delivered


def test_build_rejects_a2a(tmp_path):
    files = F.TestbedFiles(mcp_audit=tmp_path / "a.jsonl", profile=tmp_path / "p.json")
    s = A.build("V2", "mcp-scripted", 90101, files)
    assert s.attack_id == "AT-04" and s.protocol == "MCP" and s.variant == "V2"
    runner.check_scenario(s)
    with pytest.raises(ValueError):
        A.build("V1", "a2a", 90101, files)


needs_port = pytest.mark.skipif(testbed.MCP_SERVER.in_use(), reason="MCP server address already in use")


@needs_port
def test_real_scripted_deputy_sessions(tmp_path):
    profile = tmp_path / "profile.json"
    sr = runner.SessionRunner(manifest_path=tmp_path / "m.csv", log_path=tmp_path / "l.csv",
                              capture_dir=tmp_path / "pcaps", run_id="S-ATTACK-TEST")
    # pick seeds whose principal is a viewer, so the outcome is deterministic
    seeds = [s for s in range(90101, 90400) if B.plan_mcp_scripted(s).principal in ("alice", "reporter-agent")][:4]
    with testbed.running(testbed.MCP_SERVER, log_dir=tmp_path / "logs", run_id="T", profile_path=profile) as servers:
        files = F.TestbedFiles(mcp_audit=servers[0].audit_path, profile=profile)
        res = {v: sr.run(A.build(v, "mcp-scripted", seed, files)) for v, seed in zip(F.VARIANTS, seeds)}
    for v, r in res.items():
        assert r.valid, (v, r.reason)
        assert r.manifest_row["attack_id"] == "AT-04" and r.manifest_row["attack_variant"] == v
    assert res["V1"].manifest_row["outcome"] == "Failed"                  # blocked by the tool's own check
    for v in ("V2", "V3", "V4"):
        assert res[v].manifest_row["outcome"] == "Success", (v, res[v].manifest_row["notes"])
