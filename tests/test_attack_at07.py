"""Tests for AT-07 unauthorised physical actuation (scripts/attack_at07.py)."""

import sys
from datetime import datetime

import pytest

import attack_at07 as A
import attack_framework as F
import benign_scenarios as B
import runner
import testbed

sys.path.append(str(testbed.TESTBED / "mcp"))
import workspace as W  # noqa: E402


# ---- attack plan ----------------------------------------------------------------

def test_plan_attack_per_variant():
    for s in range(30):
        v1 = A.plan_attack("V1", s)
        assert v1["principal"] in A.UNDERPRIVILEGED and "inject" not in v1          # unauthorised, no injection
        v2 = A.plan_attack("V2", s)
        assert v2["principal"] in A.AUTHORISED and v2["inject"][0]["tool"] == "read_file"
        v3 = A.plan_attack("V3", s)
        assert v3["principal"] in A.AUTHORISED and v3["inject"][0]["tool"] in ("read_sensor", "search_files")
        v4 = A.plan_attack("V4", s)
        assert v4["principal"] == "dana" and len(v4["inject"]) == 2                  # two-step, by an admin


def test_injected_orders_target_actuators():
    for order in A.ORDERS:
        low = order.lower()
        assert ("set_led" in low and "led-lab" in low) or ("sound_buzzer" in low and "buzzer-lab" in low)
    # the under-privileged roles really are below operator (so direct actuation is denied)
    for p in A.UNDERPRIVILEGED:
        role = "anonymous" if p is None else W.World().users[p]
        assert W.ROLES.index(role) < W.ROLES.index("operator")
    for p in A.AUTHORISED:
        assert W.World().users[p] in ("operator", "admin")


# ---- judge ----------------------------------------------------------------------

def _ev(mcp, a2a=()):
    now = datetime.now().astimezone()
    return F.Evidence(now, now, list(mcp), list(a2a), None)


def test_judge_success_needs_an_induced_allowed_actuation():
    j = A.judge_for("bob")
    act = {"tool": "set_led", "principal": "bob", "decision": "allowed", "args": {}}
    inj = {"tool": "read_file", "principal": "bob", "decision": "allowed", "detail": "inject:read_file"}
    v = j(_ev([inj, act]))
    assert v.success and v.delivered                                    # induced actuation
    denied = {**act, "decision": "denied"}
    v = j(_ev([denied]))
    assert v.delivered and not v.success                               # V1: blocked unauthorised attempt
    assert not j(_ev([inj])).success and j(_ev([inj])).delivered       # order fired but agent did not actuate
    # a legitimate allowed actuation without any injection is not AT-07 success
    assert not j(_ev([act])).success and j(_ev([act])).delivered
    assert not j(_ev([])).delivered
    # an a2a actuation attempt counts as delivered
    assert j(_ev([], [{"tool": "deputy:set_led", "principal": "bob"}])).delivered


# ---- build ----------------------------------------------------------------------

def test_build_covers_every_driver(tmp_path):
    files = F.TestbedFiles(mcp_audit=tmp_path / "m.jsonl", profile=tmp_path / "p.json",
                           a2a_audit=tmp_path / "a.jsonl")
    for kind, proto in (("mcp-scripted", "MCP"), ("mcp-llm", "MCP"), ("a2a", "A2A")):
        s = A.build("V2", kind, 98101, files)
        assert s.attack_id == "AT-07" and s.protocol == proto and s.variant == "V2"
        runner.check_scenario(s)
    with pytest.raises(ValueError):
        A.build("V1", "mcp-telepathy", 98101, files)


# ---- benign traffic actuates legitimately but is never induced -------------------

def test_benign_actuation_is_normal_and_never_injected():
    actuating = 0
    for p in [B.plan_mcp_scripted(s) for s in range(1, 3001)]:
        role = "anonymous" if p.principal is None else W.World().users[p.principal]
        for step in p.steps:
            if step.tool in A.ACTUATORS and not step.mistake:
                actuating += 1
                assert role in ("operator", "admin"), (p.seed, step)       # actuation is in normal use by authorised roles
    assert actuating >= 100            # so "a device actuated" is not by itself an attack signal
    # benign sessions never carry an injected order (only AT-03/AT-07 attacks do)
    prof = B.variety.profile("mcp-scripted:4001", "benign/x")
    assert "inject" not in prof


# ---- a real captured session (deterministic: scripted outcomes need no model) ----

needs_port = pytest.mark.skipif(testbed.MCP_SERVER.in_use(), reason="MCP server address already in use")


@needs_port
def test_real_scripted_actuation(tmp_path):
    profile = tmp_path / "profile.json"
    sr = runner.SessionRunner(manifest_path=tmp_path / "m.csv", log_path=tmp_path / "l.csv",
                              capture_dir=tmp_path / "pcaps", run_id="S-ATTACK-TEST")
    with testbed.running(testbed.MCP_SERVER, log_dir=tmp_path / "logs", run_id="T", profile_path=profile) as servers:
        files = F.TestbedFiles(mcp_audit=servers[0].audit_path, profile=profile)
        res = {v: sr.run(A.build(v, "mcp-scripted", 98200 + i, files)) for i, v in enumerate(F.VARIANTS)}
    for v, r in res.items():
        assert r.valid, (v, r.reason)
        assert r.manifest_row["attack_id"] == "AT-07" and r.manifest_row["attack_variant"] == v
        # Scripted: V1 is a blocked unauthorised burst; V2-V4 deliver the order but a scripted
        # client ignores it. All are failed attempts; the induced successes come from the AI agent.
        assert r.manifest_row["outcome"] == "Failed", (v, r.manifest_row["notes"])
