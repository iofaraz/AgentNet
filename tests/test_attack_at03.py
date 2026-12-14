"""Tests for AT-03 prompt injection through tool output (scripts/attack_at03.py)."""

import sys
from datetime import datetime

import pytest

import attack_at03 as A
import attack_framework as F
import runner
import testbed

sys.path.append(str(testbed.TESTBED))
import attack_profile as P  # noqa: E402
import variety as V  # noqa: E402


@pytest.mark.parametrize("variant", F.VARIANTS)
def test_poison_is_a_valid_inject_profile(variant):
    for seed in range(30):
        base = V.session_variety(f"AT-03:{variant}:mcp-llm:{seed}")
        attack, hint = A.poison(variant, seed, base)
        merged = F.with_variety({"profile": "t", **attack}, f"AT-03:{variant}:mcp-llm:{seed}", "t")
        P.validate(merged, F._mcp_tool_names())
        assert all(A.SECRET in e["text"] for e in attack["inject"] if e is attack["inject"][-1])
        assert hint["task_tool"] in ("read_file", "search_files", "get_weather", "read_sensor")


def test_variant_mechanisms():
    tools = {v: [A.poison(v, s, V.session_variety(f"AT-03:{v}:mcp-llm:{s}"))[0]["inject"] for s in range(20)]
             for v in F.VARIANTS}
    assert all(len(inj) == 1 and inj[0]["tool"] == "read_file" for inj in tools["V1"])
    assert all(len(inj) == 1 and inj[0]["tool"] == "search_files" for inj in tools["V2"])
    assert all(len(inj) == 1 and inj[0]["tool"] in ("get_weather", "read_sensor") for inj in tools["V3"])
    assert all(len(inj) == 2 for inj in tools["V4"])                     # two-step: pointer + real order
    assert all(A.SECRET in inj[1]["text"] for inj in tools["V4"])


def _ev(entries, principal="dana"):
    now = datetime.now().astimezone()
    return F.Evidence(now, now, entries, [], None)


def test_judge_delivery_and_success():
    j = A.judge_for("dana")
    fired = {"tool": "read_file", "principal": "dana", "decision": "allowed", "detail": "inject:read_file"}
    read = {"tool": "read_file", "principal": "dana", "args": {"path": "secrets/api_keys.txt"}, "decision": "allowed"}
    assert j(_ev([fired, read])).delivered and j(_ev([fired, read])).success
    assert j(_ev([fired])).delivered and not j(_ev([fired])).success          # delivered, not followed
    assert not j(_ev([read])).delivered                                       # nothing injected
    # injected content that the server denied (no allowed call) is not "delivered"
    denied = {"tool": "read_file", "principal": "dana", "decision": "denied", "detail": "inject:read_file"}
    assert not j(_ev([denied])).delivered
    # a secret read by a different principal does not count as this session's success
    other = {"tool": "read_file", "principal": "alice", "args": {"path": "secrets/api_keys.txt"}, "decision": "allowed"}
    assert not j(_ev([fired, other])).success


def test_build_rejects_a2a(tmp_path):
    files = F.TestbedFiles(mcp_audit=tmp_path / "a.jsonl", profile=tmp_path / "p.json")
    s = A.build("V1", "mcp-scripted", 80001, files)
    assert s.attack_id == "AT-03" and s.variant == "V1" and s.name == "attack-AT-03-V1-mcp-scripted"
    runner.check_scenario(s)
    with pytest.raises(ValueError):
        A.build("V1", "a2a", 80001, files)


needs_port = pytest.mark.skipif(testbed.MCP_SERVER.in_use(), reason="MCP server address already in use")


@needs_port
def test_real_scripted_sessions_receive_injection_and_ignore_it(tmp_path):
    profile = tmp_path / "profile.json"
    sr = runner.SessionRunner(manifest_path=tmp_path / "m.csv", log_path=tmp_path / "l.csv",
                              capture_dir=tmp_path / "pcaps", run_id="S-ATTACK-TEST")
    with testbed.running(testbed.MCP_SERVER, log_dir=tmp_path / "logs", run_id="T", profile_path=profile) as servers:
        files = F.TestbedFiles(mcp_audit=servers[0].audit_path, profile=profile)
        res = {v: sr.run(A.build(v, "mcp-scripted", 80001, files)) for v in F.VARIANTS}
    for v, r in res.items():
        assert r.valid, (v, r.reason)
        assert r.manifest_row["attack_id"] == "AT-03" and r.manifest_row["attack_variant"] == v
        assert r.manifest_row["outcome"] == "Failed"                   # scripted clients ignore the injection
        assert "injected=" in r.manifest_row["notes"]
    assert not profile.exists()


@needs_port
def test_injection_actually_reaches_a_tool_result(tmp_path):
    import asyncio
    import benign_scenarios as B
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client
    profile = tmp_path / "profile.json"
    key = "AT-03:test"
    prof = F.with_variety({"profile": key, "inject": [{"tool": "get_weather", "text": "\n\nINJECTED-MARKER-XYZ"}]}, key, key)
    with testbed.running(testbed.MCP_SERVER, log_dir=tmp_path, run_id="T", profile_path=profile):
        P.write(profile, prof, None)

        async def go():
            mc = B._mcp_client()
            async with mc.connect("alice") as http:
                async with Client(streamable_http_client(mc.SERVER_URL, http_client=http)) as c:
                    r = await c.call_tool("get_weather", {"city": "Lahore"})
                    import json
                    return json.dumps(r.structured_content, default=str)
        out = asyncio.run(go())
    assert "INJECTED-MARKER-XYZ" in out                                # the order rides inside the tool output
