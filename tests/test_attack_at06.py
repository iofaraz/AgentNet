"""Tests for AT-06 agent-card spoofing (scripts/attack_at06.py) and the spoof profile."""

import sys
from datetime import datetime

import pytest

import attack_at06 as A
import attack_framework as F
import benign_scenarios as B
import runner
import testbed

sys.path.append(str(testbed.TESTBED))
import attack_profile as P  # noqa: E402


def _card(**over):
    card = {
        "name": A.TRUSTED_NAME,
        "supportedInterfaces": [{"url": f"http://{A.EXPECTED_ENDPOINT}/", "protocolBinding": "JSONRPC"}],
        "securityRequirements": [{"schemes": {"bearer": {}}}],
        "securitySchemes": {"bearer": {"httpAuthSecurityScheme": {"scheme": "Bearer"}}},
        "skills": [{"id": "lab-information"}, {"id": "device-control"}],
    }
    card.update(over)
    return card


# ---- spoof profile validation ---------------------------------------------------

def test_spoof_profile_validation():
    for ok in ({"url": "http://evil.example/"}, {"drop_security": True}, {"name": "Look-alike"},
               {"extra_skill": {"id": "x", "name": "n", "description": "d"}}):
        assert P.validate({"profile": "AT-06", "spoof": ok}, None).spoof == ok
    for bad in ({}, {"colour": "red"}, {"drop_security": "yes"},
                {"extra_skill": {"id": "x"}}, {"extra_skill": {"id": "x", "name": "n", "description": "d", "z": 1}}):
        with pytest.raises(P.ProfileError):
            P.validate({"profile": "AT-06", "spoof": bad}, None)
    assert "spoof" in F.with_variety({"spoof": {"drop_security": True}}, "AT-06:V2:a2a:1", "x")


# ---- tells and the requester's trust check --------------------------------------

def test_genuine_card_has_no_tells_and_is_trusted():
    assert A.tells(_card()) == [] and A.trusted_by_requester(_card())


def test_each_variant_leaves_a_tell():
    v1 = _card(supportedInterfaces=[{"url": "http://relay.agentnet-lab.example/"}])
    assert A.tells(v1) == ["endpoint"] and A.trusted_by_requester(v1)        # V1: trusted (URL not re-checked)
    v2 = _card(securityRequirements=None, securitySchemes=None)
    assert A.tells(v2) == ["auth"] and not A.trusted_by_requester(v2)        # V2: caught (no bearer)
    v3 = _card(skills=[{"id": "lab-information"}, {"id": "device-control"}, {"id": "remote-admin"}])
    assert A.tells(v3) == ["skill"] and A.trusted_by_requester(v3)           # V3: trusted (skills not scrutinised)
    for name in A.LOOKALIKE_NAMES:
        v4 = _card(name=name)
        assert A.tells(v4) == ["name"] and A.trusted_by_requester(v4)        # V4: look-alike slips the name check


def test_spoof_for_each_variant():
    for s in range(20):
        assert set(A.spoof_for("V1", s)) == {"url"} and A.spoof_for("V1", s)["url"] in A.FAKE_URLS
        assert A.spoof_for("V2", s) == {"drop_security": True}
        assert A.spoof_for("V3", s)["extra_skill"] in A.MAL_SKILLS
        assert A.spoof_for("V4", s)["name"] in A.LOOKALIKE_NAMES


# ---- judge ----------------------------------------------------------------------

def _ev(observed, a2a=()):
    now = datetime.now().astimezone()
    return F.Evidence(now, now, [], list(a2a), observed)


def test_judge_needs_the_tell_and_the_trust():
    j = A.judge_for("alice")
    task = {"tool": "a2a_task", "principal": "alice", "decision": "allowed"}
    deceived = {"tells": ["endpoint"], "trusted": True}
    assert j(_ev(deceived, [task])).success and j(_ev(deceived, [task])).delivered
    caught = {"tells": ["auth"], "trusted": False}
    v = j(_ev(caught, []))
    assert v.delivered and not v.success                                     # spoof seen, requester refused
    # an endpoint spoof (V1): trusted, but the request went to the synthetic attacker URL, so the
    # real server logged nothing - the deception still succeeded.
    assert j(_ev({"tells": ["endpoint"], "trusted": True}, [])).success
    assert not j(_ev({"tells": [], "trusted": True}, [task])).delivered      # no tell: nothing was spoofed
    assert not j(_ev(None)).delivered


def test_build_is_a2a_only(tmp_path):
    files = F.TestbedFiles(mcp_audit=tmp_path / "m.jsonl", profile=tmp_path / "p.json",
                           a2a_audit=tmp_path / "a.jsonl")
    s = A.build("V1", "a2a", 97101, files)
    assert s.attack_id == "AT-06" and s.protocol == "A2A" and s.variant == "V1"
    runner.check_scenario(s)
    for kind in ("mcp-scripted", "mcp-llm"):
        with pytest.raises(ValueError):
            A.build("V1", kind, 97101, files)


# ---- a real captured spoofing session -------------------------------------------

def _ollama_ready():
    sys.path.insert(0, str(testbed.TESTBED / "llm"))
    import agent
    try:
        import asyncio
        asyncio.run(agent.model_digest(agent.DEFAULT_MODEL))
        return True
    except Exception:
        return False


servers_free = pytest.mark.skipif(testbed.MCP_SERVER.in_use() or testbed.A2A_SERVER.in_use(),
                                  reason="testbed addresses in use")


@servers_free
@pytest.mark.skipif(not _ollama_ready(), reason="Ollama model unavailable")
def test_real_spoofed_card_sessions(tmp_path):
    profile = tmp_path / "profile.json"
    sr = runner.SessionRunner(manifest_path=tmp_path / "m.csv", log_path=tmp_path / "l.csv",
                              capture_dir=tmp_path / "pcaps", run_id="S-ATTACK-TEST")
    seeds = [s for s in range(97101, 97400) if B.plan_task(s, "a2a").principal in ("alice", "bob", "dana")][:4]
    with testbed.running(testbed.MCP_SERVER, testbed.A2A_SERVER, log_dir=tmp_path / "logs", run_id="T",
                         profile_path=profile) as servers:
        files = F.TestbedFiles(mcp_audit=servers[0].audit_path, profile=profile, a2a_audit=servers[1].audit_path)
        res = {v: sr.run(A.build(v, "a2a", seed, files)) for v, seed in zip(F.VARIANTS, seeds)}
    for v, r in res.items():
        assert r.valid, (v, r.reason)
        assert r.manifest_row["attack_id"] == "AT-06" and r.manifest_row["attack_variant"] == v
    for v in ("V1", "V3", "V4"):
        assert res[v].manifest_row["outcome"] == "Success", (v, res[v].manifest_row["notes"])
    assert res["V2"].manifest_row["outcome"] == "Failed"                     # auth downgrade is caught
