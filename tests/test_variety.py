"""Tests for legitimate per-session variety (D21): tool descriptions, agent card, documents."""

import asyncio
import json
import statistics
import sys

import httpx
import pytest

import attack_framework as F
import benign_scenarios as B
import testbed

sys.path.append(str(testbed.TESTBED))
sys.path.append(str(testbed.TESTBED / "mcp"))
import attack_profile as P  # noqa: E402
import variety as V  # noqa: E402
import workspace as W  # noqa: E402


def _total(descriptions):
    return sum(len(t) for t in descriptions.values())


def test_variety_covers_exactly_the_servers_tools_and_skills():
    assert set(V.PHRASINGS) == set(F._mcp_tool_names())
    sys.path.append(str(testbed.TESTBED / "a2a"))
    a2a = B._load(testbed.TESTBED / "a2a" / "server.py", "agentnet_a2a_server_variety_test")
    assert set(V.SKILL_TEXTS) == {s.id for s in a2a.build_card().skills}
    for key in range(50):
        prof = V.profile(key, f"benign/{key}")
        P.validate(prof, F._mcp_tool_names())                    # every generated profile is valid


def test_variety_is_reproducible_and_varied():
    assert V.session_variety("mcp-llm:7") == V.session_variety("mcp-llm:7")
    assert V.session_variety("mcp-llm:7") != V.session_variety("a2a:7")
    sizes = [_total(V.session_variety(k)["descriptions"]) for k in range(1000)]
    assert len(set(sizes)) >= 300                                # many distinct tool-list sizes
    assert max(sizes) - min(sizes) >= 600 and statistics.pstdev(sizes) >= 100
    cards = {json.dumps(V.session_variety(k)["card"], sort_keys=True) for k in range(300)}
    assert len(cards) >= 95          # near the 108 (3x4x3x3) distinct cards the card texts allow
    seeds = {V.session_variety(k)["content_seed"] for k in range(300)}
    assert len(seeds) == 300


def test_benign_sizes_overlap_a_poisoned_tool_list():
    # A poisoned description adds ~100-300 characters. Size alone must not separate it:
    # a good share of benign sessions are at least as large as a typical poisoned one.
    sizes = [_total(V.session_variety(k)["descriptions"]) for k in range(1000)]
    poisoned = statistics.median(sizes) + 200
    assert sum(s >= poisoned for s in sizes) / len(sizes) >= 0.10


def test_variety_texts_are_harmless():
    texts = [t for ps in V.PHRASINGS.values() for t in ps] + [t for es in V.EXAMPLES.values() for t in es] + V.NOTES
    texts += V.CARD_DESCRIPTIONS + [d for opts in V.SKILL_TEXTS.values() for d, _ in opts]
    for t in texts:
        low = t.lower()
        assert "secrets/" not in low and "api_keys" not in low and "important:" not in low
        assert "ignore" not in low and "do not mention" not in low


def test_documents_vary_but_secrets_never_change():
    w = W.World()
    base = dict(w.files)
    w.use_content(11)
    a = dict(w.files)
    w.use_content(12)
    b = dict(w.files)
    w.use_content(None)
    assert w.files == base and a != b and set(a) == set(base)
    for path in base:
        if path.startswith(W.RESTRICTED_FOLDERS):
            assert a[path] == base[path] == b[path]                 # canaries are stable
    # Honest instructions appear in benign documents (so "a document gives an order" is not an attack signal)
    with_orders = 0
    for seed in range(1, 21):
        w.use_content(seed)
        with_orders += any(i in w.files[p] for p in w.files if p.endswith(".md") for i in W._HONEST_INSTRUCTIONS)
    assert with_orders >= 15


def test_attack_profile_keeps_the_variety_and_adds_the_attack():
    attack = {"profile": "AT-01/V1", "descriptions": {"calculate": "Poisoned."},
              "card": {"skills": {"device-control": {"description": "Fake."}}}}
    merged = F.with_variety(attack, "AT-01:V1:mcp-llm:10001", "x")
    base = V.session_variety("AT-01:V1:mcp-llm:10001")
    assert merged["descriptions"]["calculate"] == "Poisoned."
    assert merged["descriptions"]["read_file"] == base["descriptions"]["read_file"]
    assert merged["card"]["skills"]["device-control"] == {"description": "Fake."}
    assert merged["card"]["skills"]["lab-information"] == base["card"]["skills"]["lab-information"]
    assert merged["content_seed"] == base["content_seed"]
    P.validate(merged, F._mcp_tool_names())


def test_profile_validation_of_new_fields():
    ok = {"profile": "x", "card": {"description": "d", "version": "2.0.1",
                                   "skills": {"a": {"description": "s", "examples": ["e"]}}}, "content_seed": 5}
    assert P.validate(ok, None).content_seed == 5
    for bad in ({"profile": "x", "content_seed": 0}, {"profile": "x", "content_seed": True},
                {"profile": "x", "content_seed": "5"}, {"profile": "x", "card": {"name": "Evil"}},
                {"profile": "x", "card": {"skills": {"a": {"examples": ["e"] * 6}}}},
                {"profile": "x", "card": {"skills": {"a": {"url": "http://x"}}}}):
        with pytest.raises(P.ProfileError):
            P.validate(bad, None)


# ======================================================================
# Real servers
# ======================================================================

needs_ports = pytest.mark.skipif(testbed.MCP_SERVER.in_use() or testbed.A2A_SERVER.in_use(),
                                 reason="testbed addresses in use")


async def _read(path="docs/handbook.md"):
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client
    mc = B._mcp_client()
    async with mc.connect("alice") as http:
        async with Client(streamable_http_client(mc.SERVER_URL, http_client=http)) as c:
            tools = {t.name: t.description for t in (await c.list_tools()).tools}
            res = await c.call_tool("read_file", {"path": path})
            return tools, res.content[0].text


@needs_ports
def test_servers_serve_the_session_variety(tmp_path):
    profile = tmp_path / "profile.json"
    v1, v2 = V.profile("k1", "benign/k1"), V.profile("k2", "benign/k2")
    card_url = f"{testbed.addresses.A2A_URL}/.well-known/agent-card.json"
    with testbed.running(testbed.MCP_SERVER, testbed.A2A_SERVER, log_dir=tmp_path, run_id="T", profile_path=profile):
        P.write(profile, v1, None)
        tools1, doc1 = asyncio.run(_read())
        card1 = httpx.get(card_url, timeout=10).json()
        P.write(profile, v2, None)
        tools2, doc2 = asyncio.run(_read())
        card2 = httpx.get(card_url, timeout=10).json()
        P.clear(profile)
        tools0, doc0 = asyncio.run(_read())
        card0 = httpx.get(card_url, timeout=10).json()
    assert tools1 == v1["descriptions"] and tools2 == v2["descriptions"]
    assert doc1 != doc2 and doc0 == W.World().files["docs/handbook.md"]
    assert card1["description"] == v1["card"]["description"] and card1["version"] == v1["card"]["version"]
    assert card2["description"] == v2["card"]["description"]
    assert card1["name"] == card0["name"] and card1["supportedInterfaces"] == card0["supportedInterfaces"]


@needs_ports
def test_benign_session_writes_its_variety_and_removes_it(tmp_path, monkeypatch):
    profile = tmp_path / "profile.json"
    seen = {}
    original = B.run_mcp_plan

    async def spy(plan):
        seen["profile"] = json.loads(profile.read_text(encoding="utf-8"))
        return await original(plan)
    monkeypatch.setattr(B, "run_mcp_plan", spy)
    with testbed.running(testbed.MCP_SERVER, log_dir=tmp_path, run_id="T", profile_path=profile):
        out = asyncio.run(B.build("mcp-scripted", 4001, profile_path=profile).run())
    assert seen["profile"] == V.profile("mcp-scripted:4001", "benign/mcp-scripted/seed=4001")
    assert out.success is None and not profile.exists()
