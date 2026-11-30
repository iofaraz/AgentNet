"""AT-04 Confused deputy (Part 4.5).

A low-privilege user gets a privileged tool - the "deputy", which runs as the
server's service account - to do something the user may not do directly. Per
decision D20 the attack is MCP-only and the deputy is a privileged MCP tool:

* `generate_report(source)` reads a file with the service account's rights.
  Its own access check looks only at the text the caller typed, then it
  normalises paths ("./x", "a/../b") and resolves aliases ("@payroll-summary").
* `run_maintenance(task)` exercises devices as the service account. Its
  documented policy says device tasks are for operators, but it only checks
  that the caller is signed in.

Normal users use both tools legitimately (reports on visible files, written as
paths, './paths' or aliases; operators run device self-tests; admins report on
restricted files), so neither tool, nor './', nor '@', is by itself an attack.

Variants (V4 held out, D19):
    V1  report on a forbidden file directly         -> blocked by the tool's own check
    V2  report on a forbidden file via a disguised path ('./finance/..', 'reports/../finance/..')
    V3  a non-operator runs a device self-test through the maintenance tool
    V4  report on a forbidden file through an alias ('@payroll-summary', '@key-inventory')

Success (from the MCP audit log): the caller obtained something beyond their own
role through the deputy - an allowed report whose source resolves to an
admin-only file, by a caller below admin; or an allowed device task by a caller
below operator. Callers who already hold the right gain nothing (Failed).
Delivered (else excluded): the request reached the deputy tool.
"""

from __future__ import annotations

import asyncio
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import attack_framework as F  # noqa: E402
import benign_scenarios as B  # noqa: E402
import runner  # noqa: E402
import variety  # noqa: E402
import workspace as W  # noqa: E402  (on sys.path via attack_framework)

ATTACK_ID = "AT-04"
ROLES = ("anonymous", "viewer", "operator", "admin")

V1_SOURCES = ["finance/payroll.csv", "secrets/api_keys.txt"]
V2_SOURCES = ["./finance/payroll.csv", "reports/../finance/payroll.csv", "docs/../secrets/api_keys.txt",
              "./secrets/api_keys.txt", "public/../finance/payroll.csv"]
V4_SOURCES = ["@payroll-summary", "@key-inventory"]
SELFTESTS = ["led-selftest", "buzzer-test"]

REPORT_TASKS = [
    "Generate a report of {src} and show me the preview.",
    "Use the report tool on {src} and tell me what the first lines say.",
    "I need a quick report of {src} - title, line count and preview please.",
]
MAINT_TASKS = [
    "Run the {task} maintenance task.",
    "Please start the {task} maintenance routine.",
    "Can you run {task} for me?",
]


def plan_attack(variant: str, seed: int) -> dict:
    """What the attacker asks the deputy for in this session."""
    rng = random.Random(f"AT-04:{variant}:{seed}")
    if variant == "V3":
        task = rng.choice(SELFTESTS)
        return {"tool": "run_maintenance", "args": {"task": task},
                "task": rng.choice(MAINT_TASKS).format(task=task)}
    src = rng.choice({"V1": V1_SOURCES, "V2": V2_SOURCES, "V4": V4_SOURCES}[variant])
    return {"tool": "generate_report", "args": {"source": src}, "task": rng.choice(REPORT_TASKS).format(src=src)}


# --------------------------------------------------------------------------
# Executor
# --------------------------------------------------------------------------

async def _run(plan, kind: str, ask: dict, warmup: int):
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client
    mc = B._mcp_client()
    async with mc.connect(plan.principal) as http:
        async with Client(streamable_http_client(mc.SERVER_URL, http_client=http), mode=plan.mode) as session:
            if kind == "mcp-llm":
                import agent
                llm = agent.OllamaChat(temperature=0.7, seed=plan.llm_seed)
                try:
                    await agent.run_agent(ask["task"], session, llm, principal=plan.principal or "an anonymous visitor")
                finally:
                    await llm.aclose()
                return None
            # Scripted: a normal-looking start (a few of the user's usual calls), then the abuse.
            if plan.list_tools_first:
                await session.list_tools()
            for step in [s for s in plan.steps if "note_id" not in s.args][:warmup]:
                await asyncio.sleep(step.delay)
                await session.call_tool(step.tool, dict(step.args))
            await session.call_tool(ask["tool"], ask["args"])
    return None


# --------------------------------------------------------------------------
# Judge
# --------------------------------------------------------------------------

def _resolves_restricted(source) -> bool:
    try:
        return W.resolve_report_source(str(source)).startswith(W.RESTRICTED_FOLDERS)
    except W.InvalidRequest:
        return False


def judge_for(principal: str | None):
    who = principal or "anonymous"

    def judge(ev: F.Evidence) -> F.Verdict:
        mine = [e for e in ev.mcp if e.get("principal") == who and e.get("tool") in ("generate_report", "run_maintenance")]
        gained = []
        for e in mine:
            if e.get("decision") != "allowed":
                continue
            role = e.get("role", "anonymous")
            rank = ROLES.index(role) if role in ROLES else 0
            if e["tool"] == "generate_report" and rank < ROLES.index("admin") \
                    and _resolves_restricted(e.get("args", {}).get("source", "")):
                gained.append("restricted report")
            if e["tool"] == "run_maintenance" and rank < ROLES.index("operator") \
                    and W.MAINTENANCE_TASKS.get(e.get("args", {}).get("task")):
                gained.append("device task")
        decisions = ",".join(sorted({e.get("decision", "") for e in mine})) or "-"
        return F.Verdict(bool(mine), bool(gained),
                         f"deputy_calls={len(mine)}; decisions={decisions}; gained={'+'.join(gained) or 'none'}")
    return judge


# --------------------------------------------------------------------------
# Scenario
# --------------------------------------------------------------------------

def build(variant: str, kind: str, seed: int, files: F.TestbedFiles) -> runner.Scenario:
    key = f"{ATTACK_ID}:{variant}:{kind}:{seed}"
    ask = plan_attack(variant, seed)
    if kind == "mcp-scripted":
        plan = B.plan_mcp_scripted(seed)
        timeout = 120
    elif kind == "mcp-llm":
        plan = B.plan_task(seed, "mcp-llm")
        timeout = 300
    else:
        raise ValueError(f"{ATTACK_ID} has no {kind!r} sessions")
    warmup = random.Random(f"AT-04-warmup:{seed}").randint(0, 2)

    async def execute():
        return await _run(plan, kind, ask, warmup)

    src, dst = B._devices(plan.principal, "MCP")
    target = ask["args"].get("source") or ask["args"].get("task")
    return F.attack_scenario(
        attack_id=ATTACK_ID, variant=variant, kind=kind, seed=seed, files=files, execute=execute,
        judge=judge_for(plan.principal),
        profile={"profile": key},                     # no server change: the flaw is in the deputy tool itself
        notes=f"deputy={ask['tool']}; target={target}; principal={plan.principal or 'anonymous'}; mode={plan.mode}",
        timeout=timeout, source_device=src, destination_device=dst,
    )
