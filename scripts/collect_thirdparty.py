"""Normal traffic from a third-party MCP server (proposal: "benign traffic also comes from third-party
MCP servers"; E5 "unseen servers").

The server is the MCP project's own reference server, @modelcontextprotocol/server-everything
(Streamable HTTP transport), not written by us. It listens on the lab's MCP address and port, and our
usual MCP client stack makes the calls with the same users, source addresses, handshake modes and
think-time as the lab's scripted apps, so the server software is the only thing that changes.

Only harmless tools are called (allow-list below). get-env (prints environment variables) and
get-header-params (echoes request headers) are never called.

    python scripts/collect_thirdparty.py --sessions 100 --server-cmd "node <path>/dist/index.js streamableHttp"

Outputs (separate from the frozen releases):
    traffic/pcaps_thirdparty/*.pcapng                      (git-ignored, like all captures)
    dataset/processed/thirdparty/sessions.csv, features.csv
    experiments/thirdparty/report.md, results.json         (software-trained detectors scored, no retraining)
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import os
import random
import shlex
import socket
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "features"))
sys.path.insert(0, str(REPO / "software_testbed"))
import benign_scenarios as bs  # noqa: E402
import capture  # noqa: E402
import extract  # noqa: E402
import addresses  # noqa: E402

CAPTURE_DIR = REPO / "traffic" / "pcaps_thirdparty"
DATA = REPO / "dataset" / "processed" / "thirdparty"
OUT = REPO / "experiments" / "thirdparty"
DEFAULT_CMD = "npx -y @modelcontextprotocol/server-everything@2.5.0 streamableHttp"
SERVER = "@modelcontextprotocol/server-everything 2.5.0 (Streamable HTTP)"
URL = f"http://{addresses.MCP_HOST}:{addresses.MCP_PORT}/mcp"
CITIES = ["New York", "Chicago", "Los Angeles"]
WORDS = ["status", "hello", "sensor check", "daily report", "ping", "lab notes", "calibration"]


def _tool_call(rng: random.Random) -> tuple[str, dict]:
    kind = rng.choice(["echo", "get-sum", "get-tiny-image", "get-annotated-message",
                       "get-structured-content", "get-resource-links", "trigger-long-running-operation"])
    if kind == "echo":
        return kind, {"message": " ".join(rng.sample(WORDS, rng.randint(1, 4)))}
    if kind == "get-sum":
        return kind, {"a": rng.randint(0, 500), "b": rng.randint(0, 500)}
    if kind == "get-annotated-message":
        return kind, {"messageType": rng.choice(["error", "success", "debug"]), "includeImage": rng.random() < 0.3}
    if kind == "get-structured-content":
        return kind, {"location": rng.choice(CITIES)}
    if kind == "get-resource-links":
        return kind, {"count": rng.randint(1, 5)}
    if kind == "trigger-long-running-operation":
        return kind, {"duration": rng.randint(1, 3), "steps": rng.randint(2, 4)}
    return kind, {}


def plan(seed: int) -> dict:
    rng = random.Random(seed)
    principal = bs._weighted(rng, bs.PRINCIPAL_WEIGHTS)
    timing = rng.choice(["interactive", "automation"])
    steps = [(*_tool_call(rng), bs._delay(rng, timing)) for _ in range(rng.randint(1, 8))]
    return {"seed": seed, "principal": principal, "mode": bs._weighted(rng, bs.MCP_MODE_WEIGHTS),
            "timing": timing, "list_tools_first": rng.random() < 0.7, "steps": steps}


async def run_session(p: dict) -> int:
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client
    mc = bs._mcp_client()
    errors = 0
    async with mc.connect(p["principal"], URL) as http:
        async with Client(streamable_http_client(URL, http_client=http), mode=p["mode"]) as client:
            if p["list_tools_first"]:
                await client.list_tools()
            for tool, args, delay in p["steps"]:
                await asyncio.sleep(delay)
                r = await client.call_tool(tool, args)
                errors += bool(r.is_error)
    return errors


def wait_port(host: str, port: int, timeout: float = 60) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection((host, port), timeout=1):
                return
        except OSError:
            time.sleep(0.5)
    raise SystemExit(f"third-party server did not start on {host}:{port}")


def start_server(cmd: str) -> subprocess.Popen:
    # Minimal environment: the server never sees this computer's other variables.
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "SystemRoot", "APPDATA", "TEMP", "TMP") if k in os.environ}
    env.update({"HOST": addresses.MCP_HOST, "PORT": str(addresses.MCP_PORT)})
    proc = subprocess.Popen(shlex.split(cmd, posix=False), env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, shell=(os.name == "nt"))
    wait_port(addresses.MCP_HOST, addresses.MCP_PORT)
    return proc


def collect(n: int, cmd: str, seed0: int) -> list[dict]:
    CAPTURE_DIR.mkdir(parents=True, exist_ok=True)
    DATA.mkdir(parents=True, exist_ok=True)
    proc = start_server(cmd)
    rows = []
    try:
        for i in range(1, n + 1):
            p = plan(seed0 + i)
            sid, fname = f"MCP-S-TP{i:04d}", f"mcp_benign_software_{i:04d}.pcapng"
            if (CAPTURE_DIR / fname).exists():
                raise SystemExit(f"{fname} already exists; never overwrite captures")
            cap = capture.Capture(fname, bpf=f"tcp port {addresses.MCP_PORT}", capture_dir=CAPTURE_DIR)
            cap.start()
            t0 = time.time()
            err = ""
            try:
                errors = asyncio.run(run_session(p))
            except Exception as e:  # noqa: BLE001 - recorded, session excluded
                errors, err = -1, f"{type(e).__name__}: {e}"[:200]
            res = cap.stop()
            rows.append({"session_id": sid, "capture_file": fname, "seed": p["seed"],
                         "principal": p["principal"] or "anonymous", "mode": p["mode"], "timing": p["timing"],
                         "tool_calls": len(p["steps"]), "tool_errors": errors, "valid": int(errors >= 0 and res.ok),
                         "packets": res.packets_captured, "dropped": res.packets_dropped, "sha256": res.sha256,
                         "duration_s": round(time.time() - t0, 3), "server": SERVER, "label": "Benign",
                         "attack_id": "AT-00", "note": err})
            print(f"  {sid}: {len(p['steps'])} calls, {res.packets_captured} packets, valid={rows[-1]['valid']}", flush=True)
    finally:
        proc.terminate()
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True) if os.name == "nt" else None
    with open(DATA / "sessions.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    return rows


def features(rows: list[dict]) -> list[dict]:
    out = []
    for r in rows:
        if not r["valid"]:
            continue
        f = extract.session_features(CAPTURE_DIR / r["capture_file"])
        out.append({"session_id": r["session_id"], "label": "Benign", **f})
    with open(DATA / "features.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(out[0]))
        w.writeheader()
        w.writerows(out)
    return out


def evaluate() -> dict:
    import joblib
    import pandas as pd
    tp = pd.read_csv(DATA / "features.csv")
    lab = json.loads((REPO / "experiments" / "models" / "models.json").read_text(encoding="utf-8"))
    res = {"server": SERVER, "sessions": int(len(tp)), "models": {}}
    for name in ("rf_network", "xgb_network", "rf_structural", "xgb_structural"):
        art = joblib.load(REPO / "experiments" / "models" / f"{name}.joblib")
        missing = [c for c in art["features"] if c not in tp.columns]
        if missing:
            raise SystemExit(f"{name}: features missing from third-party table: {missing[:5]}")
        score = art["model"].predict_proba(tp[art["features"]].fillna(0))[:, 1]
        flagged = int((score > 0.5).sum())
        info = lab.get(name, {}) if isinstance(lab, dict) else {}
        res["models"][name] = {"false_alarms": flagged, "false_alarm_rate": flagged / len(tp),
                               "lab_test_false_alarm_rate": info.get("test_scores", {}).get("false_positive_rate"),
                               "mean_attack_score": float(score.mean())}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "results.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    L = ["# Third-party MCP server: normal traffic", "",
         f"Server: **{SERVER}**, the MCP project's reference server (not written by us). "
         f"{res['sessions']} valid normal sessions, made with the lab's own client, users and timing. "
         "The four software-trained detectors from `experiments/models/` were applied without retraining, "
         "so every alarm is a false alarm.", "",
         "| Detector | False alarms | Rate | Rate on the lab's own normal test traffic |", "|---|---|---|---|"]
    for k, v in res["models"].items():
        lab_rate = v["lab_test_false_alarm_rate"]
        L.append(f"| {k} | {v['false_alarms']}/{res['sessions']} | {v['false_alarm_rate']:.0%} | "
                 f"{'-' if lab_rate is None else f'{lab_rate:.1%}'} |")
    (OUT / "report.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sessions", type=int, default=100)
    ap.add_argument("--server-cmd", default=DEFAULT_CMD)
    ap.add_argument("--seed", type=int, default=7_000_000)
    ap.add_argument("--evaluate-only", action="store_true")
    a = ap.parse_args(argv)
    if not a.evaluate_only:
        rows = collect(a.sessions, a.server_cmd, a.seed)
        print(f"valid {sum(r['valid'] for r in rows)}/{len(rows)}")
        features(rows)
    res = evaluate()
    for k, v in res["models"].items():
        print(f"  {k}: {v['false_alarms']}/{res['sessions']} false alarms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
