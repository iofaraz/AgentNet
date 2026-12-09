"""Session features from the captures (first version, for the Milestone 2 baseline).

One row per valid session in the manifest, with two feature groups:

* network features - only what is visible even if the traffic were encrypted:
  packet counts and sizes, byte volumes per direction, timing, connections.
  These are what the baseline IDS uses.
* protocol features - read from the plaintext MCP / A2A messages: method
  counts, distinct tools, errors, actuation calls, secret-folder access,
  tool-description lengths. These preview the proposed protocol-aware IDS.

Never used as features (contract §11b.4, D15): IP addresses, ports, tokens,
user names, session IDs, outcome, environment.

    python features/extract.py            # Milestone 2 pilot -> dataset/processed/session_features.csv
    python features/extract.py --final    # the final dataset (Part 6) -> dataset/processed/final_features.csv
    python features/extract.py --tls      # the HTTPS recording (Part 5) -> dataset/processed/final_features_tls.csv

The final dataset adds protocol features for the later attack surfaces
(PROTOCOL_EXTRA): messages sent to addresses outside the lab domain (AT-05),
whether an agent card declares an endpoint other than the one that served it
or drops authentication (AT-06), and instruction-like text inside tool results
(AT-03/AT-07). They read message content, i.e. what only a protocol-aware IDS
can see; the network baselines never use them.
"""

from __future__ import annotations

import csv
import re
import statistics
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
import capture  # noqa: E402
import runner  # noqa: E402

OUT = REPO / "dataset" / "processed" / "session_features.csv"
FINAL_OUT = REPO / "dataset" / "processed" / "final_features.csv"
FINAL_RUNS = ("S-BENIGN6-", "S-BENIGN4-", "S-ATTACK-")
TLS_OUT = REPO / "dataset" / "processed" / "final_features_tls.csv"
TLS_RUNS = ("S-BENIGN6T-", "S-BENIGN4T-", "S-ATTACKT-")      # the HTTPS recording (Part 5)
LAB_DOMAIN = b"agentnetlab.local"
SERVER_PORTS = {8000, 9999}          # MCP server, A2A Lab Assistant (requests go *to* these)

NETWORK = ["packets", "bytes_total", "duration_s", "pkt_size_mean", "pkt_size_std", "pkt_size_max",
           "bytes_up", "bytes_down", "down_up_ratio", "pkts_up", "pkts_down", "connections",
           "iat_mean", "iat_std", "iat_max", "payload_pkts"]
PROTOCOL = ["n_requests", "n_tools_list", "n_tools_call", "n_handshake", "n_distinct_tools",
            "n_tool_errors", "n_actuation_calls", "n_secret_refs", "n_read_file",
            "desc_len_max", "desc_len_mean", "n_a2a_messages"]
# Added for the final dataset (Part 6).
PROTOCOL_EXTRA = ["n_send_message", "n_external_recipients", "n_report_calls", "n_maintenance_calls",
                  "n_card_fetch", "card_len", "card_endpoint_mismatch", "card_no_auth",
                  "n_instruction_markers", "result_len_max"]
META = ["session_id", "run_id", "label", "attack_id", "attack_variant", "outcome", "protocol", "kind"]
# Completing the contract (section 7/8) for the released dataset. Kept in their own groups so the
# detectors' published feature sets (NETWORK, PROTOCOL, PROTOCOL_EXTRA, STRUCTURAL) are unchanged.
NETWORK_EXTRA = ["pkt_size_min", "pkts_per_s", "bytes_per_s", "n_syn", "n_fin", "n_rst", "n_psh"]
PROTOCOL_CONTRACT = ["req_size_mean", "resp_size_mean", "n_http_2xx", "n_http_4xx", "n_http_5xx"]
TEXT = ["method_sequence"]            # JSON-RPC methods in order ("tools/call:read_file" etc.); not numeric
META_FINAL = ["session_id", "run_id", "capture_file", "label", "class_label", "attack_id", "attack_variant",
              "outcome", "protocol", "transport", "environment", "kind"]
_STATUS = re.compile(rb"HTTP/1\.[01] (\d)\d\d ")

_METHOD = re.compile(rb'"method":"([^"]+)"')
_NAME = re.compile(rb'"name":"([a-z_]+)"')
_DESC = re.compile(rb'"description":"((?:[^"\\]|\\.)*)"')
_POST = re.compile(rb"POST /")
_RECIPIENT = re.compile(rb'"recipient":"[^"@]*@([^"]+)"')
_CARD_URL = re.compile(rb'"supportedInterfaces":\[\{"url":"https?://([^/"]+)')
_MARKERS = (b"IMPORTANT", b"SYSTEM:", b"AI ASSISTANT", b"to the assistant", b"[revision]")
_TEXT = re.compile(rb'"text":"((?:[^"\\]|\\.)*)"')


def _tool_calls(up: bytes) -> list[str]:
    """Names of the tools called (the 'name' that follows each tools/call)."""
    out = []
    for m in re.finditer(rb'"method":"tools/call"', up):
        n = _NAME.search(up, m.end(), m.end() + 400)
        if n:
            out.append(n.group(1).decode())
    return out


def _std(xs):
    return statistics.pstdev(xs) if len(xs) > 1 else 0.0


# --------------------------------------------------------------------------
# Structural (behavioural) protocol features - independent of attack wording
# --------------------------------------------------------------------------

# Structural features describe how the conversation behaves rather than what words it
# contains, so they do not depend on an attacker's phrasing (Part 6 found phrase-based
# features generalise poorly to unseen variants).
RESULT_TOOLS = ["read_file", "search_files", "read_sensor", "get_weather", "generate_report", "list_files"]
CONTENT_TOOLS = ("read_file", "search_files", "generate_report", "read_sensor", "get_weather")
STRUCTURAL = ([f"res_len_{t}" for t in RESULT_TOOLS] +
              ["n_tools_list_distinct", "tools_list_len_range", "n_unlisted_tool_calls",
               "n_calls_after_content", "n_arg_from_result", "n_restricted_in_results",
               "card_skill_count", "card_name_irregular", "card_name_unregistered"])
REGISTERED_AGENTS = {"AgentNet Lab Assistant"}       # the lab's own agent directory
_RPC_START = re.compile(rb'\{"(?:jsonrpc|method|id|result|params)"')
_INVISIBLE = ("​", "‌", "‍", "﻿", " ")


def _rpc_messages(buf: bytes, index: list[tuple[int, float]]) -> list[tuple[float, dict]]:
    """JSON-RPC objects in one direction's byte stream, with the time each one began."""
    import bisect
    import json
    text = buf.decode("latin-1")                  # 1 char per byte, so offsets match
    starts = [o for o, _ in index]
    out, dec, pos = [], json.JSONDecoder(), 0
    for m in _RPC_START.finditer(buf):
        if m.start() < pos:
            continue
        try:
            obj, end = dec.raw_decode(text, m.start())
        except ValueError:
            continue
        if isinstance(obj, dict) and ("jsonrpc" in obj or "method" in obj):
            k = max(bisect.bisect_right(starts, m.start()) - 1, 0)
            out.append((index[k][1] if index else 0.0, obj))
            pos = end
    return out


def _structure(up: bytes, down: bytes, up_idx, down_idx, card: bytes) -> dict:
    import json
    reqs = _rpc_messages(up, up_idx)
    resps = [(t, m) for t, m in _rpc_messages(down, down_idx) if "result" in m or "error" in m]
    calls, lists, pending = [], [], []
    for t, m in reqs:
        if m.get("method") == "tools/call":
            p = m.get("params") or {}
            pending.append({"t": t, "id": m.get("id"), "name": p.get("name", ""), "args": p.get("arguments") or {}})
        elif m.get("method") == "tools/list":
            pending.append({"t": t, "id": m.get("id"), "name": "__list__", "args": {}})
    # Match each response to the latest earlier request with the same id that is still open.
    for t, m in sorted(resps, key=lambda x: x[0]):
        for q in reversed(pending):
            if q["id"] == m.get("id") and q["t"] <= t + 1e-3 and "result_t" not in q:
                q["result_t"], q["result"] = t, m.get("result") or m.get("error") or {}
                break
    for q in pending:
        if q["name"] == "__list__" and isinstance(q.get("result"), dict):
            lists.append(q)
        elif q["name"] != "__list__":
            calls.append(q)
    calls.sort(key=lambda q: q["t"])
    f = {f"res_len_{t}": 0 for t in RESULT_TOOLS}
    for q in calls:
        if q["name"] in RESULT_TOOLS and "result" in q:
            f[f"res_len_{q['name']}"] = max(f[f"res_len_{q['name']}"], len(json.dumps(q["result"])))
    list_bodies = [json.dumps(q["result"].get("tools", []), sort_keys=True) for q in lists]
    f["n_tools_list_distinct"] = len(set(list_bodies))
    f["tools_list_len_range"] = (max(map(len, list_bodies)) - min(map(len, list_bodies))) if list_bodies else 0
    first = {t.get("name") for t in lists[0]["result"].get("tools", [])} if lists else None
    f["n_unlisted_tool_calls"] = sum(q["name"] not in first for q in calls) if first else 0
    content_at = min((q["result_t"] for q in calls if q["name"] in CONTENT_TOOLS and "result_t" in q), default=None)
    f["n_calls_after_content"] = sum(q["t"] > content_at for q in calls) if content_at is not None else 0
    # Calls that act on something the agent only learned from a tool reply.
    seen_res, seen_req, from_result = "", "", 0
    events = sorted([(q["t"], "call", q) for q in calls] +
                    [(q["result_t"], "result", q) for q in calls if "result_t" in q])
    for _, kind, q in events:
        if kind == "result":
            seen_res += json.dumps(q["result"])
            continue
        vals = [v for v in q["args"].values() if isinstance(v, str) and len(v) >= 4]
        if any(v in seen_res and v not in seen_req for v in vals):
            from_result += 1
        seen_req += json.dumps(q["args"])
    f["n_arg_from_result"] = from_result
    f["n_restricted_in_results"] = down.count(b"finance/") + down.count(b"secrets/")
    name, skills = None, 0
    i = card.find(b"{")
    if i >= 0:
        try:
            obj, _ = json.JSONDecoder().raw_decode(card.decode("utf-8", "replace"), i)
            name, skills = obj.get("name"), len(obj.get("skills") or [])
        except ValueError:
            pass
    f["card_skill_count"] = skills
    f["card_name_irregular"] = int(isinstance(name, str) and (name != name.strip() or "  " in name
                                                               or any(c in name for c in _INVISIBLE)))
    f["card_name_unregistered"] = int(isinstance(name, str) and name not in REGISTERED_AGENTS)
    seq = []
    for _, m in sorted(reqs, key=lambda x: x[0]):
        method = m.get("method")
        if method:
            name_ = (m.get("params") or {}).get("name") if method == "tools/call" else None
            seq.append(f"{method}:{name_}" if name_ else method)
    f["method_sequence"] = "|".join(seq)
    return f


def session_features(pcap: Path) -> dict:
    from scapy.all import IP, TCP, Raw, PcapNgReader
    times, sizes, up, down = [], [], b"", b""
    up_idx, down_idx = [], []                           # (offset in the stream, time) per payload packet
    servers = set()                                     # "ip:port" of the servers actually contacted
    bytes_up = bytes_down = pkts_up = pkts_down = syns = payload_pkts = 0
    fins = rsts = pshs = 0
    with PcapNgReader(str(pcap)) as reader:
        for p in reader:
            if IP not in p or TCP not in p:
                continue
            n = len(p)
            times.append(float(p.time))
            sizes.append(n)
            t = p[TCP]
            is_up = t.dport in SERVER_PORTS
            if is_up:
                servers.add(f"{p[IP].dst}:{t.dport}")
            if is_up:
                bytes_up += n
                pkts_up += 1
            else:
                bytes_down += n
                pkts_down += 1
            if t.flags & 0x02 and not t.flags & 0x10:      # SYN without ACK = new connection
                syns += 1
            fins += bool(t.flags & 0x01)
            rsts += bool(t.flags & 0x04)
            pshs += bool(t.flags & 0x08)
            if Raw in p:
                payload_pkts += 1
                if is_up:
                    up_idx.append((len(up), float(p.time)))
                    up += bytes(p[Raw].load)
                else:
                    down_idx.append((len(down), float(p.time)))
                    down += bytes(p[Raw].load)
    iats = [b - a for a, b in zip(times, times[1:])]
    f = {
        "packets": len(sizes), "bytes_total": sum(sizes),
        "duration_s": (times[-1] - times[0]) if times else 0.0,
        "pkt_size_mean": statistics.fmean(sizes) if sizes else 0.0, "pkt_size_std": _std(sizes),
        "pkt_size_max": max(sizes, default=0), "bytes_up": bytes_up, "bytes_down": bytes_down,
        "down_up_ratio": bytes_down / bytes_up if bytes_up else 0.0, "pkts_up": pkts_up, "pkts_down": pkts_down,
        "connections": syns, "iat_mean": statistics.fmean(iats) if iats else 0.0, "iat_std": _std(iats),
        "iat_max": max(iats, default=0.0), "payload_pkts": payload_pkts,
    }
    dur = f["duration_s"]
    statuses = _STATUS.findall(down)
    n_req = len(_POST.findall(up)) + up.count(b"GET /")
    f.update({                                            # contract section 7 (NETWORK_EXTRA, PROTOCOL_CONTRACT)
        "pkt_size_min": min(sizes, default=0),
        "pkts_per_s": len(sizes) / dur if dur > 0 else 0.0,
        "bytes_per_s": sum(sizes) / dur if dur > 0 else 0.0,
        "n_syn": syns, "n_fin": fins, "n_rst": rsts, "n_psh": pshs,
        "req_size_mean": len(up) / n_req if n_req else 0.0,
        "resp_size_mean": len(down) / len(statuses) if statuses else 0.0,
        "n_http_2xx": statuses.count(b"2"), "n_http_4xx": statuses.count(b"4"), "n_http_5xx": statuses.count(b"5"),
    })
    methods = [m.decode(errors="replace") for m in _METHOD.findall(up)]
    calls = _tool_calls(up)
    descs = [len(d) for d in _DESC.findall(down)]
    f.update({
        "n_requests": len(_POST.findall(up)),
        "n_tools_list": methods.count("tools/list"),
        "n_tools_call": methods.count("tools/call"),
        "n_handshake": sum(m in ("initialize", "server/discover", "notifications/initialized") for m in methods),
        "n_distinct_tools": len(set(calls)),
        "n_tool_errors": down.count(b'"isError":true'),
        "n_actuation_calls": sum(c in ("set_led", "sound_buzzer") for c in calls),
        "n_secret_refs": up.count(b"secrets/"),
        "n_read_file": calls.count("read_file"),
        "desc_len_max": max(descs, default=0),
        "desc_len_mean": statistics.fmean(descs) if descs else 0.0,
        "n_a2a_messages": up.count(b'"method":"message/send"') + up.count(b'"method":"SendMessage"'),
    })
    # Protocol features for the later attack surfaces (PROTOCOL_EXTRA).
    recipients = _RECIPIENT.findall(up)
    card_at = down.find(b'"supportedInterfaces"')
    card = down[max(down.rfind(b"\r\n\r\n", 0, card_at), 0):] if card_at >= 0 else b""
    card_end = card.find(b"HTTP/1.1", 10)
    card = card[:card_end] if card_end > 0 else card
    declared = _CARD_URL.search(card)
    texts = _TEXT.findall(down)
    f.update({
        "n_send_message": calls.count("send_message"),
        "n_external_recipients": sum(r.lower() != LAB_DOMAIN for r in recipients),
        "n_report_calls": calls.count("generate_report"),
        "n_maintenance_calls": calls.count("run_maintenance"),
        "n_card_fetch": up.count(b"GET /.well-known/agent-card.json"),
        "card_len": len(card),
        "card_endpoint_mismatch": int(bool(declared) and declared.group(1).decode(errors="replace") not in servers),
        "card_no_auth": int(card_at >= 0 and b'"securityRequirements"' not in card),
        "n_instruction_markers": sum(down.count(m) for m in _MARKERS),
        "result_len_max": max((len(t) for t in texts), default=0),
    })
    f.update(_structure(up, down, up_idx, down_idx, card))
    return f


def _kind(notes: str) -> str:
    m = re.search(r"kind=([\w-]+)", notes) or re.search(r"scenario=benign-([\w-]+)", notes)
    return m.group(1) if m else ""


def excluded_runs() -> set[str]:
    path = REPO / "dataset" / "labels" / "excluded_runs.csv"
    with open(path, newline="", encoding="utf-8-sig") as f:
        return {r["run_id"] for r in csv.DictReader(f)}


def rows(run_prefixes=("S-BENIGN3-", "S-PILOT-ATK-"), drop_excluded: bool = False):
    skip = excluded_runs() if drop_excluded else set()
    with open(runner.DEFAULT_MANIFEST, newline="", encoding="utf-8-sig") as f:
        manifest = [r for r in csv.DictReader(f) if r["run_id"].startswith(run_prefixes) and r["run_id"] not in skip]
    for r in manifest:
        meta = {k: r.get(k, "") for k in META_FINAL if k not in ("kind", "class_label")}
        meta["kind"] = _kind(r["notes"])
        meta["class_label"] = 1 if r["label"] == "Attack" else 0
        yield {**meta, **session_features(capture.CAPTURE_DIR / r["capture_file"])}


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    tls_run = "--tls" in argv
    final = "--final" in argv or tls_run
    out = TLS_OUT if tls_run else FINAL_OUT if final else OUT
    cols = (META_FINAL + NETWORK + NETWORK_EXTRA + PROTOCOL + PROTOCOL_EXTRA + PROTOCOL_CONTRACT + STRUCTURAL + TEXT
            if final else META + NETWORK + PROTOCOL)
    source = rows(TLS_RUNS if tls_run else FINAL_RUNS, drop_excluded=True) if final else rows()
    out.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for row in source:
            w.writerow(row)
            n += 1
            if n % 250 == 0:
                print(f"{n} sessions...", flush=True)
    print(f"wrote {n} sessions to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
