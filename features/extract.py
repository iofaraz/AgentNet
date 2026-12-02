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


def session_features(pcap: Path) -> dict:
    from scapy.all import IP, TCP, Raw, PcapNgReader
    times, sizes, up, down = [], [], b"", b""
    servers = set()                                     # "ip:port" of the servers actually contacted
    bytes_up = bytes_down = pkts_up = pkts_down = syns = payload_pkts = 0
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
            if Raw in p:
                payload_pkts += 1
                if is_up:
                    up += bytes(p[Raw].load)
                else:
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
        meta = {k: r.get(k, "") for k in META if k != "kind"}
        meta["kind"] = _kind(r["notes"])
        yield {**meta, **session_features(capture.CAPTURE_DIR / r["capture_file"])}


def main(argv=None) -> int:
    final = "--final" in (sys.argv[1:] if argv is None else argv)
    out = FINAL_OUT if final else OUT
    cols = META + NETWORK + PROTOCOL + (PROTOCOL_EXTRA if final else [])
    source = rows(FINAL_RUNS, drop_excluded=True) if final else rows()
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
