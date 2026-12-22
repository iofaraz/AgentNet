"""Flow-level tables (one row per TCP connection), as promised in the proposal ("session and flow CSVs").

A flow is one TCP connection: the packets sharing (client address, client port, server address,
server port). For each flow we write CICFlowMeter-style statistics in both directions. Addresses
and ports are NOT written (contract D15); only the server role ("mcp" for the MCP server, "a2a" for
the A2A assistant) and the session's labels. Works the same on plaintext and TLS captures.

    python features/flows.py     # -> dataset/processed/flows/flows_{plain,tls}.csv

The released session tables are not changed; this is an additional view of the same captures.
"""

from __future__ import annotations

import csv
import statistics
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PCAPS = REPO / "traffic" / "pcaps"
OUT = REPO / "dataset" / "processed" / "flows"
RELEASES = {"plain": REPO / "dataset/processed/release/agentnet-software-v1",
            "tls": REPO / "dataset/processed/release/agentnet-software-tls-v1"}
ROLE = {8000: "mcp", 9999: "a2a"}
LABELS = ["session_id", "run_id", "label", "attack_id", "attack_variant", "outcome", "protocol", "transport"]
STATS = ["flow_index", "server_role", "duration_s", "pkts_fwd", "pkts_bwd", "bytes_fwd", "bytes_bwd",
         "pkt_len_fwd_mean", "pkt_len_fwd_std", "pkt_len_fwd_max", "pkt_len_bwd_mean", "pkt_len_bwd_std",
         "pkt_len_bwd_max", "payload_bytes_fwd", "payload_bytes_bwd", "iat_mean", "iat_std", "iat_max",
         "n_syn", "n_fin", "n_rst", "n_psh", "n_ack", "start_offset_s"]


def _s(xs):
    return (statistics.fmean(xs), statistics.pstdev(xs), max(xs)) if xs else (0.0, 0.0, 0)


def flows(pcap: Path) -> list[dict]:
    from scapy.all import IP, TCP, Raw, PcapNgReader
    table: dict[tuple, dict] = {}
    t0 = None
    with PcapNgReader(str(pcap)) as reader:
        for p in reader:
            if IP not in p or TCP not in p:
                continue
            t, ip = p[TCP], p[IP]
            fwd = t.dport in ROLE                      # client -> server
            key = (ip.src, t.sport, ip.dst, t.dport) if fwd else (ip.dst, t.dport, ip.src, t.sport)
            if key[3] not in ROLE:
                continue
            ts, n = float(p.time), len(p)
            t0 = ts if t0 is None else min(t0, ts)
            f = table.setdefault(key, {"times": [], "fwd": [], "bwd": [], "pf": 0, "pb": 0,
                                       "syn": 0, "fin": 0, "rst": 0, "psh": 0, "ack": 0})
            f["times"].append(ts)
            (f["fwd"] if fwd else f["bwd"]).append(n)
            if Raw in p:
                f["pf" if fwd else "pb"] += len(p[Raw].load)
            fl = int(t.flags)
            f["syn"] += bool(fl & 0x02); f["fin"] += bool(fl & 0x01); f["rst"] += bool(fl & 0x04)
            f["psh"] += bool(fl & 0x08); f["ack"] += bool(fl & 0x10)
    rows = []
    for i, (key, f) in enumerate(sorted(table.items(), key=lambda kv: min(kv[1]["times"]))):
        times = sorted(f["times"])
        iats = [b - a for a, b in zip(times, times[1:])]
        fm, fs, fx = _s(f["fwd"])
        bm, bs, bx = _s(f["bwd"])
        im, is_, ix = _s(iats)
        rows.append({"flow_index": i, "server_role": ROLE[key[3]], "duration_s": times[-1] - times[0],
                     "pkts_fwd": len(f["fwd"]), "pkts_bwd": len(f["bwd"]),
                     "bytes_fwd": sum(f["fwd"]), "bytes_bwd": sum(f["bwd"]),
                     "pkt_len_fwd_mean": fm, "pkt_len_fwd_std": fs, "pkt_len_fwd_max": fx,
                     "pkt_len_bwd_mean": bm, "pkt_len_bwd_std": bs, "pkt_len_bwd_max": bx,
                     "payload_bytes_fwd": f["pf"], "payload_bytes_bwd": f["pb"],
                     "iat_mean": im, "iat_std": is_, "iat_max": ix,
                     "n_syn": f["syn"], "n_fin": f["fin"], "n_rst": f["rst"], "n_psh": f["psh"], "n_ack": f["ack"],
                     "start_offset_s": times[0] - t0})
    return rows


def build(name: str) -> Path:
    rel = RELEASES[name]
    with open(rel / "sessions.csv", newline="", encoding="utf-8") as fh:
        sessions = list(csv.DictReader(fh))
    files = [PCAPS / s["capture_file"] for s in sessions]
    missing = [f.name for f in files if not f.exists()]
    if missing:
        raise SystemExit(f"{len(missing)} captures missing for {name}, e.g. {missing[:3]}")
    with ProcessPoolExecutor() as pool:
        per_session = list(pool.map(flows, files, chunksize=32))
    OUT.mkdir(parents=True, exist_ok=True)
    out = OUT / f"flows_{name}.csv"
    n = 0
    with open(out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=LABELS + STATS)
        w.writeheader()
        for s, rows in zip(sessions, per_session):
            for r in rows:
                w.writerow({**{k: s.get(k, "") for k in LABELS}, **{k: (round(v, 6) if isinstance(v, float) else v)
                                                                      for k, v in r.items()}})
                n += 1
    print(f"{name}: {len(sessions)} sessions, {n} flows -> {out.relative_to(REPO)}")
    return out


def main(argv=None) -> int:
    for name in (argv or sys.argv[1:]) or RELEASES:
        build(name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
