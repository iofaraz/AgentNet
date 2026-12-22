"""Packet sequences per session, for the H2 sequence model (plan section 8.2).

For each session in a frozen software release this reads that session's capture and keeps
the first 128 TCP packets in time order. Each packet becomes 4 numbers:

    0  direction            +1 client -> server, -1 server -> client
    1  signed size           direction * packet length / 1500 (clipped to [-1, 1])
    2  log inter-arrival     log1p(gap to the previous packet in ms) / 10
    3  log cumulative bytes  log1p(bytes so far in the session) / 15

Sessions with fewer packets are zero-padded. IP addresses, ports and payload bytes are
never stored. The server port is only used to decide the direction, exactly like
features/extract.py. This works the same way for plaintext and TLS captures, because only
sizes and timing are read.

    python models/sequences.py              # both releases -> dataset/processed/sequences_{plain,tls}.npz

The .npz files are derived data (git-ignored); rerunning rebuilds them from the captures.
"""

from __future__ import annotations

import csv
import math
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parent.parent
PCAPS = REPO / "traffic" / "pcaps"
RELEASES = {"plain": REPO / "dataset/processed/release/agentnet-software-v1",
            "tls": REPO / "dataset/processed/release/agentnet-software-tls-v1"}
SERVER_PORTS = {8000, 9999}
LENGTH = 128
CHANNELS = ["direction", "signed_size", "log_iat", "log_cum_bytes"]


def out_path(name: str) -> Path:
    return REPO / "dataset" / "processed" / f"sequences_{name}.npz"


def sequence(pcap: Path) -> np.ndarray:
    from scapy.all import IP, TCP, PcapNgReader
    pkts = []
    with PcapNgReader(str(pcap)) as reader:
        for p in reader:
            if IP in p and TCP in p:
                pkts.append((float(p.time), len(p), 1.0 if p[TCP].dport in SERVER_PORTS else -1.0))
    pkts.sort(key=lambda t: t[0])
    seq = np.zeros((len(CHANNELS), LENGTH), dtype=np.float32)
    prev, cum = None, 0
    for i, (t, n, d) in enumerate(pkts[:LENGTH]):
        cum += n
        gap_ms = 0.0 if prev is None else max(t - prev, 0.0) * 1000
        prev = t
        seq[:, i] = (d, max(-1.0, min(1.0, d * n / 1500)), math.log1p(gap_ms) / 10, math.log1p(cum) / 15)
    return seq


def build(name: str) -> Path:
    with open(RELEASES[name] / "captures.csv", newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    ids = [r["session_id"] for r in rows]
    files = [PCAPS / r["capture_file"] for r in rows]
    missing = [f.name for f in files if not f.exists()]
    if missing:
        raise SystemExit(f"{len(missing)} captures missing for {name}, e.g. {missing[:3]}")
    with ProcessPoolExecutor() as pool:
        seqs = list(pool.map(sequence, files, chunksize=32))
    out = out_path(name)
    np.savez_compressed(out, session_id=np.array(ids), x=np.stack(seqs), channels=np.array(CHANNELS))
    print(f"{name}: {len(ids)} sessions -> {out.relative_to(REPO)}")
    return out


def load(name: str) -> tuple[np.ndarray, np.ndarray]:
    path = out_path(name)
    if not path.exists():
        build(name)
    z = np.load(path)
    return z["session_id"], z["x"]


def main(argv=None) -> int:
    for name in (argv or sys.argv[1:]) or RELEASES:
        build(name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
