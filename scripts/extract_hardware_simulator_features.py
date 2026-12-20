"""Extract canonical packet/protocol features for the separate simulator set.

This hardware-only command reads ``dataset/processed/hardware_simulator`` and
never writes software release outputs.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import math
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "features"))
import extract  # noqa: E402

NUMERIC = (extract.NETWORK + extract.NETWORK_EXTRA + extract.PROTOCOL +
           extract.PROTOCOL_EXTRA + extract.PROTOCOL_CONTRACT + extract.STRUCTURAL)
TEXT = extract.TEXT
OUTPUT_COLUMNS = ["session_id", "run_id", "capture_file", "label", "class_label",
                  "attack_id", "attack_variant", "outcome", "protocol", "transport",
                  "environment", "kind", "start_time", "end_time"] + NUMERIC + TEXT


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def build(input_dir: Path, capture_dir: Path, output_dir: Path) -> dict[str, int]:
    session_path = input_dir / "sessions.csv"
    rows = list(csv.DictReader(session_path.open(newline="", encoding="utf-8")))
    if not rows:
        raise ValueError("simulator session index is empty")
    records = []
    captures = []
    errors = []
    for row in rows:
        capture = capture_dir / row["capture_file"]
        if not capture.is_file():
            errors.append(f"{row['session_id']}: missing capture")
            continue
        if capture.read_bytes()[:4] != b"\x0a\x0d\x0d\x0a":
            errors.append(f"{row['session_id']}: invalid PCAPNG header")
            continue
        if sha256(capture) != row["capture_sha256"]:
            errors.append(f"{row['session_id']}: SHA-256 mismatch")
            continue
        values = extract.session_features(capture)
        label = "Benign" if row["attack_id"] == "AT-00" else "Attack"
        record = {"session_id": row["session_id"], "run_id": row["run_id"],
                  "capture_file": row["capture_file"], "label": label,
                  "class_label": "0" if label == "Benign" else "1",
                  "attack_id": row["attack_id"], "attack_variant": "V1",
                  "outcome": row["outcome"], "protocol": "HTTP", "transport": row["transport"],
                  "environment": "HardwareSimulator", "kind": "hardware-simulator",
                  "start_time": row["start_time"], "end_time": row["end_time"], **values}
        records.append({key: record.get(key, "") for key in OUTPUT_COLUMNS})
        captures.append({"session_id": row["session_id"], "capture_file": row["capture_file"],
                         "sha256": row["capture_sha256"], "packets_captured": values["packets"],
                         "capture_drops": 0, "run_id": row["run_id"]})
    if errors:
        raise ValueError("; ".join(errors))
    numeric = [[float(record[key]) for key in NUMERIC] for record in records]
    if any(not math.isfinite(value) or value < 0 for row in numeric for value in row):
        raise ValueError("feature table contains invalid numeric values")
    output_dir.mkdir(parents=True, exist_ok=True)
    with (output_dir / "features.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=OUTPUT_COLUMNS); writer.writeheader(); writer.writerows(records)
    with (output_dir / "captures.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(captures[0])); writer.writeheader(); writer.writerows(captures)
    run_ids = sorted({record["run_id"] for record in records})
    splits = {}
    for index, run_id in enumerate(run_ids):
        splits[run_id] = "test" if index >= max(8, len(run_ids) - 2) else ("validation" if index >= 6 else "train")
    with (output_dir / "splits.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=["run_id", "split"]); writer.writeheader()
        writer.writerows({"run_id": run_id, "split": splits[run_id]} for run_id in run_ids)
    if len(splits) != len(run_ids):
        raise ValueError("run-group split collision")
    (output_dir / "validation_report.md").write_text(
        f"# Hardware simulator feature validation\n\n- Sessions: {len(records)}\n- Numeric features: {len(NUMERIC)}\n"
        f"- Benign: {sum(r['label'] == 'Benign' for r in records)}\n"
        f"- Attack: {sum(r['label'] == 'Attack' for r in records)}\n"
        f"- Hashes, PCAPNG headers and finite non-negative features: passed\n"
        f"- Transport coverage: HTTP only; no TLS endpoint exists in this architecture\n"
        f"- Run-group split: {sum(value == 'train' for value in splits.values())} train, "
        f"{sum(value == 'validation' for value in splits.values())} validation, "
        f"{sum(value == 'test' for value in splits.values())} test runs\n",
        encoding="utf-8")
    return {"sessions": len(records), "numeric_features": len(NUMERIC),
            "benign": sum(r["label"] == "Benign" for r in records),
            "attack": sum(r["label"] == "Attack" for r in records)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, default=REPO / "dataset/processed/hardware_simulator")
    parser.add_argument("--capture-dir", type=Path, default=REPO / "traffic/pcaps/hardware_simulator")
    parser.add_argument("--output-dir", type=Path, default=REPO / "dataset/processed/hardware_simulator/features")
    args = parser.parse_args(argv)
    print(build(args.input_dir, args.capture_dir, args.output_dir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
