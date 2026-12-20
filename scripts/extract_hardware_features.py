"""Build a validated feature table for the benign hardware captures.

This is deliberately separate from ``features/release.py``: the checked-in
software releases must remain unchanged. By default it extracts benign
hardware rows; ``--include-attacks`` supports the separately stored Phase 6
mock-attack artifact set.

    python scripts/extract_hardware_features.py

The default output is generated below ``dataset/processed/hardware_build/``.  Raw
PCAPs and generated tables are ignored by git; hashes are checked before any
feature extraction.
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
sys.path.insert(0, str(REPO / "scripts"))
import extract  # noqa: E402
import manifest  # noqa: E402

NUMERIC = (extract.NETWORK + extract.NETWORK_EXTRA + extract.PROTOCOL +
           extract.PROTOCOL_EXTRA + extract.PROTOCOL_CONTRACT + extract.STRUCTURAL)
OUTPUT_COLUMNS = extract.META_FINAL + ["start_time", "end_time"] + NUMERIC + extract.TEXT
DEFAULT_OUTPUT = REPO / "dataset" / "processed" / "hardware_build"


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8-sig") as stream:
        return list(csv.DictReader(stream))


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def kind(notes: str) -> str:
    for prefix in ("profile=", "kind=", "scenario=", "scenario=benign-"):
        if prefix in notes:
            value = notes.split(prefix, 1)[1].split(";", 1)[0].strip()
            if value:
                return value
    return "hardware-read-only"


def build(manifest_path: Path, capture_log_path: Path, capture_dir: Path,
          output_dir: Path, check_hashes: bool = True, include_attacks: bool = False) -> dict:
    rows, report = manifest.load(manifest_path)
    if report.errors:
        raise ValueError("manifest validation failed: " + "; ".join(report.errors[:5]))
    hardware = [row for row in rows if row.get("environment") == "Hardware"
                and (include_attacks or (row.get("label") == "Benign" and row.get("attack_id") == "AT-00"))]
    logs = {row["session_id"]: row for row in read_csv(capture_log_path)}
    selected = []
    errors = []
    for row in hardware:
        sid = row["session_id"]
        log = logs.get(sid)
        if not log or log.get("status") != "valid":
            errors.append(f"{sid}: missing valid capture-log entry")
            continue
        path = capture_dir / row["capture_file"]
        if not path.is_file():
            errors.append(f"{sid}: missing capture {path}")
            continue
        if path.read_bytes()[:4] != b"\x0a\x0d\x0d\x0a":
            errors.append(f"{sid}: not PCAPNG")
            continue
        if check_hashes and sha256(path) != log.get("sha256", "").lower():
            errors.append(f"{sid}: SHA-256 mismatch")
            continue
        selected.append((row, path))
    if errors:
        raise ValueError("hardware artifact validation failed: " + "; ".join(errors))
    if not selected:
        raise ValueError("no valid hardware captures found")

    output_dir.mkdir(parents=True, exist_ok=True)
    records = []
    capture_rows = []
    for row, path in selected:
        features = extract.session_features(path)
        record = {key: row.get(key, "") for key in extract.META_FINAL}
        record.update({"kind": kind(row.get("notes", "")),
                       "class_label": int(row.get("label") == "Attack"),
                       "start_time": row.get("start_time", ""),
                       "end_time": row.get("end_time", "")})
        record.update(features)
        records.append({key: record.get(key, "") for key in OUTPUT_COLUMNS})
        capture_rows.append({"session_id": row["session_id"], "capture_file": row["capture_file"],
                             "sha256": logs[row["session_id"]]["sha256"],
                             "packets_captured": features["packets"], "run_id": row["run_id"]})

    numeric = [{name: float(record[name]) for name in NUMERIC} for record in records]
    invalid = [record["session_id"] for record, values in zip(records, numeric)
               if any(not math.isfinite(value) or value < 0 for value in values.values())]
    if invalid:
        raise ValueError(f"invalid numeric features: {invalid}")

    feature_path = output_dir / "hardware_features.csv"
    with feature_path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=OUTPUT_COLUMNS)
        writer.writeheader()
        writer.writerows(records)
    with (output_dir / "captures.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(capture_rows[0]))
        writer.writeheader()
        writer.writerows(capture_rows)

    runs = {}
    for record in records:
        runs.setdefault(record["run_id"], 0)
        runs[record["run_id"]] += 1
    report_text = "\n".join([
        "# Hardware feature release",
        "",
        f"Built from {len(records)} valid hardware MCP/HTTP sessions.",
        "",
        f"- Numeric features: {len(NUMERIC)}",
        f"- Missing numeric values: {sum(1 for row in numeric for value in row.values() if not math.isfinite(value))}",
        f"- Duplicate numeric rows: {len(records) - len({tuple(row.values()) for row in numeric})}",
        f"- Collection runs: {', '.join(f'{run} ({count})' for run, count in sorted(runs.items()))}",
        f"- Labels: {sum(record['class_label'] == 0 for record in records)} benign, "
        f"{sum(record['class_label'] == 1 for record in records)} attack; this is a separate artifact set.",
        "- Raw captures were hash-checked before extraction.",
        "",
    ])
    (output_dir / "validation_report.md").write_text(report_text, encoding="utf-8")
    return {"sessions": len(records), "numeric": len(NUMERIC), "runs": runs,
            "feature_path": feature_path}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=REPO / "dataset/labels/manifest.csv")
    parser.add_argument("--capture-log", type=Path, default=REPO / "dataset/labels/hardware_capture_log.csv")
    parser.add_argument("--capture-dir", type=Path, default=REPO / "traffic/pcaps")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--no-hashes", action="store_true")
    parser.add_argument("--include-attacks", action="store_true",
                        help="include Attack rows; intended for the separate Phase 6 hardware mock set")
    args = parser.parse_args(argv)
    result = build(args.manifest, args.capture_log, args.capture_dir, args.output_dir,
                   check_hashes=not args.no_hashes, include_attacks=args.include_attacks)
    print(f"wrote {result['sessions']} sessions, {result['numeric']} numeric features to {result['feature_path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
