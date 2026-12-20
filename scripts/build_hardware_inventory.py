"""Build a separate, hash-checked hardware evidence inventory.

This is a Phase 7 integration artifact, not a software-release builder.  It
copies metadata only; raw PCAPs remain in their approved external location.
The command never trains or evaluates a model and never changes the software
dataset.

    python scripts/build_hardware_inventory.py \
        --allow-legacy-packet-evidence
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import shutil
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

import manifest

REPO = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST = REPO / "dataset/labels/manifest.csv"
DEFAULT_CAPTURE_LOG = REPO / "dataset/labels/hardware_capture_log.csv"
DEFAULT_CAPTURE_DIR = REPO / "traffic/pcaps"
DEFAULT_OUTPUT = REPO / "dataset/processed/hardware_preliminary_v1"
PACKETS = re.compile(r"(?:^|[; ])packets_captured=(\d+)(?:;|$)")
DROPS = re.compile(r"(?:^|[; ])packets_dropped=(\d+)(?:;|$)")
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8-sig") as stream:
        return list(csv.DictReader(stream))


def _capinfos_ok(path: Path) -> bool:
    executable = shutil.which("capinfos")
    if executable is None:
        return True
    result = subprocess.run([executable, str(path)], capture_output=True, text=True, timeout=30)
    return result.returncode == 0


def _packet_evidence(notes: str) -> tuple[int | None, int | None]:
    packets = PACKETS.search(notes)
    drops = DROPS.search(notes)
    return (int(packets[1]) if packets else None, int(drops[1]) if drops else None)


def build(*, manifest_path: Path, capture_log_path: Path, capture_dir: Path,
          output_dir: Path, allow_legacy_packet_evidence: bool = False) -> dict:
    rows, report = manifest.load(manifest_path)
    if report.errors:
        raise ValueError("manifest validation failed: " + "; ".join(report.errors[:5]))
    hardware = sorted(
        (row for row in rows if row.get("environment") == "Hardware"),
        key=lambda row: row["session_id"],
    )
    if not hardware:
        raise ValueError("no hardware rows found")
    logs = {row["session_id"]: row for row in _read_csv(capture_log_path)}
    errors: list[str] = []
    warnings: list[str] = []
    capture_rows: list[dict[str, str]] = []
    for row in hardware:
        sid = row["session_id"]
        log = logs.get(sid)
        if not log or log.get("status") != "valid":
            errors.append(f"{sid}: missing valid capture-log row")
            continue
        path = capture_dir / row["capture_file"]
        if not path.is_file():
            errors.append(f"{sid}: missing PCAP {path}")
            continue
        if path.read_bytes()[:4] != PCAPNG_MAGIC:
            errors.append(f"{sid}: not a PCAPNG file")
        if not _capinfos_ok(path):
            errors.append(f"{sid}: capinfos cannot read PCAP")
        digest = _sha256(path)
        if digest != log.get("sha256", "").lower():
            errors.append(f"{sid}: SHA-256 mismatch")
        packets, drops = _packet_evidence(log.get("notes", ""))
        if packets is None or drops is None:
            if allow_legacy_packet_evidence:
                warnings.append(f"{sid}: legacy row lacks packet/drop notes")
                packets_text, drops_text = "", ""
            else:
                errors.append(f"{sid}: packet/drop evidence missing")
                packets_text, drops_text = "", ""
        else:
            if packets <= 0 or drops != 0:
                errors.append(f"{sid}: invalid packet/drop evidence")
            packets_text, drops_text = str(packets), str(drops)
        capture_rows.append({
            "session_id": sid,
            "capture_file": row["capture_file"],
            "sha256": digest,
            "packets_captured": packets_text,
            "packets_dropped": drops_text,
            "run_id": row.get("run_id", ""),
            "status": log.get("status", ""),
        })
    if errors:
        raise ValueError("hardware inventory validation failed: " + "; ".join(errors[:8]))
    if output_dir.exists() and any(output_dir.iterdir()):
        raise FileExistsError(f"refusing to overwrite non-empty artifact directory: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)

    session_columns = list(manifest.COLUMNS)
    with (output_dir / "sessions.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=session_columns)
        writer.writeheader()
        writer.writerows({column: row.get(column, "") for column in session_columns} for row in hardware)
    capture_columns = ["session_id", "capture_file", "sha256", "packets_captured",
                       "packets_dropped", "run_id", "status"]
    with (output_dir / "captures.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=capture_columns)
        writer.writeheader()
        writer.writerows(capture_rows)

    groups: dict[str, list[dict[str, str]]] = defaultdict(list)
    for row in hardware:
        groups[row.get("run_id", "")].append(row)
    with (output_dir / "run_groups.csv").open("w", newline="", encoding="utf-8") as stream:
        columns = ["run_id", "session_count", "benign_count", "attack_attempt_count",
                   "protocols", "start_time", "end_time"]
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        for run_id, members in sorted(groups.items()):
            writer.writerow({
                "run_id": run_id,
                "session_count": len(members),
                "benign_count": sum(row["label"] == "Benign" for row in members),
                "attack_attempt_count": sum(row["label"] == "Attack" for row in members),
                "protocols": ";".join(sorted({row["protocol"] for row in members})),
                "start_time": min(row["start_time"] for row in members),
                "end_time": max(row["end_time"] for row in members),
            })

    sha_lines = []
    for path in sorted(output_dir.glob("*.csv")):
        sha_lines.append(f"{_sha256(path)}  {path.name}")
    (output_dir / "SHA256SUMS.txt").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
    summary = {
        "artifact": "agentnet-hardware-preliminary-v1",
        "status": "descriptive_only",
        "sessions": len(hardware),
        "benign_sessions": sum(row["label"] == "Benign" for row in hardware),
        "attack_attempts": sum(row["label"] == "Attack" for row in hardware),
        "collection_runs": len(groups),
        "raw_pcaps_included": False,
        "model_fitting": False,
        "warnings": warnings,
    }
    (output_dir / "metadata.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    (output_dir / "README.md").write_text(
        "# agentnet-hardware-preliminary-v1\n\n"
        "Separate descriptive hardware evidence. Raw PCAPs remain outside this artifact and are "
        "identified by SHA-256 in `captures.csv`. Do not use this artifact as a training release "
        "or claim hardware attack recall. Collection runs are the split boundary.\n",
        encoding="utf-8",
    )
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--capture-log", type=Path, default=DEFAULT_CAPTURE_LOG)
    parser.add_argument("--capture-dir", type=Path, default=DEFAULT_CAPTURE_DIR)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--allow-legacy-packet-evidence", action="store_true",
                        help="allow older valid rows whose notes predate packet/drop fields")
    args = parser.parse_args(argv)
    summary = build(manifest_path=args.manifest, capture_log_path=args.capture_log,
                    capture_dir=args.capture_dir, output_dir=args.output_dir,
                    allow_legacy_packet_evidence=args.allow_legacy_packet_evidence)
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
