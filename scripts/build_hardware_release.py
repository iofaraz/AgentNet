"""Build the final, benign-only physical hardware dataset release.

The release is separate from both software releases. It includes only valid
physical hardware rows with ``label=Benign`` and ``attack_id=AT-00``. Excluded
captures, failed authorization-denial attempts, loopback mock attacks, and raw
PCAPs are not copied into the release.

    python scripts/build_hardware_release.py
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "features"))
import extract  # noqa: E402
DEFAULT_MANIFEST = REPO / "dataset/labels/manifest.csv"
DEFAULT_CAPTURE_LOG = REPO / "dataset/labels/hardware_capture_log.csv"
DEFAULT_SOFTWARE_DICTIONARY = REPO / "dataset/processed/release/agentnet-software-v1/feature_dictionary.csv"
DEFAULT_CAPTURE_DIR = REPO / "traffic/pcaps"
DEFAULT_OUTPUT = REPO / "dataset/processed/release/agentnet-hardware-v1"
FEATURE_COLUMNS = (extract.META_FINAL + ["start_time", "end_time"] + extract.NETWORK +
                   extract.NETWORK_EXTRA + extract.PROTOCOL + extract.PROTOCOL_EXTRA +
                   extract.PROTOCOL_CONTRACT + extract.STRUCTURAL + extract.TEXT)


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8-sig") as stream:
        return list(csv.DictReader(stream))


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def write_csv(path: Path, rows: list[dict[str, str]], columns: list[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        writer.writerows({column: row.get(column, "") for column in columns} for row in rows)


def build_attacks(source_dir: Path, output_dir: Path) -> dict:
    """Copy and validate the separate authorized mock-interaction evidence."""
    manifest = read_csv(source_dir / "manifest.csv")
    logs = {row["session_id"]: row for row in read_csv(source_dir / "capture_log.csv")}
    outcomes = read_csv(source_dir / "outcomes.csv")
    features = read_csv(source_dir / "canonical_features" / "hardware_features.csv")
    captures = read_csv(source_dir / "canonical_features" / "captures.csv")
    if len(manifest) != 50 or len(features) != 50 or len(captures) != 50 or len(outcomes) != 50:
        raise ValueError("attack release requires exactly 50 complete mock sessions")
    if {row.get("attack_id") for row in manifest} != {"AT-01", "AT-02", "AT-03", "AT-04", "AT-07"}:
        raise ValueError("attack release contains an unsupported scenario")
    if any(sum(row.get("attack_id") == scenario for row in manifest) != 10
           for scenario in ("AT-01", "AT-02", "AT-03", "AT-04", "AT-07")):
        raise ValueError("attack release must contain ten sessions per scenario")
    feature_ids = {row["session_id"] for row in features}
    if feature_ids != {row["session_id"] for row in manifest}:
        raise ValueError("attack feature/session IDs do not match")
    errors = []
    for row in manifest:
        sid = row["session_id"]
        source = source_dir / "pcaps" / row["capture_file"]
        log = logs.get(sid)
        if not log or log.get("status") != "valid":
            errors.append(f"{sid}: capture log is not valid")
        if not source.is_file():
            errors.append(f"{sid}: PCAP is missing")
        elif not log or sha256(source) != log.get("sha256", "").lower():
            errors.append(f"{sid}: PCAP SHA-256 mismatch")
    if errors:
        raise ValueError("attack release validation failed: " + "; ".join(errors[:8]))
    output_dir.mkdir(parents=True, exist_ok=True)
    readme = ("# Hardware authorized mock-interaction evidence\n\n"
              "This is a separate 50-session attack-labelled artifact set: ten offline, isolated "
              "mock interactions for each of AT-01, AT-02, AT-03, AT-04, and AT-07. It contacted "
              "neither the Pi nor ESP32, performed no physical actuation, and must not be described "
              "as 50 real-world hardware attacks. AT-05 and AT-06 are unsupported and absent.\n")
    (output_dir / "README.md").write_text(readme, encoding="utf-8")
    write_csv(output_dir / "manifest.csv", manifest, list(manifest[0]))
    write_csv(output_dir / "capture_log.csv", list(logs.values()), list(read_csv(source_dir / "capture_log.csv")[0]))
    write_csv(output_dir / "outcomes.csv", outcomes, list(outcomes[0]))
    write_csv(output_dir / "features.csv", features, list(features[0]))
    write_csv(output_dir / "captures.csv", captures, list(captures[0]))
    shutil.copytree(source_dir / "pcaps", output_dir / "pcaps")
    metadata = {"sessions": 50, "scenarios": {scenario: 10 for scenario in ("AT-01", "AT-02", "AT-03", "AT-04", "AT-07")},
                "artifact_type": "authorized_offline_mock_interactions", "physical_hardware": False,
                "live_network": False, "physical_actuation": False, "model_fitting": False}
    (output_dir / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    sums = []
    for path in sorted(output_dir.rglob("*")):
        if path.is_file() and path.name != "SHA256SUMS.txt":
            sums.append(f"{sha256(path)}  {path.relative_to(output_dir).as_posix()}")
    (output_dir / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="utf-8")
    return metadata


def build(*, manifest_path: Path, capture_log_path: Path, features_path: Path | None,
          feature_dictionary_path: Path, capture_dir: Path, output_dir: Path,
          attack_dir: Path | None = None) -> dict:
    manifest_rows = read_csv(manifest_path)
    logs = {row["session_id"]: row for row in read_csv(capture_log_path)}
    selected = [
        row for row in manifest_rows
        if row.get("environment") == "Hardware"
        and row.get("label") == "Benign"
        and row.get("attack_id") == "AT-00"
    ]
    selected.sort(key=lambda row: row["session_id"])
    if not selected:
        raise ValueError("no valid benign hardware rows found")
    feature_rows = ({row["session_id"]: row for row in read_csv(features_path)}
                    if features_path is not None else {})
    errors: list[str] = []
    captures: list[dict[str, str]] = []
    for row in selected:
        sid = row["session_id"]
        log = logs.get(sid)
        if not log or log.get("status") != "valid":
            errors.append(f"{sid}: capture is not valid")
        if features_path is not None and sid not in feature_rows:
            errors.append(f"{sid}: feature row is missing")
        path = capture_dir / row["capture_file"]
        if not path.is_file():
            errors.append(f"{sid}: PCAP is missing")
        elif log and sha256(path) != log.get("sha256", "").lower():
            errors.append(f"{sid}: PCAP SHA-256 mismatch")
        if log:
            packet_match = re.search(r"packets_captured=(\d+)", log.get("notes", ""))
            captures.append({
                "session_id": sid,
                "capture_file": row["capture_file"],
                "sha256": log.get("sha256", ""),
                "run_id": row.get("run_id", ""),
                "packets_captured": packet_match.group(1) if packet_match else "",
            })
    if errors:
        raise ValueError("final hardware release validation failed: " + "; ".join(errors[:8]))
    if features_path is None:
        for row in selected:
            record = {key: row.get(key, "") for key in extract.META_FINAL}
            record.update({"kind": "hardware-read-only", "class_label": "0",
                           "start_time": row.get("start_time", ""),
                           "end_time": row.get("end_time", "")})
            record.update(extract.session_features(capture_dir / row["capture_file"]))
            feature_rows[row["session_id"]] = {key: record.get(key, "") for key in FEATURE_COLUMNS}
    if output_dir.exists() and any(output_dir.iterdir()):
        raise FileExistsError(f"refusing to overwrite non-empty release: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)

    manifest_columns = [
        "session_id", "label", "attack_id", "protocol", "transport", "environment",
        "capture_file", "outcome", "start_time", "end_time", "run_id", "attack_variant",
        "source_device", "destination_device", "notes",
    ]
    write_csv(output_dir / "sessions.csv", selected, manifest_columns)
    write_csv(output_dir / "features.csv", [feature_rows[row["session_id"]] for row in selected], FEATURE_COLUMNS)
    write_csv(output_dir / "captures.csv", captures,
              ["session_id", "capture_file", "sha256", "run_id", "packets_captured"])

    runs = sorted({row.get("run_id", "") for row in selected})
    holdout = max(runs, key=lambda run: max(row["end_time"] for row in selected if row.get("run_id") == run))
    splits = [{"session_id": row["session_id"], "run_id": row.get("run_id", ""),
               "split": "test" if row.get("run_id") == holdout else "train"}
              for row in selected]
    write_csv(output_dir / "splits.csv", splits, ["session_id", "run_id", "split"])
    shutil.copyfile(feature_dictionary_path, output_dir / "feature_dictionary.csv")

    metadata = {
        "release": "agentnet-hardware-v1",
        "status": "final_benign_physical_hardware_release",
        "sessions": len(selected),
        "collection_runs": runs,
        "train_runs": [run for run in runs if run != holdout],
        "test_runs": [holdout],
        "labels": {"Benign": len(selected), "Attack": 0},
        "numeric_features": 65,
        "raw_pcaps_included": False,
        "excluded_rows_included": False,
        "mock_attack_rows_included": False,
        "separate_attack_artifact": "attacks/",
        "model_fitting": False,
    }
    (output_dir / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    (output_dir / "README.md").write_text(
        "# agentnet-hardware-v1\n\n"
        "Final benign-only physical Pi–ESP32 MCP/HTTP dataset. It contains 24 valid sessions from "
        "four benign collection runs. Failed attempts, authorization-denial rows, excluded captures, "
        "and raw PCAPs are intentionally excluded from this benign subset. Authorized offline mock "
        "interactions are stored separately under attacks/ and are not physical attacks. Splits are "
        "by collection run; the latest run is the test holdout.\n",
        encoding="utf-8",
    )
    sums = []
    for path in sorted(output_dir.glob("*")):
        if path.is_file() and path.name != "SHA256SUMS.txt":
            sums.append(f"{sha256(path)}  {path.name}")
    (output_dir / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="utf-8")
    if attack_dir is not None:
        build_attacks(attack_dir, output_dir / "attacks")
    return metadata


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--capture-log", type=Path, default=DEFAULT_CAPTURE_LOG)
    parser.add_argument("--features", type=Path, default=None,
                        help="optional prebuilt feature CSV; default: extract from verified PCAPs")
    parser.add_argument("--feature-dictionary", type=Path, default=DEFAULT_SOFTWARE_DICTIONARY)
    parser.add_argument("--capture-dir", type=Path, default=DEFAULT_CAPTURE_DIR)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--attack-dir", type=Path, default=None,
                        help="restored Phase 6 mock evidence directory to add separately")
    args = parser.parse_args(argv)
    print(json.dumps(build(manifest_path=args.manifest, capture_log_path=args.capture_log,
                           features_path=args.features, feature_dictionary_path=args.feature_dictionary,
                           capture_dir=args.capture_dir, output_dir=args.output_dir,
                           attack_dir=args.attack_dir), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
