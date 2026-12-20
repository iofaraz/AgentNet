"""Independently validate hardware labels and compute Cohen's kappa.

This command is hardware-only. It validates the separate simulator collection
and the existing physical-hardware manifest without changing either source.
Rule-derived labels are independent evidence checks, not human reviewer
labels. Cohen's kappa is reported only when two reviewer CSVs are supplied.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Iterable

REPO = Path(__file__).resolve().parent.parent
LABELS = ("Benign", "Attack")
OUTCOMES = ("benign", "blocked", "detected", "simulated_success", "Failed", "Success", "N/A")


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8-sig") as stream:
        return list(csv.DictReader(stream))


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def kappa(left: Iterable[str], right: Iterable[str]) -> float:
    a, b = list(left), list(right)
    if len(a) != len(b) or not a:
        raise ValueError("Cohen's kappa requires equal non-empty reviewer samples")
    categories = sorted(set(a) | set(b))
    observed = sum(x == y for x, y in zip(a, b)) / len(a)
    expected = sum((a.count(category) / len(a)) * (b.count(category) / len(b)) for category in categories)
    if expected == 1:
        return 1.0 if observed == 1 else 0.0
    return (observed - expected) / (1 - expected)


def _physical_rows(manifest: Path, capture_log: Path, capture_dir: Path) -> tuple[list[dict[str, str]], list[str]]:
    rows = [row for row in read_csv(manifest) if row.get("environment") == "Hardware"]
    logs = {row["session_id"]: row for row in read_csv(capture_log)}
    checked: list[dict[str, str]] = []
    errors: list[str] = []
    packet_pattern = re.compile(r"(?:^|[; ])packets_captured=(\d+)(?:;|$)")
    drop_pattern = re.compile(r"(?:^|[; ])packets_dropped=(\d+)(?:;|$)")
    for row in rows:
        sid = row["session_id"]
        log = logs.get(sid, {})
        capture = capture_dir / row.get("capture_file", "")
        evidence_ok = True
        if not capture.is_file():
            errors.append(f"{sid}: missing physical capture")
            evidence_ok = False
        elif log.get("sha256", "").lower() != sha256(capture):
            errors.append(f"{sid}: physical capture hash mismatch")
            evidence_ok = False
        notes = log.get("notes", "")
        captured = packet_pattern.search(notes)
        dropped = drop_pattern.search(notes)
        if not captured or not dropped:
            errors.append(f"{sid}: missing packet/drop notes")
            evidence_ok = False
        elif int(captured.group(1)) <= 0 or int(dropped.group(1)) != 0:
            errors.append(f"{sid}: packet evidence is empty or dropped packets are nonzero")
            evidence_ok = False
        label = row.get("label", "")
        outcome = row.get("outcome", "")
        rule_label = "Benign" if row.get("attack_id") == "AT-00" else "Attack"
        if label != rule_label:
            errors.append(f"{sid}: manifest label disagrees with attack_id")
            evidence_ok = False
        checked.append({
            "session_id": sid, "environment": "Hardware", "attack_id": row.get("attack_id", ""),
            "manifest_label": label, "rule_label": rule_label, "manifest_outcome": outcome,
            "rule_outcome": outcome, "evidence_ok": str(evidence_ok).lower(),
        })
    return checked, errors


def _simulator_rows(sessions: Path, results_dir: Path, capture_dir: Path) -> tuple[list[dict[str, str]], list[str]]:
    checked: list[dict[str, str]] = []
    errors: list[str] = []
    for row in read_csv(sessions):
        sid = row["session_id"]
        result_path = results_dir / row["result_file"]
        evidence_ok = True
        result: dict = {}
        if not result_path.is_file():
            errors.append(f"{sid}: missing simulator result")
            evidence_ok = False
        else:
            result = json.loads(result_path.read_text(encoding="utf-8"))
        capture = capture_dir / row["capture_file"]
        if not capture.is_file() or sha256(capture) != row.get("capture_sha256", "").lower():
            errors.append(f"{sid}: simulator capture missing or hash mismatch")
            evidence_ok = False
        if int(row.get("packet_count", "0")) <= 0 or row.get("capture_drops") != "0":
            errors.append(f"{sid}: simulator packet/drop metadata invalid")
            evidence_ok = False
        expected_attack_id = result.get("attack_id")
        if expected_attack_id != row.get("attack_id"):
            errors.append(f"{sid}: result attack_id disagrees with session index")
            evidence_ok = False
        is_benign = row.get("attack_id") == "AT-00"
        rule_label = "Benign" if is_benign else "Attack"
        expected_outcome = "benign" if is_benign else ("Failed" if result.get("attack_detected") else "simulated_success")
        if row.get("outcome") != expected_outcome or result.get("outcome") != expected_outcome:
            errors.append(f"{sid}: simulator outcome is inconsistent with independent result")
            evidence_ok = False
        if result.get("physical_actuation") is not False or result.get("external_transmission") is not False:
            errors.append(f"{sid}: simulator safety flags are not false")
            evidence_ok = False
        checked.append({
            "session_id": sid, "environment": "HardwareSimulator", "attack_id": row.get("attack_id", ""),
            "manifest_label": rule_label, "rule_label": rule_label,
            "manifest_outcome": row.get("outcome", ""), "rule_outcome": expected_outcome,
            "evidence_ok": str(evidence_ok).lower(),
        })
    return checked, errors


def _reviewer_labels(path: Path | None) -> dict[str, str]:
    if path is None:
        return {}
    labels = {}
    for row in read_csv(path):
        label = row.get("label", row.get("reviewer_label", ""))
        if label:
            labels[row["session_id"]] = label
    return labels


def validate(*, manifest: Path, capture_log: Path, physical_captures: Path,
             simulator_sessions: Path, simulator_results: Path, simulator_captures: Path,
             reviewer_a: Path | None, reviewer_b: Path | None, output_dir: Path) -> dict:
    physical, physical_errors = _physical_rows(manifest, capture_log, physical_captures)
    simulator, simulator_errors = _simulator_rows(simulator_sessions, simulator_results, simulator_captures)
    rows = physical + simulator
    a, b = _reviewer_labels(reviewer_a), _reviewer_labels(reviewer_b)
    common = sorted(set(a) & set(b) & {row["session_id"] for row in rows})
    kappa_status = "not_run"
    label_kappa = None
    if reviewer_a and reviewer_b and common:
        label_kappa = kappa([a[sid] for sid in common], [b[sid] for sid in common])
        kappa_status = "computed"
    elif reviewer_a or reviewer_b:
        kappa_status = "blocked_missing_second_reviewer_or_overlap"
    else:
        kappa_status = "blocked_no_reviewer_labels_supplied"
    output_dir.mkdir(parents=True, exist_ok=True)
    with (output_dir / "validated_labels.csv").open("w", newline="", encoding="utf-8") as stream:
        fields = ["session_id", "environment", "attack_id", "manifest_label", "rule_label",
                  "manifest_outcome", "rule_outcome", "evidence_ok"]
        writer = csv.DictWriter(stream, fieldnames=fields); writer.writeheader(); writer.writerows(rows)
    with (output_dir / "reviewer_template.csv").open("w", newline="", encoding="utf-8") as stream:
        fields = ["session_id", "environment", "rule_label", "reviewer_a_label", "reviewer_b_label"]
        writer = csv.DictWriter(stream, fieldnames=fields); writer.writeheader()
        writer.writerows({"session_id": row["session_id"], "environment": row["environment"],
                          "rule_label": row["rule_label"], "reviewer_a_label": "", "reviewer_b_label": ""}
                         for row in rows)
    report = {
        "physical_sessions": len(physical), "simulator_sessions": len(simulator),
        "evidence_errors": physical_errors + simulator_errors,
        "rule_label_counts": dict(Counter(row["rule_label"] for row in rows)),
        "rule_outcome_counts": dict(Counter(row["rule_outcome"] for row in rows)),
        "kappa_status": kappa_status, "reviewer_overlap": len(common), "cohen_kappa": label_kappa,
    }
    (output_dir / "validation_report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    report_lines = ["# Hardware label validation", "", f"- Physical sessions checked: {len(physical)}",
                    f"- HardwareSimulator sessions checked: {len(simulator)}",
                    f"- Evidence errors: {len(report['evidence_errors'])}",
                    f"- Rule labels: {report['rule_label_counts']}",
                    f"- Rule outcomes: {report['rule_outcome_counts']}",
                    f"- Cohen's kappa status: `{kappa_status}`"]
    if label_kappa is not None:
        report_lines.append(f"- Cohen's kappa (labels): {label_kappa:.6f} over {len(common)} sessions")
    else:
        report_lines.append("- Cohen's kappa is intentionally not fabricated; supply two independent reviewer CSVs.")
    if report["evidence_errors"]:
        report_lines += ["", "## Evidence errors", ""] + [f"- {error}" for error in report["evidence_errors"]]
    (output_dir / "validation_report.md").write_text("\n".join(report_lines) + "\n", encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=REPO / "dataset/labels/manifest.csv")
    parser.add_argument("--capture-log", type=Path, default=REPO / "dataset/labels/hardware_capture_log.csv")
    parser.add_argument("--physical-captures", type=Path, default=REPO / "traffic/pcaps")
    parser.add_argument("--simulator-sessions", type=Path, default=REPO / "dataset/processed/hardware_simulator/sessions.csv")
    parser.add_argument("--simulator-results", type=Path, default=REPO / "dataset/processed/hardware_simulator/attacks")
    parser.add_argument("--simulator-captures", type=Path, default=REPO / "traffic/pcaps/hardware_simulator")
    parser.add_argument("--reviewer-a", type=Path)
    parser.add_argument("--reviewer-b", type=Path)
    parser.add_argument("--output-dir", type=Path, default=REPO / "dataset/processed/hardware_validation")
    args = parser.parse_args(argv)
    report = validate(manifest=args.manifest, capture_log=args.capture_log,
                      physical_captures=args.physical_captures,
                      simulator_sessions=args.simulator_sessions, simulator_results=args.simulator_results,
                      simulator_captures=args.simulator_captures, reviewer_a=args.reviewer_a,
                      reviewer_b=args.reviewer_b, output_dir=args.output_dir)
    print(json.dumps(report, sort_keys=True))
    return 0 if not report["evidence_errors"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
