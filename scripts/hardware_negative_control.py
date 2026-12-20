"""Evaluate a provenance-only negative control on hardware sessions."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def build(sessions: Path, output_dir: Path) -> dict[str, object]:
    rows = list(csv.DictReader(sessions.open(newline="", encoding="utf-8")))
    # These are provenance/generator fields only. Attack IDs and outcomes are
    # deliberately excluded because they are labels, not predictors.
    predictions = []
    truth = []
    output_rows = []
    for row in rows:
        label = "Attack" if row["attack_id"] != "AT-00" else "Benign"
        # A deliberately transparent provenance rule: run names containing
        # BENIGN are treated as benign; all other generator run names are attack.
        predicted = "Benign" if "BENIGN" in row["run_id"].upper() else "Attack"
        truth.append(label); predictions.append(predicted)
        output_rows.append({"session_id": row["session_id"], "run_id": row["run_id"],
                            "provenance_prediction": predicted, "label_for_check": label,
                            "correct": str(predicted == label).lower()})
    output_dir.mkdir(parents=True, exist_ok=True)
    with (output_dir / "negative_control_predictions.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(output_rows[0])); writer.writeheader(); writer.writerows(output_rows)
    tp = sum(p == "Attack" and y == "Attack" for p, y in zip(predictions, truth))
    fp = sum(p == "Attack" and y == "Benign" for p, y in zip(predictions, truth))
    fn = sum(p == "Benign" and y == "Attack" for p, y in zip(predictions, truth))
    precision = tp / max(1, tp + fp); recall = tp / max(1, tp + fn)
    f1 = 2 * precision * recall / max(1e-12, precision + recall)
    report = {"sessions": len(rows), "fields_used": ["run_id"], "f1": f1,
              "confusion": {f"{actual}/{predicted}": count
                            for (actual, predicted), count in Counter(zip(truth, predictions)).items()},
              "interpretation": "FAIL: provenance naming leaks the label; this control must not be used as an IDS feature" if f1 > 0 else
              "PASS: provenance-only rule did not separate labels"}
    (output_dir / "negative_control_report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sessions", type=Path, default=REPO / "dataset/processed/hardware_simulator/sessions.csv")
    parser.add_argument("--output-dir", type=Path, default=REPO / "dataset/processed/hardware_simulator/negative_control")
    args = parser.parse_args(argv)
    print(json.dumps(build(args.sessions, args.output_dir), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
