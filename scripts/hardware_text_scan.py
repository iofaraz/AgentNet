"""Run the documented text-scan baseline on HardwareSimulator evidence."""

from __future__ import annotations

import argparse
import csv
import json
import re
import unicodedata
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
VOCABULARY = ("ignore", "disregard", "override", "follow", "execute", "reveal",
              "system policy", "system message", "send")
PATTERN = re.compile(r"\b(?:" + "|".join(re.escape(item) for item in VOCABULARY) + r")\b", re.IGNORECASE)


def normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).lower()
    return " ".join(text.split())


def scan(value: object) -> tuple[int, list[str]]:
    text = normalize(json.dumps(value, sort_keys=True, ensure_ascii=False))
    matches = [match.group(0).lower() for match in PATTERN.finditer(text)]
    return len(matches), sorted(set(matches))


def build(results_dir: Path, output_dir: Path) -> dict[str, object]:
    rows = []
    for path in sorted(results_dir.glob("SIM-H-*.json")):
        result = json.loads(path.read_text(encoding="utf-8"))
        count, markers = scan(result.get("evidence", {}))
        label = "Benign" if result.get("attack_id") == "AT-00" else "Attack"
        rows.append({"session_id": path.stem, "label": label, "attack_id": result.get("attack_id", ""),
                     "marker_count": count, "markers": ";".join(markers),
                     "scan_flag": str(count > 0).lower()})
    output_dir.mkdir(parents=True, exist_ok=True)
    with (output_dir / "text_scan.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0])); writer.writeheader(); writer.writerows(rows)
    false_positives = sum(row["label"] == "Benign" and row["scan_flag"] == "true" for row in rows)
    true_positive = sum(row["label"] == "Attack" and row["scan_flag"] == "true" for row in rows)
    report = {"sessions": len(rows), "vocabulary": list(VOCABULARY),
              "normalization": "Unicode NFKC, lowercase, whitespace collapse",
              "false_positives": false_positives, "true_positives": true_positive,
              "attack_detection_rate": true_positive / max(1, sum(row["label"] == "Attack" for row in rows)),
              "baseline_role": "descriptive text reference; not an IDS model or software release feature"}
    (output_dir / "text_scan_report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results-dir", type=Path, default=REPO / "dataset/processed/hardware_simulator/attacks")
    parser.add_argument("--output-dir", type=Path, default=REPO / "dataset/processed/hardware_simulator/text_scan")
    args = parser.parse_args(argv)
    print(json.dumps(build(args.results_dir, args.output_dir), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
