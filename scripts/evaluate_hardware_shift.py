"""Run a run-aware, descriptive software-to-hardware domain-shift screen.

The comparison is restricted to benign MCP/HTTP software sessions. It does
not fit an IDS, retrain a model, or perform a row-level split. Hardware
collection runs are retained as groups and the report includes per-run
feature means so the small sample is not presented as independent evidence.
"""

from __future__ import annotations

import argparse
import csv
import math
from pathlib import Path

import numpy as np
import pandas as pd

REPO = Path(__file__).resolve().parent.parent
DEFAULT_HARDWARE = REPO / "dataset/processed/release/agentnet-hardware-v1/features.csv"
DEFAULT_SOFTWARE = REPO / "dataset/processed/release/agentnet-software-v1/sessions.csv"
DEFAULT_OUTPUT = REPO / "dataset/processed/hardware_evaluation"
META = {"session_id", "run_id", "capture_file", "label", "class_label", "attack_id",
        "attack_variant", "outcome", "protocol", "transport", "environment", "kind",
        "start_time", "end_time", "method_sequence"}


def _iqr(values: np.ndarray) -> float:
    return float(np.percentile(values, 75) - np.percentile(values, 25)) if len(values) else 0.0


def evaluate(hardware_path: Path, software_path: Path, output_dir: Path) -> dict:
    hw = pd.read_csv(hardware_path, keep_default_na=False)
    sw = pd.read_csv(software_path, keep_default_na=False)
    sw = sw[(sw["label"] == "Benign") & (sw["protocol"] == "MCP") &
            (sw["transport"] == "HTTP") & (sw["environment"] == "Software")].copy()
    if hw.empty or sw.empty:
        raise ValueError("both hardware and protocol-matched software samples are required")
    if hw["run_id"].nunique() < 2:
        raise ValueError("hardware comparison requires at least two collection runs")
    numeric = [column for column in hw.columns if column not in META]
    missing = [column for column in numeric if column not in sw.columns]
    if missing:
        raise ValueError(f"software release lacks features: {missing}")
    if any(not pd.api.types.is_numeric_dtype(hw[column]) for column in numeric):
        raise ValueError("hardware numeric feature selection found a non-numeric column")

    output_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    software_values = {column: sw[column].astype(float).to_numpy() for column in numeric}
    for column in numeric:
        s = software_values[column]
        h = hw[column].astype(float).to_numpy()
        s_mean, h_mean = float(np.mean(s)), float(np.mean(h))
        s_std, h_std = float(np.std(s)), float(np.std(h))
        pooled = math.sqrt((s_std * s_std + h_std * h_std) / 2)
        s_iqr = _iqr(s)
        rows.append({"feature": column, "software_n": len(s), "hardware_n": len(h),
                     "software_mean": s_mean, "hardware_mean": h_mean,
                     "software_median": float(np.median(s)), "hardware_median": float(np.median(h)),
                     "software_iqr": s_iqr, "hardware_iqr": _iqr(h),
                     "mean_difference": h_mean - s_mean,
                     "standardized_mean_difference": (h_mean - s_mean) / pooled if pooled else 0.0,
                     "median_shift_over_software_iqr": (float(np.median(h)) - float(np.median(s))) / s_iqr
                     if s_iqr else 0.0,
                     "software_constant": int(s_std == 0), "hardware_constant": int(h_std == 0)})
    summary = pd.DataFrame(rows)
    summary["abs_standardized_mean_difference"] = summary["standardized_mean_difference"].abs()
    summary = summary.sort_values(["abs_standardized_mean_difference", "feature"], ascending=[False, True])
    summary.to_csv(output_dir / "domain_shift_feature_summary.csv", index=False)

    run_rows = []
    for run_id, part in hw.groupby("run_id", sort=True):
        row = {"run_id": run_id, "sessions": len(part)}
        for column in numeric:
            row[f"{column}_mean"] = float(part[column].mean())
        run_rows.append(row)
    pd.DataFrame(run_rows).to_csv(output_dir / "domain_shift_run_summary.csv", index=False)

    largest = summary.head(10)
    lines = ["# Preliminary hardware domain-shift evaluation", "",
             "This is a descriptive, run-aware comparison. It does not retrain an IDS, fit a domain classifier, or establish hardware detection performance.", "",
             f"- Software reference: {len(sw)} benign MCP/HTTP sessions from {sw['run_id'].nunique()} runs.",
             f"- Hardware sample: {len(hw)} benign MCP/HTTP sessions from {hw['run_id'].nunique()} runs ({', '.join(sorted(hw['run_id'].unique()))}).",
             f"- Numeric features compared: {len(numeric)}.",
             "- Hardware rows remain grouped by collection run; no random row-level split was used.",
             "", "## Largest standardized mean differences", "", "| Feature | SMD | Software median | Hardware median |", "|---|---:|---:|---:|"]
    for _, row in largest.iterrows():
        lines.append(f"| `{row['feature']}` | {row['standardized_mean_difference']:.3f} | {row['software_median']:.3f} | {row['hardware_median']:.3f} |")
    lines += ["", "## Interpretation boundary", "",
              "Large shifts can reflect the physical gateway, ESP32 HTTP leg, read-only workflow mix, or the small number of hardware runs. They are not evidence of attacks or model failure. A later evaluation may use these features for a pre-registered cross-domain experiment, but it must keep complete collection runs separated and must not alter the software release.", ""]
    (output_dir / "domain_shift_report.md").write_text("\n".join(lines), encoding="utf-8")
    return {"software_sessions": len(sw), "hardware_sessions": len(hw),
            "software_runs": int(sw["run_id"].nunique()), "hardware_runs": int(hw["run_id"].nunique()),
            "features": len(numeric), "top_features": largest["feature"].tolist()}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hardware", type=Path, default=DEFAULT_HARDWARE)
    parser.add_argument("--software", type=Path, default=DEFAULT_SOFTWARE)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)
    result = evaluate(args.hardware, args.software, args.output_dir)
    print(f"compared {result['hardware_sessions']} hardware sessions against {result['software_sessions']} software sessions across {result['features']} features")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
