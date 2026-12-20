"""Compare hardware-simulator tool lists with approved and preceding baselines."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent


def digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def observed_tools(result: dict[str, Any]) -> dict[str, Any] | None:
    observed = result.get("evidence", {}).get("observed")
    return observed if isinstance(observed, dict) and observed and all(isinstance(k, str) for k in observed) else None


def compare(current: dict[str, Any], baseline: dict[str, Any], preceding: dict[str, Any] | None) -> dict[str, Any]:
    current_names, baseline_names = set(current), set(baseline)
    preceding_names = set(preceding or {})
    return {
        "current_tool_names": ";".join(sorted(current_names)),
        "baseline_tool_names": ";".join(sorted(baseline_names)),
        "preceding_tool_names": ";".join(sorted(preceding_names)),
        "added_vs_baseline": ";".join(sorted(current_names - baseline_names)),
        "removed_vs_baseline": ";".join(sorted(baseline_names - current_names)),
        "added_vs_preceding": ";".join(sorted(current_names - preceding_names)) if preceding else "",
        "removed_vs_preceding": ";".join(sorted(preceding_names - current_names)) if preceding else "",
        "metadata_hash": digest(current),
        "baseline_metadata_hash": digest(baseline),
        "metadata_changed_vs_baseline": str(digest(current) != digest(baseline)).lower(),
        "metadata_changed_vs_preceding": str(bool(preceding and digest(current) != digest(preceding))).lower(),
    }


def build(results_dir: Path, output: Path) -> dict[str, int]:
    results = []
    for path in sorted(results_dir.glob("SIM-H-*.json")):
        result = json.loads(path.read_text(encoding="utf-8"))
        result["_path"] = path
        results.append(result)
    def is_registry(result: dict[str, Any]) -> bool:
        return result.get("attack_id") == "AT-01" or result.get("scenario_attack_id") == "AT-01"

    approved = [result for result in results if is_registry(result) and result.get("attack_id") == "AT-00" and observed_tools(result)]
    baseline_by_service: dict[str, dict[str, Any]] = {}
    for result in approved:
        baseline_by_service.setdefault(result.get("service_url", ""), observed_tools(result))
    rows = []
    eligible = 0
    changed = 0
    for result in results:
        current = observed_tools(result) if is_registry(result) else None
        service = result.get("service_url", "")
        baseline = baseline_by_service.get(service)
        prior = [candidate for candidate in results
                 if is_registry(candidate) and candidate.get("service_url") == service
                 and candidate.get("created_at", "") < result.get("created_at", "")
                 and candidate.get("attack_id") == "AT-00" and observed_tools(candidate)]
        preceding = observed_tools(sorted(prior, key=lambda item: item.get("created_at", ""))[-1]) if prior else None
        row = {"session_id": result["_path"].stem, "service_url": service,
               "attack_id": result.get("attack_id", ""),
               "scenario_attack_id": result.get("scenario_attack_id", result.get("attack_id", "")),
               "eligible": "false", "reason": "not_tool_registry_scenario" if not is_registry(result) else "no_tool_list_in_result"}
        if current and baseline:
            row.update(compare(current, baseline, preceding))
            row["eligible"] = "true"
            row["reason"] = "compared_with_approved_baseline"
            eligible += 1
            changed += row["metadata_changed_vs_baseline"] == "true"
        rows.append(row)
    output.parent.mkdir(parents=True, exist_ok=True)
    fields = sorted({key for row in rows for key in row})
    with output.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields); writer.writeheader(); writer.writerows(rows)
    return {"sessions": len(rows), "eligible_toollist_sessions": eligible, "metadata_changed": changed}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results-dir", type=Path, default=REPO / "dataset/processed/hardware_simulator/attacks")
    parser.add_argument("--output", type=Path, default=REPO / "dataset/processed/hardware_simulator/tool_list_analysis.csv")
    args = parser.parse_args(argv)
    print(json.dumps(build(args.results_dir, args.output), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
