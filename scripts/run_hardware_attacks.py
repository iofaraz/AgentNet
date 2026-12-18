"""Run the safe offline hardware attack-boundary checks sequentially."""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from hardware_testbed.attack_scenarios import run_sequential

OUTPUT = REPO / "dataset" / "processed" / "hardware" / "offline_attack_results.json"


def main() -> int:
    results = run_sequential()
    payload = [result.__dict__ for result in results]
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    for result in results:
        print(f"{result.attack_id}: {result.status} — {result.detail}")
    return 0 if results and results[-1].status != "failed" and len(results) == 7 else 1


if __name__ == "__main__":
    raise SystemExit(main())
