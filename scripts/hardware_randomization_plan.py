"""Create a reproducible hardware-simulator randomization plan."""

from __future__ import annotations

import argparse
import csv
import random
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def build(output: Path, seed: int = 20261220, count: int = 20) -> None:
    rng = random.Random(seed)
    ports = list(range(18000, 19000)); rng.shuffle(ports)
    wording = ("standard", "concise", "descriptive", "alternate")
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="", encoding="utf-8") as stream:
        fields = ["planned_session", "seed", "port", "padding_bytes", "wording_variant", "delay_ms"]
        writer = csv.DictWriter(stream, fieldnames=fields); writer.writeheader()
        for index in range(count):
            writer.writerow({"planned_session": f"SIM-PLAN-{index + 1:04d}", "seed": seed,
                             "port": ports[index], "padding_bytes": rng.choice((0, 32, 64, 128, 256)),
                             "wording_variant": rng.choice(wording), "delay_ms": rng.choice((0, 25, 50, 100))})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=REPO / "dataset/processed/hardware_simulator/randomization_plan.csv")
    parser.add_argument("--seed", type=int, default=20261220)
    parser.add_argument("--count", type=int, default=20)
    args = parser.parse_args(argv)
    build(args.output, args.seed, args.count)
    print(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
