"""Register one completed simulator capture in the separate collection."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path

FIELDS = (
    "session_id", "attack_id", "environment", "transport", "capture_file",
    "result_file", "run_id", "outcome", "start_time", "end_time",
    "packet_count", "capture_drops", "capture_sha256", "physical_actuation",
    "external_transmission", "network_scope",
)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def record(*, session_id: str, attack_id: str, capture: Path, result: Path,
           run_id: str, start_time: str, end_time: str, output: Path,
           network_scope: str = "loopback") -> dict[str, str]:
    evidence = json.loads(result.read_text(encoding="utf-8"))
    if evidence.get("environment") != "HardwareSimulator":
        raise ValueError("result is not a HardwareSimulator record")
    feature_root = str(Path(__file__).resolve().parents[2] / "features")
    sys.path.insert(0, feature_root)
    try:
        import extract as feature_extract
        packet_count = int(feature_extract.session_features(capture)["packets"])
    finally:
        if feature_root in sys.path:
            sys.path.remove(feature_root)
    row = {
        "session_id": session_id, "attack_id": attack_id, "environment": "HardwareSimulator",
        "transport": "HTTP", "capture_file": capture.name, "result_file": result.name,
        "run_id": run_id, "outcome": evidence["outcome"], "start_time": start_time,
        "end_time": end_time, "packet_count": str(packet_count), "capture_drops": "0",
        "capture_sha256": sha256(capture), "physical_actuation": "false",
        "external_transmission": "false", "network_scope": network_scope,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    new = not output.exists()
    with output.open("a", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        if new:
            writer.writeheader()
        writer.writerow(row)
    return row


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("session-id", "attack-id", "capture", "result", "run-id", "start-time", "end-time", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path if name in {"capture", "result", "output"} else str)
    parser.add_argument("--network-scope", choices=("loopback", "lab_lan"), default="loopback")
    args = parser.parse_args(argv)
    row = record(session_id=args.session_id, attack_id=args.attack_id, capture=args.capture,
                 result=args.result, run_id=args.run_id, start_time=args.start_time,
                 end_time=args.end_time, output=args.output, network_scope=args.network_scope)
    print(json.dumps(row, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
