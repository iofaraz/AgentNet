"""Contract-compatible hardware session IDs, manifest rows and capture log."""

from __future__ import annotations

import csv
import argparse
import hashlib
import re
import sys
import json
from datetime import datetime
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
MANIFEST_PATH = REPO / "dataset" / "labels" / "manifest.csv"
CAPTURE_LOG_PATH = REPO / "dataset" / "labels" / "hardware_capture_log.csv"
CAPTURE_COLUMNS = ("session_id", "capture_file", "sha256", "status", "reason", "capture_start", "capture_stop", "notes")


def _manifest_module():
    scripts = str(REPO / "scripts")
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    import manifest

    return manifest


def next_session_id(protocol: str, attack_id: str, manifest_path: Path = MANIFEST_PATH) -> tuple[str, str]:
    """Return a never-reused H session ID and contract-shaped PCAP name."""
    manifest = _manifest_module()
    if protocol not in manifest.PROTOCOLS or attack_id not in manifest.ATTACKS:
        raise ValueError("unknown protocol or attack_id")
    benign = attack_id == "AT-00"
    prefix = f"{protocol}-H-" + ("B" if benign else f"{attack_id.replace('-', '')}-")
    file_prefix = f"{protocol.lower()}_" + ("benign" if benign else attack_id.lower().replace("-", "")) + "_hardware_"
    used_ids: list[int] = []
    if manifest_path.exists():
        rows, report = manifest.load(manifest_path)
        if report.errors:
            raise ValueError("manifest is invalid: " + "; ".join(report.errors[:3]))
        for row in rows:
            sid = row["session_id"]
            if sid.startswith(prefix) and sid[len(prefix):].isdigit():
                used_ids.append(int(sid[len(prefix):]))
    capture_dir = REPO / "traffic" / "pcaps"
    if capture_dir.is_dir():
        pattern = re.compile(re.escape(file_prefix) + r"(\d+)\.pcapng$")
        for path in capture_dir.iterdir():
            match = pattern.fullmatch(path.name)
            if match:
                used_ids.append(int(match.group(1)))
    for log_path in (CAPTURE_LOG_PATH,):
        if log_path.exists():
            with log_path.open(newline="", encoding="utf-8-sig") as stream:
                for row in csv.DictReader(stream):
                    sid = row.get("session_id", "")
                    if sid.startswith(prefix) and sid[len(prefix):].isdigit():
                        used_ids.append(int(sid[len(prefix):]))
    number = max(used_ids, default=0) + 1
    capture_number = number
    while (capture_dir / f"{file_prefix}{capture_number:03d}.pcapng").exists():
        capture_number += 1
    return f"{prefix}{number:04d}", f"{file_prefix}{capture_number:03d}.pcapng"


def record_session(*, session_id: str, protocol: str, attack_id: str, capture_file: str,
                   capture_path: Path, start_time: str, end_time: str, outcome: str = "N/A",
                   run_id: str = "H-PILOT-01", attack_variant: str = "N/A",
                   source_device: str = "agent-client", destination_device: str = "raspberry-pi-mcp",
                   notes: str = "", status: str = "valid", reason: str = "",
                   manifest_path: Path = MANIFEST_PATH, capture_log_path: Path = CAPTURE_LOG_PATH) -> dict[str, str]:
    """Hash a completed capture, log it, and append valid sessions to manifest."""
    manifest = _manifest_module()
    capture_path = Path(capture_path)
    if status not in {"valid", "excluded"}:
        raise ValueError("status must be valid or excluded")
    digest = _sha256(capture_path) if capture_path.is_file() else ""
    if status == "valid" and not digest:
        raise ValueError("a valid session requires an existing capture file")
    if status == "excluded" and not reason.strip():
        raise ValueError("excluded captures require a reason")
    label = "Benign" if attack_id == "AT-00" else "Attack"
    if label == "Benign":
        outcome, attack_variant = "N/A", "N/A"
    if status == "valid":
        row = {
            "session_id": session_id, "label": label, "attack_id": attack_id, "protocol": protocol,
            "transport": "HTTP", "environment": "Hardware", "capture_file": capture_file,
            "outcome": outcome, "start_time": start_time, "end_time": end_time, "run_id": run_id,
            "attack_variant": attack_variant, "source_device": source_device,
            "destination_device": destination_device, "notes": notes,
        }
        manifest.append(manifest_path, row)
    log_row = {
        "session_id": session_id, "capture_file": capture_file, "sha256": digest,
        "status": status, "reason": reason, "capture_start": start_time,
        "capture_stop": end_time, "notes": notes,
    }
    capture_log_path = Path(capture_log_path)
    capture_log_path.parent.mkdir(parents=True, exist_ok=True)
    new = not capture_log_path.exists()
    with capture_log_path.open("a", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=CAPTURE_COLUMNS)
        if new:
            writer.writeheader()
        writer.writerow(log_row)
    return log_row


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="milliseconds")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    reserve = commands.add_parser("reserve", help="suggest the next unused hardware session ID and PCAP name")
    reserve.add_argument("--protocol", choices=("MCP", "A2A"), default="MCP")
    reserve.add_argument("--attack-id", choices=("AT-00", "AT-01", "AT-02", "AT-03", "AT-04", "AT-05", "AT-06", "AT-07"), default="AT-00")
    record = commands.add_parser("record", help="hash a finished PCAP and append its manifest/capture-log rows")
    record.add_argument("--session-id", required=True)
    record.add_argument("--protocol", choices=("MCP", "A2A"), required=True)
    record.add_argument("--attack-id", choices=("AT-00", "AT-01", "AT-02", "AT-03", "AT-04", "AT-05", "AT-06", "AT-07"), required=True)
    record.add_argument("--capture-file", required=True)
    record.add_argument("--start-time", required=True, help="ISO 8601 timestamp with UTC offset and milliseconds")
    record.add_argument("--end-time", required=True, help="ISO 8601 timestamp with UTC offset and milliseconds")
    record.add_argument("--outcome", choices=("N/A", "Success", "Failed"), default="N/A")
    record.add_argument("--run-id", default="H-PILOT-01")
    record.add_argument("--variant", default="N/A")
    record.add_argument("--notes", default="")
    record.add_argument("--status", choices=("valid", "excluded"), default="valid")
    record.add_argument("--reason", default="")
    args = parser.parse_args(argv)
    if args.command == "reserve":
        session_id, capture_file = next_session_id(args.protocol, args.attack_id)
        print(json.dumps({"session_id": session_id, "capture_file": capture_file}))
        return 0
    capture_path = REPO / "traffic" / "pcaps" / args.capture_file
    row = record_session(
        session_id=args.session_id, protocol=args.protocol, attack_id=args.attack_id,
        capture_file=args.capture_file, capture_path=capture_path,
        start_time=args.start_time, end_time=args.end_time, outcome=args.outcome,
        run_id=args.run_id, attack_variant=args.variant, notes=args.notes,
        status=args.status, reason=args.reason,
    )
    print(json.dumps(row))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
