"""Verify existing hardware session metadata and captures without modifying them.

Run from the repository root before collecting new hardware sessions.  The
command deliberately treats an empty hardware dataset as an error unless
``--allow-empty`` is supplied, which makes it useful both for pre-collection
checks and for auditing a copied Pi/SD-card dataset.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import manifest

REPO = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST = REPO / "dataset" / "labels" / "manifest.csv"
DEFAULT_CAPTURE_LOG = REPO / "dataset" / "labels" / "hardware_capture_log.csv"
DEFAULT_CAPTURE_DIR = REPO / "traffic" / "pcaps"
PACKET_EVIDENCE = re.compile(r"(?:^|[; ])packets_captured=(\d+)(?:;|$)")
DROP_EVIDENCE = re.compile(r"(?:^|[; ])packets_dropped=(\d+)(?:;|$)")


@dataclass
class Audit:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    hardware_rows: int = 0
    valid_rows: int = 0
    excluded_rows: int = 0

    @property
    def ok(self) -> bool:
        return not self.errors


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8-sig") as stream:
        return list(csv.DictReader(stream))


def _capinfos(path: Path) -> tuple[bool, str]:
    executable = shutil.which("capinfos")
    if not executable:
        return True, "capinfos unavailable; PCAPNG header checked"
    try:
        result = subprocess.run(
            [executable, str(path)], capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"capinfos failed: {type(exc).__name__}"
    return result.returncode == 0, result.stderr.strip() or "readable"


def audit(*, manifest_path: Path = DEFAULT_MANIFEST,
          capture_log_path: Path = DEFAULT_CAPTURE_LOG,
          capture_dir: Path = DEFAULT_CAPTURE_DIR,
          allow_empty: bool = False,
          require_packet_evidence: bool = True) -> Audit:
    report = Audit()
    if not manifest_path.is_file():
        report.errors.append(f"manifest is missing: {manifest_path}")
        return report
    rows, manifest_report = manifest.load(manifest_path)
    report.errors.extend(manifest_report.errors)
    hardware = [row for row in rows if row.get("environment") == "Hardware"]
    report.hardware_rows = len(hardware)
    if not hardware:
        message = "no Hardware rows found in the manifest"
        (report.warnings if allow_empty else report.errors).append(message)
        return report
    if not capture_log_path.is_file():
        report.errors.append(f"hardware capture log is missing: {capture_log_path}")
        return report

    log_rows = _read_csv(capture_log_path)
    by_id: dict[str, dict[str, str]] = {}
    for index, row in enumerate(log_rows, start=2):
        sid = row.get("session_id", "")
        if sid in by_id:
            report.errors.append(f"capture log line {index}: duplicate session_id {sid}")
        by_id[sid] = row

    manifest_ids = {row["session_id"] for row in hardware}
    for row in hardware:
        sid = row["session_id"]
        log = by_id.get(sid)
        if log is None:
            report.errors.append(f"{sid}: missing hardware capture-log row")
            continue
        status = log.get("status", "")
        if status not in {"valid", "excluded"}:
            report.errors.append(f"{sid}: invalid capture status {status!r}")
            continue
        if status == "excluded":
            report.errors.append(f"{sid}: excluded capture must not be in the manifest")
            continue
        report.valid_rows += 1
        capture_name = row.get("capture_file", "")
        if log.get("capture_file") != capture_name:
            report.errors.append(f"{sid}: manifest and capture log name different files")
        path = capture_dir / capture_name
        if not path.is_file():
            report.errors.append(f"{sid}: missing capture {path}")
            continue
        with path.open("rb") as stream:
            if stream.read(4) != b"\x0a\x0d\x0d\x0a":
                report.errors.append(f"{sid}: not a PCAPNG file: {path}")
        readable, detail = _capinfos(path)
        if not readable:
            report.errors.append(f"{sid}: {detail}")
        expected = log.get("sha256", "").lower()
        actual = _sha256(path)
        if not expected or expected != actual:
            report.errors.append(f"{sid}: SHA-256 does not match hardware capture log")
        notes = log.get("notes") or ""
        if require_packet_evidence:
            captured = PACKET_EVIDENCE.search(notes)
            dropped = DROP_EVIDENCE.search(notes)
            if not captured or not dropped:
                report.errors.append(f"{sid}: notes lack packets_captured/packets_dropped evidence")
            elif int(captured[1]) <= 0 or int(dropped[1]) != 0:
                report.errors.append(f"{sid}: packet evidence is empty or reports drops")

    extra_valid = {sid for sid, row in by_id.items() if row.get("status") == "valid"} - manifest_ids
    if extra_valid:
        report.errors.append(f"valid capture-log rows without manifest rows: {len(extra_valid)}")
    report.excluded_rows = sum(row.get("status") == "excluded" for row in log_rows)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--capture-log", type=Path, default=DEFAULT_CAPTURE_LOG)
    parser.add_argument("--capture-dir", type=Path, default=DEFAULT_CAPTURE_DIR)
    parser.add_argument("--allow-empty", action="store_true")
    parser.add_argument("--no-packet-evidence", action="store_true",
                        help="do not require packet/drop counts in capture notes")
    args = parser.parse_args(argv)
    result = audit(manifest_path=args.manifest, capture_log_path=args.capture_log,
                   capture_dir=args.capture_dir, allow_empty=args.allow_empty,
                   require_packet_evidence=not args.no_packet_evidence)
    print(f"hardware rows: {result.hardware_rows}; valid: {result.valid_rows}; excluded: {result.excluded_rows}")
    for warning in result.warnings:
        print(f"WARNING: {warning}")
    for error in result.errors:
        print(f"ERROR: {error}")
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
