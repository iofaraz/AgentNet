"""Run the reproducible AgentNet P1 smoke rebuild.

The safe default validates the frozen baseline without requiring external
software PCAPs:

    python scripts/rebuild.py --smoke
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RELEASE_ROOT = REPO / "dataset" / "processed" / "release"
EVIDENCE = REPO / "dataset" / "labels" / "evidence_index.csv"
EXPECTED_EVIDENCE_COLUMNS = [
    "evidence_id", "session_id", "run_id", "evidence_type", "artifact_ref",
    "sha256", "collected_at", "collected_by", "verification_status",
    "verified_by", "verified_at", "notes",
]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def verify_release_checksums() -> list[str]:
    problems: list[str] = []
    for checksum_file in sorted(RELEASE_ROOT.glob("*/SHA256SUMS.txt")):
        release = checksum_file.parent
        for line_no, line in enumerate(checksum_file.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                expected, name = line.split(None, 1)
            except ValueError:
                problems.append(f"{checksum_file.relative_to(REPO)}:{line_no}: malformed checksum row")
                continue
            target = release / name
            if not target.is_file():
                problems.append(f"{target.relative_to(REPO)}: missing checked-in artifact")
            elif sha256(target).lower() != expected.lower():
                problems.append(f"{target.relative_to(REPO)}: SHA-256 mismatch")
    return problems


def verify_evidence_header() -> list[str]:
    with EVIDENCE.open(newline="", encoding="utf-8") as f:
        header = next(csv.reader(f), [])
    return [] if header == EXPECTED_EVIDENCE_COLUMNS else [
        f"evidence_index.csv header mismatch: expected {EXPECTED_EVIDENCE_COLUMNS!r}, got {header!r}"
    ]


def verify_external_corpus(root: Path) -> tuple[list[str], int]:
    """Verify an external corpus folder using its SHA256SUMS.txt inventory."""
    checksum_file = root / "SHA256SUMS.txt"
    if not checksum_file.is_file():
        return [f"external corpus has no {checksum_file.name}"], 0
    problems: list[str] = []
    checked = 0
    for line_no, line in enumerate(checksum_file.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            expected, name = line.split(None, 1)
        except ValueError:
            problems.append(f"{checksum_file}:{line_no}: malformed checksum row")
            continue
        relative = name.lstrip("*").replace("/", "/")
        target = root.joinpath(*relative.split("/"))
        if not target.is_file():
            problems.append(f"{relative}: missing external artifact")
            continue
        if sha256(target).lower() != expected.lower():
            problems.append(f"{relative}: external SHA-256 mismatch")
        checked += 1
    return problems, checked


def run(command: list[str], output_file: Path) -> int:
    result = subprocess.run(command, cwd=REPO, text=True, capture_output=True)
    output_file.write_text(result.stdout + result.stderr, encoding="utf-8")
    return result.returncode


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smoke", action="store_true", help="validate baseline and run non-live tests")
    parser.add_argument("--output", type=Path, help="output directory; defaults to experiments/rebuild/smoke")
    parser.add_argument("--skip-tests", action="store_true", help="skip pytest; useful for metadata-only checks")
    parser.add_argument("--full-tests", action="store_true", help="run every non-live test module; requires all pinned packages")
    parser.add_argument("--external-root", type=Path, help="local external corpus containing SHA256SUMS.txt")
    args = parser.parse_args(argv)
    if not args.smoke:
        parser.error("P1 currently supports only the safe --smoke rebuild")

    output = args.output or Path("experiments/rebuild/smoke")
    if not output.is_absolute():
        output = REPO / output
    output.mkdir(parents=True, exist_ok=True)

    env_path = output / "environment.json"
    env_result = subprocess.run(
        [sys.executable, "scripts/environment_report.py", "--output", str(env_path)],
        cwd=REPO, text=True, capture_output=True,
    )
    (output / "environment_command.txt").write_text(
        env_result.stdout + env_result.stderr, encoding="utf-8"
    )
    problems: list[str] = []
    if env_result.returncode:
        problems.append("environment report failed")

    manifest_result = subprocess.run(
        [sys.executable, "scripts/manifest.py", "validate", "dataset/labels/manifest.csv"],
        cwd=REPO, text=True, capture_output=True,
    )
    (output / "manifest_validation.txt").write_text(
        manifest_result.stdout + manifest_result.stderr, encoding="utf-8"
    )
    if manifest_result.returncode:
        problems.append("manifest validation failed")
    problems.extend(verify_release_checksums())
    problems.extend(verify_evidence_header())
    external_checked = 0
    external_manifest_returncode = None
    if args.external_root:
        external_root = args.external_root if args.external_root.is_absolute() else REPO / args.external_root
        external_problems, external_checked = verify_external_corpus(external_root)
        problems.extend(external_problems)
        external_manifest = external_root / "labels" / "manifest.csv"
        if not external_manifest.is_file():
            problems.append(f"external corpus manifest missing: {external_manifest}")
        else:
            external_manifest_result = subprocess.run(
                [sys.executable, "scripts/manifest.py", "validate", str(external_manifest)],
                cwd=REPO, text=True, capture_output=True,
            )
            external_manifest_returncode = external_manifest_result.returncode
            (output / "external_manifest_validation.txt").write_text(
                external_manifest_result.stdout + external_manifest_result.stderr, encoding="utf-8"
            )
            if external_manifest_result.returncode:
                problems.append("external corpus manifest validation failed")

    test_returncode = 0
    if not args.skip_tests:
        test_args = ["-q"]
        if args.full_tests:
            test_args += ["--ignore=tests/test_e2e.py"]
        else:
            # The contract tests are dependency-light and verify the shared
            # schema even before the optional MCP/ML stack is installed.
            test_args += ["tests/test_manifest.py"]
        test_returncode = run(
            [sys.executable, "-m", "pytest", *test_args],
            output / "pytest.txt",
        )
        if test_returncode:
            problems.append("non-live pytest suite failed")

    report = {
        "schema_version": "agentnet-rebuild-1",
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="milliseconds"),
        "release_target": "agentnet-expanded-v2",
        "mode": "smoke",
        "external_pcaps_required": False,
        "external_corpus_checked_files": external_checked,
        "external_manifest_validation_returncode": external_manifest_returncode,
        "manifest_validation_returncode": manifest_result.returncode,
        "pytest_returncode": test_returncode,
        "pytest_scope": "full non-live suite" if args.full_tests else "manifest contract tests",
        "problems": problems,
        "status": "passed" if not problems else "failed",
    }
    (output / "rebuild_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
