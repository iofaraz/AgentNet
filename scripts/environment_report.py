"""Write a safe, machine-readable AgentNet environment report."""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PACKAGE_NAMES = (
    "mcp", "a2a-sdk", "fastapi", "uvicorn", "httpx", "pandas", "numpy",
    "scipy", "pyarrow", "scapy", "pyshark", "scikit-learn", "xgboost",
    "torch", "shap", "pytest",
)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def git_value(*args: str) -> str:
    try:
        result = subprocess.run(
            ["git", *args], cwd=REPO, capture_output=True, text=True,
            check=True, timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return "unavailable"
    return result.stdout.strip() or "unavailable"


def package_versions() -> dict[str, str]:
    versions: dict[str, str] = {}
    for name in PACKAGE_NAMES:
        try:
            versions[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            versions[name] = "not-installed"
    return versions


def torch_info() -> dict[str, object]:
    try:
        import torch  # type: ignore
    except Exception as exc:
        return {"installed": False, "error_type": type(exc).__name__}
    return {
        "installed": True,
        "version": getattr(torch, "__version__", "unknown"),
        "cuda_available": bool(torch.cuda.is_available()),
        "cuda_version": getattr(torch.version, "cuda", None),
        "device_count": int(torch.cuda.device_count()) if torch.cuda.is_available() else 0,
    }


def build_report() -> dict[str, object]:
    requirements = REPO / "requirements.txt"
    return {
        "schema_version": "agentnet-environment-1",
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="milliseconds"),
        "repository": "AgentNet",
        "release_target": "agentnet-expanded-v2",
        "git": {
            "commit": git_value("rev-parse", "HEAD"),
            "branch": git_value("branch", "--show-current"),
            "dirty": git_value("status", "--porcelain") != "",
        },
        "python": {
            "version": platform.python_version(),
            "implementation": platform.python_implementation(),
            "executable": sys.executable,
        },
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "processor": platform.processor() or "unknown",
        },
        "tools": {
            "tshark": shutil.which("tshark") or "not-found",
            "dumpcap": shutil.which("dumpcap") or "not-found",
        },
        "dependencies": {
            "requirements_file": str(requirements.relative_to(REPO)),
            "requirements_sha256": sha256(requirements),
            "installed_versions": package_versions(),
        },
        "pytorch": torch_info(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="JSON output path")
    args = parser.parse_args(argv)
    output = args.output if args.output.is_absolute() else REPO / args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(build_report(), indent=2) + "\n", encoding="utf-8")
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
