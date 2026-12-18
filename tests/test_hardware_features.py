from pathlib import Path

import pandas as pd
import pytest

from scripts import extract_hardware_features as hf
from scripts import evaluate_hardware_shift as ev


def test_hardware_feature_schema_matches_release_contract():
    assert len(hf.NUMERIC) == 65
    assert len(set(hf.NUMERIC)) == 65
    assert hf.OUTPUT_COLUMNS[:12] == hf.extract.META_FINAL


def test_extract_rejects_hash_mismatch(tmp_path):
    manifest = tmp_path / "manifest.csv"
    log = tmp_path / "hardware.csv"
    capture = tmp_path / "mcp_benign_hardware_999.pcapng"
    capture.write_bytes(b"\x0a\x0d\x0d\x0a")
    row = {key: "" for key in hf.manifest.COLUMNS}
    row.update({"session_id": "MCP-H-B0001", "label": "Benign", "attack_id": "AT-00",
                "protocol": "MCP", "transport": "HTTP", "environment": "Hardware",
                "capture_file": "mcp_benign_hardware_999.pcapng", "outcome": "N/A", "start_time": "2026-01-01T00:00:00+00:00",
                "end_time": "2026-01-01T00:00:01+00:00", "run_id": "H-01", "attack_variant": "N/A"})
    with manifest.open("w", newline="", encoding="utf-8") as stream:
        writer = __import__("csv").DictWriter(stream, fieldnames=hf.manifest.COLUMNS)
        writer.writeheader(); writer.writerow(row)
    with log.open("w", newline="", encoding="utf-8") as stream:
        writer = __import__("csv").DictWriter(stream, fieldnames=["session_id", "capture_file", "sha256", "status", "reason", "capture_start", "capture_stop", "notes"])
        writer.writeheader(); writer.writerow({"session_id": "MCP-H-B0001", "capture_file": "mcp_benign_hardware_999.pcapng", "sha256": "0" * 64, "status": "valid"})
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        hf.build(manifest, log, tmp_path, tmp_path / "out")


def test_shift_evaluation_keeps_run_groups(tmp_path):
    columns = ["session_id", "run_id", "label", "protocol", "transport", "environment", "f"]
    hw = pd.DataFrame([["h1", "H-01", "Benign", "MCP", "HTTP", "Hardware", 1],
                       ["h2", "H-02", "Benign", "MCP", "HTTP", "Hardware", 3]], columns=columns)
    sw = pd.DataFrame([["s1", "S-01", "Benign", "MCP", "HTTP", "Software", 2],
                       ["s2", "S-02", "Benign", "MCP", "HTTP", "Software", 2]], columns=columns)
    hp, sp = tmp_path / "hardware.csv", tmp_path / "software.csv"
    hw.to_csv(hp, index=False); sw.to_csv(sp, index=False)
    result = ev.evaluate(hp, sp, tmp_path / "out")
    assert result["hardware_runs"] == 2
    assert (tmp_path / "out/domain_shift_run_summary.csv").is_file()
