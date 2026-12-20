from __future__ import annotations

import hashlib

import manifest

from hardware_audit import audit


def _manifest_row() -> dict[str, str]:
    return {
        "session_id": "MCP-H-B0003", "label": "Benign", "attack_id": "AT-00",
        "protocol": "MCP", "transport": "HTTP", "environment": "Hardware",
        "capture_file": "mcp_benign_hardware_003.pcapng", "outcome": "N/A",
        "start_time": "2026-12-18T10:00:00.000+05:00",
        "end_time": "2026-12-18T10:00:02.000+05:00", "run_id": "H-DIV-01",
        "attack_variant": "N/A", "source_device": "client", "destination_device": "pi",
        "notes": "profile=sensor",
    }


def test_empty_hardware_dataset_is_explicit(tmp_path):
    path = tmp_path / "manifest.csv"
    manifest.init(path)
    result = audit(manifest_path=path, capture_log_path=tmp_path / "hardware_capture_log.csv",
                   capture_dir=tmp_path / "pcaps", allow_empty=True)
    assert result.ok and result.hardware_rows == 0 and result.warnings


def test_valid_hardware_capture_requires_hash_and_packet_evidence(tmp_path, monkeypatch):
    # This test exercises manifest/hash/packet-note validation.  The fixture is
    # only a minimal magic-header sample, so let the audit's documented
    # capinfos-unavailable fallback handle it instead of depending on whether
    # Wireshark happens to be installed on the test host.
    monkeypatch.setattr("hardware_audit.shutil.which", lambda _name: None)
    manifest_path = tmp_path / "manifest.csv"
    capture_log = tmp_path / "hardware_capture_log.csv"
    capture_dir = tmp_path / "pcaps"
    capture_dir.mkdir()
    capture = capture_dir / "mcp_benign_hardware_003.pcapng"
    capture.write_bytes(b"\x0a\x0d\x0d\x0a" + b"test")
    manifest.append(manifest_path, _manifest_row())
    digest = hashlib.sha256(capture.read_bytes()).hexdigest()
    capture_log.write_text(
        "session_id,capture_file,sha256,status,reason,capture_start,capture_stop,notes\n"
        f"MCP-H-B0003,{capture.name},{digest},valid,,,,"
        "profile=sensor; packets_captured=12; packets_dropped=0\n",
        encoding="utf-8",
    )
    result = audit(manifest_path=manifest_path, capture_log_path=capture_log,
                   capture_dir=capture_dir)
    assert result.ok, result.errors
