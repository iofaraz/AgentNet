from __future__ import annotations

import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from hardware_testbed.audit import DeviceAudit
from hardware_testbed.config import Settings
from hardware_testbed.esp32 import ESP32Client
from hardware_testbed.gateway import create_server
from hardware_testbed.sessions import next_session_id, record_session


def test_settings_default_to_lan_bind_and_load_env(monkeypatch):
    monkeypatch.setenv("AGENTNET_MCP_HOST", "0.0.0.0")
    monkeypatch.setenv("AGENTNET_MCP_PORT", "8123")
    monkeypatch.setenv("AGENTNET_ESP32_TOKEN", "test-token")
    settings = Settings.from_env()
    assert settings.mcp_host == "0.0.0.0"
    assert settings.mcp_port == 8123
    assert settings.esp32_token == "test-token"


def test_adapter_sends_token_and_payload(monkeypatch):
    observed = {}

    class Response:
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self): return b'{"ok":true,"device_id":"led-lab","on":true}'

    def fake_urlopen(request, timeout):
        observed["url"] = request.full_url
        observed["token"] = request.get_header("X-agentnet-device-token")
        observed["body"] = json.loads(request.data)
        observed["timeout"] = timeout
        return Response()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    client = ESP32Client("http://192.168.10.20", "secret-test", 1.5)
    result = client.set_led("led-lab", True, "green")
    assert observed == {
        "url": "http://192.168.10.20/api/led", "token": "secret-test",
        "body": {"device_id": "led-lab", "on": True, "color": "green"}, "timeout": 1.5,
    }
    assert result["on"] is True


def test_adapter_fails_closed_without_token():
    with pytest.raises(ValueError, match="AGENTNET_ESP32_TOKEN"):
        ESP32Client("http://192.168.10.20", "")


def test_gateway_registers_shared_device_tool_names_and_arguments(tmp_path):
    class FakeClient:
        pass

    server = create_server(
        Settings(esp32_token="device", operator_token="operator", viewer_token="viewer"),
        client=FakeClient(), audit=DeviceAudit(tmp_path / "audit.jsonl"),
    )
    tools = server._tool_manager._tools
    assert set(tools) == {"list_devices", "read_sensor", "set_led"}
    assert list(tools["read_sensor"].parameters["properties"]) == ["sensor_id"]
    assert set(tools["set_led"].parameters["properties"]) == {"device_id", "on", "color"}


def test_hardware_ids_follow_contract_and_never_reuse(tmp_path, monkeypatch):
    manifest_module = SimpleNamespace(
        PROTOCOLS={"MCP", "A2A"}, ATTACKS={"AT-00": ("Benign", None), "AT-07": ("Actuation", None)},
        load=lambda path: ([], SimpleNamespace(errors=[])),
    )
    monkeypatch.setattr("hardware_testbed.sessions._manifest_module", lambda: manifest_module)
    monkeypatch.setattr("hardware_testbed.sessions.CAPTURE_LOG_PATH", tmp_path / "hardware_capture_log.csv")
    monkeypatch.setattr("hardware_testbed.sessions.REPO", tmp_path)
    (tmp_path / "traffic" / "pcaps").mkdir(parents=True)
    (tmp_path / "traffic" / "pcaps" / "mcp_at07_hardware_001.pcapng").touch()
    sid, capture_name = next_session_id("MCP", "AT-07", tmp_path / "manifest.csv")
    assert sid == "MCP-H-AT07-0002"
    assert capture_name == "mcp_at07_hardware_002.pcapng"


def test_record_session_appends_contract_row_and_hash(tmp_path, monkeypatch):
    monkeypatch.setattr("hardware_testbed.sessions._manifest_module", lambda: __import__("manifest"))
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    from hardware_testbed import sessions

    capture = tmp_path / "mcp_benign_hardware_001.pcapng"
    capture.write_bytes(b"test pcap bytes")
    manifest_path = tmp_path / "manifest.csv"
    log_path = tmp_path / "hardware_capture_log.csv"
    stamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    result = sessions.record_session(
        session_id="MCP-H-B0001", protocol="MCP", attack_id="AT-00",
        capture_file=capture.name, capture_path=capture, start_time=stamp, end_time=stamp,
        manifest_path=manifest_path, capture_log_path=log_path,
    )
    with manifest_path.open(newline="", encoding="utf-8") as stream:
        row = next(csv.DictReader(stream))
    assert row["session_id"] == "MCP-H-B0001"
    assert row["environment"] == "Hardware"
    assert row["transport"] == "HTTP"
    assert result["sha256"] == __import__("hashlib").sha256(b"test pcap bytes").hexdigest()
    assert log_path.exists()
