from __future__ import annotations

from hardware_testbed.config import Settings
from hardware_testbed.preflight import CONFIRMATION, run


def _settings() -> Settings:
    return Settings(
        esp32_url="http://192.168.10.205",
        esp32_token="device",
        operator_token="operator",
        viewer_token="viewer",
        lab_cidr="192.168.10.0/24",
        expected_esp32_ip="192.168.10.205",
    )


def _fake_snapshot(_settings):
    return {
        "health": {"ok": True},
        "devices": [{"id": "dht22-lab"}, {"id": "led-lab"}],
    }


def test_preflight_requires_explicit_live_confirmation(monkeypatch):
    monkeypatch.setattr("hardware_testbed.preflight.snapshot", _fake_snapshot)
    monkeypatch.setattr("hardware_testbed.preflight.socket.getaddrinfo", lambda *_args: [(None, None, None, None, ("192.168.10.205", 80))])
    monkeypatch.setattr("hardware_testbed.preflight.shutil.which", lambda name: f"/usr/bin/{name}")
    report = run(_settings(), confirmation="", require_capture_tools=True)
    assert not report.ok
    assert any(check.name == "operator_confirmation" and not check.ok for check in report.checks)


def test_preflight_passes_only_for_in_lab_confirmed_device(monkeypatch):
    monkeypatch.setattr("hardware_testbed.preflight.snapshot", _fake_snapshot)
    monkeypatch.setattr("hardware_testbed.preflight.socket.getaddrinfo", lambda *_args: [(None, None, None, None, ("192.168.10.205", 80))])
    monkeypatch.setattr("hardware_testbed.preflight.shutil.which", lambda name: f"/usr/bin/{name}")
    report = run(_settings(), confirmation=CONFIRMATION, require_capture_tools=True)
    assert report.ok, report.checks


def test_preflight_rejects_device_outside_declared_lab(monkeypatch):
    monkeypatch.setattr("hardware_testbed.preflight.snapshot", _fake_snapshot)
    monkeypatch.setattr("hardware_testbed.preflight.socket.getaddrinfo", lambda *_args: [(None, None, None, None, ("8.8.8.8", 80))])
    monkeypatch.setattr("hardware_testbed.preflight.shutil.which", lambda name: f"/usr/bin/{name}")
    report = run(_settings(), confirmation=CONFIRMATION, require_capture_tools=True)
    assert not report.ok
    assert any(check.name == "esp32_address_scope" and not check.ok for check in report.checks)
