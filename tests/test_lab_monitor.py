from fastapi.testclient import TestClient

from backend.main import app


client = TestClient(app)


def test_health_endpoint():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_demo_scan_and_diagnostics():
    response = client.put(
        "/api/settings",
        json={
            "gateway": "192.168.10.1",
            "subnet": "192.168.10.0/24",
            "scan_interval": 10,
            "demo_mode": True,
            "discovery_range": "192.168.10.1-192.168.10.254",
        },
    )
    assert response.status_code == 200

    response = client.post("/api/scan")
    assert response.status_code == 200
    devices = response.json()["devices"]
    assert len(devices) >= 4
    assert all(device["demo"] for device in devices)

    response = client.post("/api/diagnostics")
    assert response.status_code == 200
    assert len(response.json()["results"]) == 8
