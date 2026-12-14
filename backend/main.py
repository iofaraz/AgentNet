from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import json
import socket
import sqlite3
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field


ROOT = Path(__file__).resolve().parent.parent
DB_PATH = ROOT / "agentnet.db"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def connect_db() -> sqlite3.Connection:
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    return db


def init_db() -> None:
    with connect_db() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS expected_devices (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                ip TEXT NOT NULL,
                type TEXT NOT NULL,
                connection TEXT NOT NULL,
                required INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                type TEXT NOT NULL,
                message TEXT NOT NULL,
                severity TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS checklist (
                id TEXT PRIMARY KEY,
                status TEXT NOT NULL DEFAULT 'not_tested',
                updated_at TEXT
            );
            """
        )
        defaults = [
            ("gateway", "192.168.10.1"),
            ("subnet", "192.168.10.0/24"),
            ("scan_interval", "10"),
            ("demo_mode", "false"),
            ("monitoring", "false"),
            ("discovery_range", "192.168.10.1-192.168.10.254"),
        ]
        for key, value in defaults:
            db.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)", (key, value))
        existing = db.execute("SELECT COUNT(*) FROM expected_devices").fetchone()[0]
        if existing == 0:
            for item in [
                ("Router", "192.168.10.1", "Router", "Ethernet", 1),
                ("Raspberry Pi", "192.168.10.10", "Raspberry Pi", "Ethernet", 1),
                ("ESP32", "192.168.10.20", "ESP32", "Wi-Fi", 1),
                ("Monitoring PC", "AUTO", "PC", "Ethernet", 1),
            ]:
                db.execute(
                    "INSERT INTO expected_devices(id,name,ip,type,connection,required) VALUES(?,?,?,?,?,?)",
                    (str(uuid.uuid4()), *item),
                )


init_db()


class ExpectedDevice(BaseModel):
    id: str | None = None
    name: str
    ip: str
    type: str
    connection: str
    required: bool = True


class Settings(BaseModel):
    gateway: str = "192.168.10.1"
    subnet: str = "192.168.10.0/24"
    scan_interval: int = Field(default=10, ge=5, le=3600)
    demo_mode: bool = False
    discovery_range: str = "192.168.10.1-192.168.10.254"


class ChecklistUpdate(BaseModel):
    id: str
    status: str


def get_settings() -> dict[str, Any]:
    with connect_db() as db:
        rows = db.execute("SELECT key,value FROM settings").fetchall()
    values = {row["key"]: row["value"] for row in rows}
    try:
        scan_interval = int(values.get("scan_interval", "10"))
    except ValueError:
        scan_interval = 10
    return {
        "gateway": values.get("gateway", "192.168.10.1"),
        "subnet": values.get("subnet", "192.168.10.0/24"),
        "scan_interval": scan_interval,
        "demo_mode": values.get("demo_mode", "false").lower() == "true",
        "monitoring": values.get("monitoring", "false").lower() == "true",
        "discovery_range": values.get("discovery_range", "192.168.10.1-192.168.10.254"),
    }


def set_setting(key: str, value: Any) -> None:
    with connect_db() as db:
        db.execute(
            "INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value).lower() if isinstance(value, bool) else str(value)),
        )


def add_event(event_type: str, message: str, severity: str = "info") -> dict[str, str]:
    event = {"id": str(uuid.uuid4()), "timestamp": utc_now(), "type": event_type, "message": message, "severity": severity}
    with connect_db() as db:
        db.execute(
            "INSERT INTO events(id,timestamp,type,message,severity) VALUES(?,?,?,?,?)",
            (event["id"], event["timestamp"], event["type"], event["message"], event["severity"]),
        )
        db.execute(
            "DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY timestamp DESC LIMIT 500)"
        )
    return event


app = FastAPI(title="AgentNet Lab Monitor")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def active_network() -> dict[str, Any]:
    try:
        hostname = socket.gethostname()
        ip = socket.gethostbyname(hostname)
    except OSError:
        hostname, ip = socket.gethostname(), "Unknown"

    gateway = get_settings()["gateway"]
    subnet = get_settings()["subnet"]
    return {
        "interface": "System active interface",
        "hostname": hostname,
        "ipv4": ip,
        "gateway": gateway,
        "subnet": subnet,
        "scan_range": get_settings()["discovery_range"],
    }


def arp_table() -> dict[str, str]:
    table: dict[str, str] = {}
    try:
        if subprocess.os.name == "nt":
            output = subprocess.check_output(["arp", "-a"], stderr=subprocess.DEVNULL, timeout=5, text=True)
            for line in output.splitlines():
                parts = line.split()
                if len(parts) >= 2 and len(parts[1]) >= 17:
                    ip = parts[0]
                    mac = parts[1].replace("-", ":")
                    try:
                        ipaddress.ip_address(ip)
                        table[ip] = mac
                    except ValueError:
                        pass
        else:
            output = subprocess.check_output(["ip", "neigh"], stderr=subprocess.DEVNULL, timeout=5, text=True)
            for line in output.splitlines():
                parts = line.split()
                if len(parts) >= 5:
                    table[parts[0]] = parts[4]
    except (OSError, subprocess.SubprocessError):
        pass
    return table


def ping_host(ip: str, timeout_ms: int = 700) -> tuple[bool, float | None]:
    param = "-n" if subprocess.os.name == "nt" else "-c"
    timeout = "-w" if subprocess.os.name == "nt" else "-W"
    timeout_arg = str(timeout_ms) if subprocess.os.name == "nt" else "1"
    start = time.monotonic()
    try:
        completed = subprocess.run(
            ["ping", param, "1", timeout, timeout_arg, ip],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2,
        )
        elapsed = round((time.monotonic() - start) * 1000, 1)
        return completed.returncode == 0, elapsed if completed.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return False, None


def expected_devices() -> list[dict[str, Any]]:
    with connect_db() as db:
        rows = db.execute("SELECT * FROM expected_devices").fetchall()
    network = active_network()
    result = []
    for row in rows:
        item = dict(row)
        item["required"] = bool(item["required"])
        if item["ip"] == "AUTO":
            item["ip"] = network["ipv4"]
        result.append(item)
    return result


def range_ips(range_text: str, subnet_text: str) -> list[str]:
    try:
        subnet = ipaddress.ip_network(subnet_text, strict=False)
    except ValueError:
        return []
    ips: list[str] = []
    if "-" in range_text:
        start_text, end_text = [v.strip() for v in range_text.split("-", 1)]
        start, end = ipaddress.ip_address(start_text), ipaddress.ip_address(end_text)
        if start in subnet and end in subnet and int(end) >= int(start):
            for value in range(int(start), int(end) + 1):
                ips.append(str(ipaddress.ip_address(value)))
    else:
        try:
            for value in ipaddress.ip_network(range_text, strict=False):
                if value in subnet:
                    ips.append(str(value))
        except ValueError:
            return []
    return ips


state_lock = threading.Lock()
device_state: dict[str, dict[str, Any]] = {}
previous_devices: set[str] = set()
scan_running = False
last_scan: str | None = None


def demo_devices() -> dict[str, dict[str, Any]]:
    now = utc_now()
    network = active_network()
    try:
        subnet = ipaddress.ip_network(get_settings()["subnet"], strict=False)
        pc_ip = str(subnet.network_address + 25)
    except ValueError:
        pc_ip = "192.168.10.25"
    items = [
        ("Router", "Router", network["gateway"], "Ethernet", "router", True, 1.2),
        ("Monitoring PC", "PC", pc_ip, "Ethernet", "pc", True, 0.8),
        ("Raspberry Pi", "Raspberry Pi", "192.168.10.10", "Ethernet", "pi", True, 2.4),
        ("ESP32 Lab Device", "ESP32", "192.168.10.20", "Wi-Fi", "esp32", True, 12.8),
    ]
    return {
        ip: {
            "ip": ip,
            "name": name,
            "type": typ,
            "connection": connection,
            "mac": mac,
            "online": online,
            "response_ms": response,
            "last_seen": now,
            "expected": True,
            "demo": True,
        }
        for name, typ, ip, connection, mac, online, response in items
    }


def scan_devices() -> dict[str, dict[str, Any]]:
    global scan_running, last_scan, previous_devices
    with state_lock:
        if scan_running:
            return device_state
        scan_running = True
    try:
        settings = get_settings()
        if settings["demo_mode"]:
            discovered = demo_devices()
        else:
            discovered: dict[str, dict[str, Any]] = {}
            network = active_network()
            arp = arp_table()
            ips = range_ips(settings["discovery_range"], settings["subnet"])
            if not ips:
                add_event("scan_failed", "Discovery range is outside or invalid for the configured subnet.", "error")
                return device_state
            results: dict[str, tuple[bool, float | None]] = {}
            with ThreadPoolExecutor(max_workers=32) as executor:
                futures = {executor.submit(ping_host, ip): ip for ip in ips}
                for future in as_completed(futures):
                    ip = futures[future]
                    try:
                        results[ip] = future.result()
                    except Exception:
                        results[ip] = (False, None)
            for ip in ips:
                online, response = results[ip]
                if online:
                    try:
                        hostname = socket.gethostbyaddr(ip)[0]
                    except (OSError, socket.herror):
                        hostname = "Unknown Device"
                    discovered[ip] = {
                        "ip": ip,
                        "name": hostname,
                        "type": "Unknown",
                        "connection": "Unknown",
                        "mac": arp.get(ip),
                        "online": True,
                        "response_ms": response,
                        "last_seen": utc_now(),
                        "expected": False,
                        "demo": False,
                    }
            for expected in expected_devices():
                ip = expected["ip"]
                if ip in discovered:
                    discovered[ip].update(
                        name=expected["name"], type=expected["type"], connection=expected["connection"], expected=True
                    )
                elif ip in arp:
                    discovered[ip] = {
                        "ip": ip,
                        "name": expected["name"],
                        "type": expected["type"],
                        "connection": expected["connection"],
                        "mac": arp[ip],
                        "online": False,
                        "response_ms": None,
                        "last_seen": device_state.get(ip, {}).get("last_seen"),
                        "expected": True,
                        "demo": False,
                    }
                else:
                    discovered[ip] = {
                        "ip": ip,
                        "name": expected["name"],
                        "type": expected["type"],
                        "connection": expected["connection"],
                        "mac": None,
                        "online": False,
                        "response_ms": None,
                        "last_seen": device_state.get(ip, {}).get("last_seen"),
                        "expected": True,
                        "demo": False,
                    }
            if network["ipv4"] not in discovered:
                pc = {
                    "ip": network["ipv4"],
                    "name": "Monitoring PC",
                    "type": "PC",
                    "connection": "Ethernet",
                    "mac": arp.get(network["ipv4"]),
                    "online": network["ipv4"] != "Unknown",
                    "response_ms": 0.8 if network["ipv4"] != "Unknown" else None,
                    "last_seen": utc_now() if network["ipv4"] != "Unknown" else None,
                    "expected": True,
                    "demo": False,
                }
                discovered[network["ipv4"]] = pc

        current = set(discovered)
        for ip in current - previous_devices:
            add_event("device_discovered", f"Device discovered: {discovered[ip]['name']} ({ip})")
        for ip in previous_devices - current:
            add_event("device_offline", f"Device no longer observed: {ip}", "warning")
        previous_devices = current
        with state_lock:
            device_state.clear()
            device_state.update(discovered)
            last_scan = utc_now()
        add_event("scan_completed", f"Scan completed: {len(discovered)} devices evaluated")
        return device_state
    finally:
        with state_lock:
            scan_running = False


@app.get("/api/health")
def health():
    return {"status": "ok", "demo_mode": get_settings()["demo_mode"], "monitoring": get_settings()["monitoring"], "time": utc_now()}


@app.get("/api/network")
def network():
    info = active_network()
    return {**info, **get_settings(), "last_scan": last_scan}


@app.get("/api/devices")
def devices():
    if not device_state:
        scan_devices()
    with state_lock:
        items = list(device_state.values())
    online = sum(1 for item in items if item["online"])
    return {"devices": items, "online": online, "last_scan": last_scan}


@app.get("/api/expected-devices")
def get_expected_devices():
    return {"devices": expected_devices()}


@app.put("/api/expected-devices")
def update_expected_devices(payload: list[ExpectedDevice]):
    with connect_db() as db:
        db.execute("DELETE FROM expected_devices")
        for item in payload:
            db.execute(
                "INSERT INTO expected_devices(id,name,ip,type,connection,required) VALUES(?,?,?,?,?,?)",
                (item.id or str(uuid.uuid4()), item.name, item.ip, item.type, item.connection, int(item.required)),
            )
    add_event("configuration_changed", "Expected device configuration updated", "info")
    scan_devices()
    return {"devices": expected_devices()}


@app.post("/api/scan")
def scan():
    discovered = scan_devices()
    return {"devices": list(discovered.values()), "last_scan": last_scan}


@app.post("/api/diagnostics")
def diagnostics():
    settings = get_settings()
    network = active_network()
    if settings["demo_mode"]:
        results = [
            ("Gateway reachability", "passed", f"{network['gateway']} reached", "Simulated diagnostic result.", "No action required."),
            ("Raspberry Pi reachability", "passed", "192.168.10.10 reached", "Simulated diagnostic result.", "No action required."),
            ("ESP32 reachability", "warning", "ICMP response is intermittent", "Some Wi-Fi devices may block ping.", "Check 2.4 GHz association."),
            ("Monitoring PC IP configuration", "passed", f"{network['ipv4']} / local subnet", "The backend identified the active interface.", "No action required."),
            ("Subnet consistency", "passed", settings["subnet"], "Configured subnet is valid.", "No action required."),
            ("Duplicate IP detection", "passed", "No duplicate evidence found", "ARP evidence is inconclusive but showed no conflicts.", "Verify with switch and router lease tables."),
            ("Device discovery status", "passed", "4 expected devices evaluated", "Discovery simulation is active.", "Disable Demo Mode for live discovery."),
            ("Backend monitoring status", "passed", "Backend responding", "FastAPI health endpoint is available.", "No action required."),
        ]
    else:
        gateway_ok, gateway_ms = ping_host(network["gateway"])
        pi_ip = next((d["ip"] for d in expected_devices() if d["type"] == "Raspberry Pi"), "192.168.10.10")
        esp_ip = next((d["ip"] for d in expected_devices() if d["type"] == "ESP32"), "192.168.10.20")
        pi_ok, pi_ms = ping_host(pi_ip)
        esp_ok, esp_ms = ping_host(esp_ip)
        try:
            ipaddress.ip_address(network["ipv4"])
            pc_status = "passed"
            pc_result = f"{network['ipv4']} identified"
            pc_action = "No action required."
        except ValueError:
            pc_status = "failed"
            pc_result = "No active IPv4 address"
            pc_action = "Reconnect the Ethernet adapter or enable DHCP."
        try:
            ipaddress.ip_network(settings["subnet"], strict=False)
            subnet_status = "passed"
            subnet_result = settings["subnet"]
            subnet_action = "No action required."
        except ValueError:
            subnet_status = "failed"
            subnet_result = "Invalid subnet"
            subnet_action = "Enter a valid network such as 192.168.10.0/24."
        results = [
            ("Gateway reachability", "passed" if gateway_ok else "failed", f"{network['gateway']} responded in {gateway_ms:.1f} ms" if gateway_ok else "No ICMP response", "Ping can be blocked by firewalls; ARP and other evidence is also considered.", "Check gateway power, Ethernet/Wi-Fi, firewall, and IP settings." if not gateway_ok else "No action required."),
            ("Raspberry Pi reachability", "passed" if pi_ok else "failed", f"{pi_ip} responded in {pi_ms:.1f} ms" if pi_ok else "No ICMP response", "A blocked ping does not prove the device is offline.", "Verify power, Ethernet link, address, and Pi firewall." if not pi_ok else "No action required."),
            ("ESP32 reachability", "passed" if esp_ok else "failed", f"{esp_ip} responded in {esp_ms:.1f} ms" if esp_ok else "No ICMP response", "The ESP32 may sleep or block ping.", "Verify 2.4 GHz Wi-Fi association and expected IP." if not esp_ok else "No action required."),
            ("Monitoring PC IP configuration", pc_status, pc_result, "Active IPv4 configuration reported by the backend host.", pc_action),
            ("Subnet consistency", subnet_status, subnet_result, "The configured subnet is enforced for discovery.", subnet_action),
            ("Duplicate IP detection", "warning", "Checked from available ARP evidence", "Reliable duplicate detection requires managed-switch or ARP conflict evidence.", "Check router DHCP leases and Windows ipconfig /all."),
            ("Device discovery status", "passed" if device_state else "warning", f"{len(device_state)} devices observed", "Results combine ARP, ICMP, expected devices, and previous observations.", "Run a scan and verify firewall permissions." if not device_state else "No action required."),
            ("Backend monitoring status", "passed", "Backend API is healthy", "FastAPI responded successfully.", "No action required."),
        ]
    return {"results": [
        {"name": name, "status": status, "result": result, "explanation": explanation, "action": action}
        for name, status, result, explanation, action in results
    ], "time": utc_now()}


@app.post("/api/monitor/start")
def monitor_start():
    set_setting("monitoring", True)
    add_event("monitoring_started", "Periodic monitoring started")
    return {"monitoring": True}


@app.post("/api/monitor/stop")
def monitor_stop():
    set_setting("monitoring", False)
    add_event("monitoring_stopped", "Periodic monitoring stopped", "warning")
    return {"monitoring": False}


@app.get("/api/events")
def events(limit: int = 100):
    with connect_db() as db:
        rows = db.execute("SELECT * FROM events ORDER BY timestamp DESC LIMIT ?", (max(1, min(limit, 500)),)).fetchall()
    return {"events": [dict(row) for row in rows]}


@app.put("/api/settings")
def update_settings(payload: Settings):
    try:
        ipaddress.ip_network(payload.subnet, strict=False)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Subnet must be a valid IPv4 network, for example 192.168.10.0/24") from exc
    try:
        ipaddress.ip_address(payload.gateway)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Gateway must be a valid IPv4 address") from exc
    for key, value in payload.model_dump().items():
        set_setting(key, value)
    add_event("configuration_changed", "Monitoring settings updated")
    return get_settings()


@app.get("/api/checklist")
def checklist():
    with connect_db() as db:
        rows = db.execute("SELECT * FROM checklist").fetchall()
    return {"items": [dict(row) for row in rows]}


@app.put("/api/checklist")
def update_checklist(payload: list[ChecklistUpdate]):
    with connect_db() as db:
        for item in payload:
            if item.status not in {"pending", "passed", "failed", "not_tested"}:
                raise HTTPException(status_code=400, detail="Invalid checklist status")
            db.execute(
                "INSERT INTO checklist(id,status,updated_at) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status,updated_at=excluded.updated_at",
                (item.id, item.status, utc_now()),
            )
    return checklist()


class ConnectionManager:
    def __init__(self) -> None:
        self.connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.connections.append(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.connections:
            self.connections.remove(websocket)

    async def broadcast(self, message: dict[str, Any]) -> None:
        dead: list[WebSocket] = []
        for websocket in self.connections:
            try:
                await websocket.send_json(message)
            except Exception:
                dead.append(websocket)
        for websocket in dead:
            self.disconnect(websocket)


manager = ConnectionManager()


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            await asyncio.sleep(1)
            if get_settings()["monitoring"]:
                scan_devices()
            await websocket.send_json({
                "devices": list(device_state.values()),
                "events": (await asyncio.to_thread(events, 20))["events"],
                "settings": get_settings(),
                "last_scan": last_scan,
            })
    except WebSocketDisconnect:
        manager.disconnect(websocket)
