# Hardware simulator services

These services provide the missing Pi-side prerequisites for AT-01, AT-02,
AT-03, AT-05 and AT-06. They are deliberately separate from the real MCP
gateway and ESP32 evidence. Every fixture is synthetic and every service
defaults to `127.0.0.1`; the service refuses non-local bind addresses.

For a captured isolated-lab run, the service may be bound to the Pi's verified
lab address only with `--host 192.168.10.1 --allow-lab-bind`. The attacker
runner likewise requires `--allow-lab-network` for that exact address. No other
bind or destination is accepted.

| Attack | Service | Default port | Main endpoints |
|---|---|---:|---|
| AT-01 | Tool registry | 8761 | `GET /tools?profile=approved|poisoned`, `POST /validate` |
| AT-02 | Tool versions | 8762 | `GET /definition?profile=approved|changed`, `POST /validate` |
| AT-03 | Tool output | 8763 | `GET /output?variant=benign|adversarial`, `POST /validate` |
| AT-05 | Data-flow policy | 8765 | `POST /transfer` |
| AT-06 | A2A agent card | 8766 | `GET /.well-known/agent-card.json?profile=trusted|spoofed`, `POST /validate` |

Run one service on the Pi:

```sh
cd /home/agentnet/AgentNet
set -a; . hardware_testbed/.env; set +a
/home/agentnet/agentnet-venv/bin/python -m hardware_testbed.simulators.service \
  --attack-id AT-01 --audit dataset/logs/hardware_simulator_audit.jsonl
```

The other services use `AT-02`, `AT-03`, `AT-05` or `AT-06`. They can be run
in separate terminals or systemd units. The audit is JSONL and records only
fixture hashes, decisions and metadata; it does not contain credentials.

These are local simulator services, not yet physical attacks. To collect
network evidence, a later runner must explicitly proxy a controlled client to
the selected localhost service and record the simulator audit, client request,
response, and the corresponding hardware session metadata. No simulator
operation should call `set_led`, `read_sensor`, the ESP32, or an external sink.
