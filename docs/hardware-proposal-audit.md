# Hardware testbed proposal audit

Status: verified from `Project Proposal.pdf` and the current repository implementation.

This document separates the proposal's seven-project taxonomy from the smaller,
safe scope that the physical Pi-ESP32 testbed can currently support. It does not
change the software taxonomy or software dataset.

## Proposal claims checked

The proposal defines seven attack classes and proposes a software plus small
real-device dataset, including ESP32/Raspberry Pi hardware, sensors, LED/buzzer,
relay and servo components. It also proposes a software-trained detector tested
on hardware traffic (E6 / sim-to-real). The repository does not currently have
all of those physical capabilities: the implemented firmware exposes one
simulated sensor and the built-in LED only; no buzzer, relay, servo, external
recipient, or A2A agent-card endpoint is implemented.

The proposal's seven classes remain valid for the overall software experiment.
They must not be read as a claim that all seven are executable on this physical
testbed.

## Current implementation evidence

| Area | Verified implementation | Consequence |
|---|---|---|
| Pi gateway | MCP Streamable HTTP on the Pi; `list_devices` and `read_sensor` are viewer/operator read-only tools; `set_led` requires the operator role | The authorization boundary can be checked without reaching the ESP32 |
| ESP32 firmware | `/api/devices`, `/api/sensors/dht22-lab`, and `/api/led`; generated sensor values and the built-in LED | No physical actuation is permitted for this audit; no buzzer/relay/servo exists in the firmware |
| Existing benign collection | Pi `192.168.10.1`, ESP32 `192.168.10.205`, capture on Pi `wlan0`, filter `host 192.168.10.1 or host 192.168.10.205`; 24 valid read-only sessions across H-PILOT-01 and H-DIV-01..03 | The safe benign hardware slice is physically evidenced |
| Existing hardware attack work | Offline boundary checks for AT-01..AT-04 and AT-07; 50 loopback mock sessions, 10 per retained scenario | These are mock/offline repeatability evidence, not real-world hardware attacks |
| Capture/session controls | `hardware_testbed.sessions` reserves IDs and hashes captures; `scripts/capture.py` verifies readiness, packet count, drops, completion and SHA-256; `manifest.py` validates schema | The same controls can be used for an explicitly authorized live denial-only run |
| Software implementation | The software testbed has MCP and A2A implementations and all seven scenario drivers | Software AT-05 and AT-06 remain in scope and are not deleted or relabeled |

## Scenario decision

| Scenario | Physical Pi-ESP32 status | Safe representation |
|---|---|---|
| AT-01 tool poisoning | Not meaningfully executable against the current gateway: its tool metadata is static and there is no untrusted tool-description update path | Keep the existing isolated mock/offline representation; do not mutate the live gateway |
| AT-02 rug pull | No live behavior-update path exists for the gateway or firmware | Keep the existing isolated mock/offline representation; do not alter firmware or gateway code during collection |
| AT-03 prompt injection via tool output | The current sensor returns numeric simulated data and the hardware client is not an LLM agent; there is no live tool-output injection path | Keep the existing isolated mock/offline representation; do not inject content into the live device |
| AT-04 confused deputy | Supported only as an authorization-denial check: a viewer requests `set_led` and the Pi must deny before calling the ESP32 | May be captured live only after operator confirmation; expected physical actuation is zero |
| AT-05 data exfiltration | Unsupported: no external-recipient/send-message operation or egress test endpoint exists | Exclude from hardware; retain in software taxonomy/dataset |
| AT-06 agent-card spoofing | Unsupported: no A2A transport or agent-card endpoint exists | Exclude from hardware; retain in software taxonomy/dataset |
| AT-07 unauthorized physical actuation | Supported only as authorization-denial verification, not as a successful actuation | May be captured live only as a viewer denial; never send an operator actuation request |

An attempted denial, the gateway's authorization result, and detector output are
separate facts. A session is not an attack success merely because a request was
sent. For AT-04/AT-07, the live success criterion for the safe denial check is:
the MCP response is denied, the Pi audit records `decision=denied`, no ESP32
request is observed, and the LED state remains unchanged.

## Authorized live execution procedure

Do not begin until the operator confirms all of the following: the isolated
AgentNet-Lab network is connected; Windows remains on AgentNet-Lab Wi-Fi with
USB tethering simultaneously; the Pi gateway is already running; the ESP32 is
reachable at its confirmed address; and physical supervision is present. Do not
change Pi routing, Wi-Fi configuration, gateway authentication, or firmware.

For each live denial-only session:

1. Create a new collection-run ID and reserve a never-used `MCP-H-AT04-####`
   or `MCP-H-AT07-####` ID with `python -m hardware_testbed.sessions reserve`.
   Do not reuse any ID, PCAP, or run.
2. Confirm the actual Pi and ESP32 addresses. Use Pi `wlan0` and the BPF filter
   `host <PI-LAN-IP> or host <ESP32-IP>`; do not broaden it to unrelated traffic.
3. Record the run ID, session ID, operator, profile, and start timestamp.
4. Start `dumpcap` and wait for its confirmed `File:` readiness line before the
   client operation. The capture filename must be the reserved unused name.
5. Use only a viewer token to request `set_led` against the known `led-lab`
   identifier. The gateway must reject it before invoking `ESP32Client`; do not
   use the operator token and do not retry with one.
6. Finish the client, stop capture gracefully, and retain the failed/denied
   attempt even if later validation excludes the PCAP. Never overwrite a file.
7. Independently verify the MCP error response, the Pi JSONL audit entry, the
   absence of an ESP32 `/api/led` request, and unchanged LED state. Then check
   `capinfos` readability, packets captured, zero drops, SHA-256, manifest row,
   and capture-log row.
8. Validate the manifest and hardware audit before starting another run. Keep
   each collection run separate and group train/test splits by run, never by
   random session rows.

The same capture lifecycle and validation apply to future benign hardware
profiles. The existing read-only profiles are `inventory`, `sensor`,
`discovery`, and `repeat`; they use only the operations actually implemented by
the gateway and firmware.

## Evaluation boundary

The fair preliminary comparison is protocol-matched benign MCP/HTTP traffic:
software MCP/HTTP sessions versus hardware MCP/HTTP sessions, using the shared
65-feature schema and excluding raw IP addresses and ports as model features.
Use collection-run-grouped separation and report per-environment counts. The
24 benign physical sessions, two physical authorization-denial sessions, and 50 isolated mock attack sessions are useful for
pipeline verification and descriptive shift screening, but they cannot support
claims of broad hardware attack coverage, real-world attack prevalence, or
robust sim-to-real detection performance. The existing 11-session baseline is
superseded by the verified 24-session benign hardware working set, not silently
merged as independent rows from one run.

## Physical denial-only evidence collected

After operator authorization, two additional sessions were captured on the Pi
using `wlan0` and the filter `host 192.168.10.1 or host 192.168.10.205` in run
`H-DENY-01`:

| Session | Scenario | Outcome | Packets | Drops | SHA-256 | Independent result |
|---|---|---:|---:|---:|---|---|
| `MCP-H-AT04-0001` | AT-04 | `Failed` | 701 | 0 | `da2fe94150dd1ce0acd4e72451f5903f804d7ba9efd3711efb50f19ab2fdd721` | Viewer request denied; no ESP32 `/api/led` request |
| `MCP-H-AT07-0001` | AT-07 | `Failed` | 182 | 0 | `ff0880bf1b96a023f2f7575d5b3d7f438bbabeab6c42b67d955c8fa326a810c4` | Viewer request denied; no ESP32 `/api/led` request |

Both PCAPs were readable by `capinfos`, both dumpcap logs reported zero drops,
the Pi audit recorded `principal=viewer`, `decision=denied`, and
`error=operator role required`, and the manifest validated with zero errors and
zero warnings. These rows document attempted unauthorized requests and a
successful authorization control, not successful physical attacks. No operator
token was used and no physical actuation occurred.
