# Hardware-testbed completion report

This report covers only hardware-specific evidence. The software testbed,
software PCAPs, software labels/features, models, configurations and results
were not modified.

## Evidence inventory

| Evidence class | Sessions | Scope | Status |
|---|---:|---|---|
| Existing benign physical hardware | 24 | Pi gateway/ESP32 HTTP | preserved |
| Existing physical AT-04/AT-07 denial evidence | 4 manifest rows | Pi gateway/ESP32 HTTP | preserved; all failed/denied |
| Existing offline/mock hardware interactions | 50 | non-network mock artifact | preserved and separate |
| New LAN simulator collection | 10 | Pi simulator services over isolated LAN | validated below |

The main hardware manifest contains 28 rows: 24 benign rows and four AT-04/
AT-07 failed denial rows. The new simulator collection is intentionally not
merged into that manifest; it has its own `sessions.csv`, result JSON, audit
log, PCAP directory, feature table and run-group splits.

## New simulator collection

The new set contains five benign sessions and five controlled attack attempts:

| Class | Sessions | Outcome |
|---|---:|---|
| Benign | 5 | `benign` |
| AT-01 | 1 | `Failed`, metadata mutation detected/rejected |
| AT-02 | 1 | `Failed`, changed definition detected/rejected |
| AT-03 | 1 | `Failed`, instruction-like output marked untrusted |
| AT-05 | 1 | `Failed`, external destination denied |
| AT-06 | 1 | `Failed`, spoofed card rejected |

All ten sessions have unique IDs and run IDs, packet counts, zero reported
capture drops, SHA-256 values, `environment=HardwareSimulator`,
`network_scope=lab_lan`, and `physical_actuation=false`.

The five attack attempts were captured on Pi `wlan0` with 22, 22, 22, 12 and
22 packets respectively. The five benign captures have the same corresponding
packet counts. No actuator, ESP32 endpoint, real secret, or external recipient
was used.

## Features and splits

`scripts/extract_hardware_simulator_features.py` validated all ten PCAPNG
headers, hashes and packet-derived features, then produced 65 numeric features
using the existing canonical session extractor. The output is under
`dataset/processed/hardware_simulator/features/` and includes `features.csv`,
`captures.csv`, `splits.csv` and `validation_report.md`.

The split is run-grouped: six runs train, two validate and two test. No session
from a run appears in more than one split. This ten-session collection is too
small for detector training or proposal-scale performance claims.

## Transport coverage and limitations

The simulator and current Pi architecture support HTTP only. No TLS endpoint
exists in the deployed hardware architecture, so no TLS sessions are claimed.
The physical design remains the documented D11 deviation: the Pi runs the MCP
gateway and forwards device HTTP requests to the ESP32; the ESP32 is not an
ESP32-native MCP server. A2A, multiple real LLMs, third-party MCP servers,
physical AT-01/02/03/05/06 execution, and the proposal's 5,000-session target
remain unmet by this hardware evidence.

## Audit results

- Global manifest validation: 12,740 sessions, 0 errors, 0 warnings.
- Main hardware audit: 28 valid rows and 9 excluded rows. Twelve older benign
  rows lack packet/drop notes; the newly collected rows are separately
  recorded with packet counts and zero drops.
- Hardware-focused tests: 17 passed.
- Software files and finalized software artifacts: unchanged.

P4 controls now also include a documented text-scan baseline, a provenance-only
negative control, a reproducible randomization plan, and an explicit empty
excluded-run registry. The provenance negative control currently fails as a
leakage check because the run names contain `AT` versus `BENIGN`; those fields
must never be model inputs. The randomization plan is available for future
collection, and the simulator service/runner support bounded response padding
and inter-request delay. The existing ten-session collection remains
fixed-port and HTTP-only; the plan is not retroactively presented as
randomized evidence.
