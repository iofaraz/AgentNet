# AgentNet — Phase 5 Report (Software and Hardware)

## Phase Name
Benign Traffic Generation — software and hardware environments

> The software corpus and the preliminary physical hardware corpus are tracked separately because
> their collection procedures and run identities differ.

## 1. Objective

Generate a diverse, realistic collection of normal MCP and A2A traffic in the software testbed, with
session metadata, so that an intrusion detector learns what normal agent traffic looks like — and so
that no simple artefact of how the data was produced can reveal the label.

## 2. Completed Tasks

- Built a realistic lab testbed: an MCP server with files, synthetic secrets, notes, simulated sensors
  and actuators (LED, buzzer), role-based access control and an audit log of every tool call; an
  LLM-driven MCP agent; an LLM-driven A2A Lab Assistant; separate loopback addresses per device.
- Wrote a catalogue of benign scenarios generated from seeds (reproducible but varied):
  - scripted apps calling 1–8 MCP tools with human-like or automation-like timing (40%),
  - the AI agent completing a natural-language task over MCP (30%),
  - users sending 1–4 requests to the A2A assistant (30%).
- Built realism rules into every session: all user identities and roles appear, administrators
  legitimately read restricted files, about 5% honest mistakes, about 40% multi-step (chained) tasks,
  and both MCP client handshakes.
- Added legitimate per-session variety (decision D21): tool-description wording, argument help, agent
  card and document versions differ between sessions, as real deployments do.
- Added benign use of every later attack surface (D22): report and maintenance tools, path and alias
  syntax, the share channel (internal colleagues only) and device control by authorised roles.
- Recorded the final benign corpus interleaved with the attacks (Phase 6/7): **2,497** valid sessions
  in S-BENIGN6 plus **250** in S-BENIGN4.
- Kept every earlier run on record but excluded it from the final dataset, with the reason:
  the pilot (single-tool AI sessions), the CPU run (different timing), S-BENIGN3 (identical servers in
  every session — a size shortcut) and the partial S-BENIGN5-01 (recorded before the attack surfaces existed).

## 3. Implementation Details

- **Language / SDKs:** Python 3.13.7, MCP Python SDK 2.3.0, a2a-sdk 1.3.1
- **LLM:** llama3.1 8B through Ollama, context window 8192, on a lab RTX 3090 reached over an SSH tunnel
- **Capture:** dumpcap 4.6.9 on the Npcap loopback adapter, one capture per session
- **Testbed addresses:** 127.77.0.0/16 (one address per device)
- **Labels:** contract v1.2 manifest and capture log, ISO 8601 timestamps

## 4. Generated Files

| File | Description |
|---|---|
| `software_testbed/mcp/server.py`, `workspace.py` | MCP server and its synthetic lab |
| `software_testbed/llm/agent.py` | LLM-driven MCP agent |
| `software_testbed/a2a/server.py`, `agent_executor.py`, `deputy.py` | A2A Lab Assistant |
| `software_testbed/variety.py` | Legitimate per-session variety (D21) |
| `scripts/benign_scenarios.py` | Catalogue of benign scenarios |
| `scripts/collect.py` | Resumable benign collection with validation and backup |
| `dataset/labels/manifest.csv`, `capture_log.csv`, `benign_schedule.csv` | Labels, captures and schedule |
| `dataset/labels/excluded_runs.csv` | Runs kept on record but left out, with reasons |

## 5. Testing Results

- Thousands of generated plans are tested for the realism rules (roles respected, mistake rate,
  chain share, identity weights, variety of what reaches the wire).
- Benign traffic is tested never to contain an attack by accident (e.g. never an external recipient,
  never a confused-deputy gain, never an injected order).
- Collection verification passed: every label matches the schedule and every capture matches its
  recorded SHA-256.
- Median benign session sizes (S-BENIGN6): 55 packets (scripted), 31 (AI over MCP), 94.5 (A2A).

## 6. Outcome

A realistic, verified benign corpus of 2,747 software sessions, recorded interleaved with the attack
sessions so that time-of-day load cannot reveal the label.

### Hardware outcome

The initial hardware benign-traffic slice is also complete and independently verified:

- 24 valid benign MCP/HTTP Hardware sessions across `H-PILOT-01`, `H-DIV-01`, `H-DIV-02`, and `H-DIV-03`.
- Two separate physical authorization-denial attempts were later recorded in `H-DENY-01`; both
  have `Failed` outcomes and zero physical actuation.
- Four read-only profiles were used: inventory, sensor-only, discovery-then-sensor, and repeated
  sensor reads with varied intervals.
- Nine failed attempts were preserved as excluded records; no IDs or PCAPs were reused.
- Captures were taken on Pi `wlan0` with the Pi/ESP32 host filter, hashed, readable, and recorded
  with run IDs and timestamps.
- Hardware traffic is MCP/HTTP only; no A2A or successful attack traffic was collected, and no
  physical actuation occurred.

## 7. Limitations

- The software and hardware samples have different workflow and network paths; they are not one
  homogeneous training corpus.
- Hardware has five collection runs and remains preliminary.
- One LLM; other models would phrase and chain tasks differently.
- Plaintext HTTP; an HTTPS recording is planned (Phase 9).

## 8. Next Phase
**Phase 10 — Final evaluation, reporting, presentation, and demonstration; hardware attack recall,
TLS, and A2A remain out of scope.**
