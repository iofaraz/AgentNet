# AgentNet — System Architecture

## 1. Project Overview

AgentNet is a network intrusion detection system designed for AI agent networks using the **Model Context Protocol (MCP)** and **Agent2Agent (A2A)** protocols.

The system aims to detect suspicious and malicious agent-network activities by analyzing network traffic. It uses protocol-aware features for plaintext traffic and packet-level features for encrypted TLS traffic.

The project also develops a labeled network traffic dataset containing both benign and attack sessions.

## 2. High-Level Architecture

AgentNet consists of the following major components:

1. **Agent Environment:** MCP servers and A2A agents that communicate through HTTP-based transports.
2. **Traffic Generation:** Generates benign and controlled attack sessions.
3. **Traffic Capture:** Captures network packets using tools such as Wireshark and tcpdump.
4. **Dataset Preparation:** Processes captured traffic and assigns labels to each session.
5. **Feature Extraction:** Extracts protocol-aware and network-level features.
6. **Intrusion Detection System:** Uses machine learning and deep learning models to classify network sessions.
7. **Evaluation:** Measures detection performance and tests generalization.

## 3. System Components

### 3.1 Agent Environment

The software testbed contains:

- MCP servers providing tools to AI agents.
- A2A agents communicating with other agents.
- Local LLMs used to support agent interactions.
- Benign and controlled attack scenarios.

The initial implementation uses HTTP-based communication so that network traffic can be captured and analyzed.

### 3.2 Traffic Generation

Traffic is generated through two categories:

- **Benign Traffic:** Normal agent communication, tool requests, responses, and agent-to-agent interactions.
- **Attack Traffic:** Controlled scenarios representing the attack categories defined in the project threat model.

Each generated session receives an appropriate label.

### 3.3 Traffic Capture

Network traffic is captured using Wireshark, tcpdump, and packet-analysis tools.

The system collects:

- Source and destination information.
- Packet sizes and directions.
- Timestamps and timing information.
- Transport and application protocol information.
- Available plaintext protocol information.

Both plaintext and TLS-encrypted traffic are considered.

### 3.4 Dataset Preparation

Captured traffic is organized into a labeled dataset.

The dataset contains:

- Raw packet captures.
- Processed network sessions.
- Extracted features.
- Session labels.
- Attack category information.

The initial dataset target is at least 5,000 labeled sessions, with approximately half representing benign activity.

### 3.5 Feature Extraction

AgentNet uses two feature categories:

**Protocol-Aware Features (Plaintext Traffic)**

- JSON-RPC method sequences.
- Tool-list changes across sessions.
- Message sizes.
- Request and response timing.

**Network-Level Features (TLS Traffic)**

- Packet sizes.
- Packet directions.
- Inter-arrival times.
- Traffic sequences.

### 3.6 Intrusion Detection System

The detection system contains two main approaches:

**Baseline Models**

- Random Forest
- XGBoost
- Small Multi-Layer Perceptron (MLP)

**Proposed Detection Models**

- Protocol-aware feature-based detection.
- 1D-CNN or GRU models for network traffic sequences.

The proposed system is compared against the baseline to evaluate whether additional protocol-aware and sequence-based features improve detection performance.

## 4. Hardware Architecture and Verification Status

The repository contains an initial safe hardware implementation using:

- **Raspberry Pi as gateway (agreed design, D11):** the Pi runs the same Python MCP server as the software testbed. Its device tools forward commands to the ESP32.
- **ESP32 as the physical device:** it switches its built-in LED (and a buzzer, if fitted) and returns readings (simulated temperature/humidity or Wi-Fi signal strength). An external DHT22/BME280 sensor is optional.
- **Agents (MCP client / LLM agent)** call the Pi's MCP server, preferably from a separate machine on the same network so the MCP traffic crosses the physical network.
- **Pi ↔ ESP32 link:** HTTP or MQTT over Wi-Fi (visible to Wireshark); Serial is allowed, but Wireshark cannot capture it.
- A Wi-Fi access point or managed switch with port mirroring for traffic capture.

```
Agent (laptop/Pi) ──MCP over HTTP──> MCP server on Raspberry Pi ──HTTP/MQTT/Serial──> ESP32 (LED, buzzer, readings)
```

Device tools use the same names and arguments as the software testbed: `list_devices`, `read_sensor(sensor_id)`, `set_led(device_id, on, color)`, `sound_buzzer(device_id, duration_ms)`.

The initial safe MCP/HTTP slice is now physically verified: the Pi gateway is `192.168.10.1` on
`wlan0`, the ESP32 endpoint is `192.168.10.205`, and 24 benign sessions across four read-only
profiles and four benign collection runs have valid, hashed PCAP evidence. Two additional
authorization-denial-only sessions are recorded in `H-DENY-01`; both are `Failed` attempts with
zero physical actuation. Hardware feature extraction and descriptive domain-shift screening are
complete in the generated hardware working set; no-fit model scoring is complete for four approved
serialized software-trained artifacts. The result is preliminary benign false-positive analysis,
not hardware attack recall.

## 5. Technology Stack

| Area | Technologies |
|---|---|
| Programming | Python |
| Agent Protocols | MCP SDK, A2A SDK |
| Agent Framework | LangGraph |
| Local LLMs | Ollama |
| Backend | FastAPI |
| Traffic Capture | Wireshark, tcpdump |
| Packet Analysis | Scapy, PyShark |
| Data Processing | Pandas, NumPy |
| Machine Learning | Scikit-learn, XGBoost |
| Deep Learning | PyTorch |
| Explainability | SHAP |
| Hardware | ESP32, Raspberry Pi |

## 6. Overall Data Flow

1. MCP servers and A2A agents communicate.
2. Benign or controlled attack sessions are generated.
3. Network packets are captured.
4. Captures are processed into sessions.
5. Sessions are labeled and organized into the dataset.
6. Features are extracted from plaintext or TLS traffic.
7. Baseline and proposed detection models analyze the features.
8. Model performance is evaluated using classification and generalization metrics.

## 7. Project Scope

AgentNet focuses on MCP and A2A communication over HTTP-based transports.

MCP stdio transport is excluded because it does not generate network traffic for this project's network-level analysis.

The project covers software-based experiments first, followed by hardware-based validation.
