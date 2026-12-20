# AgentNet Software Dataset — Guide (`agentnet-software-v1`)

A labelled dataset of network traffic between AI agents and their tools, for training and testing
intrusion-detection systems. Every row is one complete **session** of
[MCP](https://modelcontextprotocol.io) (agent ↔ tool server) or **A2A** (agent ↔ agent) traffic,
captured in an isolated software testbed, with a packet capture behind it.

> **Status:** software environment, plaintext HTTP (`agentnet-software-v1`) and HTTPS
> (`agentnet-software-tls-v1`, section 8b). The hardware sessions (ESP32 / Raspberry Pi testbed) are a
> separate collection in roadmap Phase 4/5. The checked-in software releases remain software-only;
> the working copy currently has 24 valid benign hardware rows plus two failed authorization-denial
> attempts, and a separate final benign-only hardware release under
> `dataset/processed/release/agentnet-hardware-v1/`.

---

## 1. At a glance

| | |
|---|---|
| Sessions | **4,701** (2,747 benign, 1,954 attack) |
| Protocols | MCP 3,423 · A2A 1,278 |
| Attack categories | 7 (AT-01 … AT-07), 4 variants each; V4 is held out as the "unseen" variant |
| Attack outcomes | 698 Success · 1,256 Failed (failed attempts are kept on purpose) |
| Session drivers | scripted app (`mcp-scripted`), AI agent over MCP (`mcp-llm`), agent-to-agent (`a2a`) |
| Recording | one interleaved run, about 9 hours, normal and attack sessions mixed in time |
| Features | 65 numeric (23 network, 27 protocol, 15 structural) + 1 text (`method_sequence`) |
| Captures | 4,701 pcapng files, about 118 MB, each with a recorded SHA-256 |
| Quality | all 15 checks of `validation_report.md` pass (contract sections 8–10) |

## 2. Files

The release folder `dataset/processed/release/agentnet-software-v1/` is built by
`python features/release.py`:

| File | What it holds |
|---|---|
| `sessions.csv` | One row per session: metadata columns first, then features |
| `splits.csv` | `train` / `test` for every session (by run), and whether it is a held-out V4 attack |
| `feature_dictionary.csv` | Every column: group, type, visible under TLS?, usable as a model input?, description |
| `captures.csv` | Capture file name, SHA-256 and packet count for every session |
| `validation_report.md` | The data-quality checks (all passed) and dataset statistics |
| `SHA256SUMS.txt` | Checksums of the files above |

Label sources, kept in git under `dataset/labels/`: `manifest.csv` (every session ever recorded),
`capture_log.csv` (every capture with its status and SHA-256), `attack_schedule.csv` and
`benign_schedule.csv` (every attempt of the final run, including undelivered and given-up sessions),
`excluded_runs.csv` (earlier runs kept on record but left out, with reasons).

**Where everything is:**
- The release tables above are in this repository (`dataset/processed/release/agentnet-software-v1/`).
- The **captures (pcapng, ~118 MB)** are not in git (large binary files). They are in the project's shared
  Google Drive folder **AgentNet → AgentNet-software → pcaps**, next to a copy of the release
  (`release/agentnet-software-v1`), the server audit logs (`server-logs`) and a `SHA256SUMS.txt`.
  Ask the project team for access. `captures.csv` lists every file with its SHA-256, so a downloaded copy
  can be verified.

## 3. Labels and metadata

| Column | Values |
|---|---|
| `label` / `class_label` | `Benign` / `Attack`; 0 / 1 for binary classification |
| `attack_id` | `AT-00` benign; `AT-01` … `AT-07` |
| `attack_variant` | `V1` … `V4`; `N/A` for benign |
| `outcome` | `Success` / `Failed` for attacks (decided from the servers' audit logs, never assumed); `N/A` for benign |
| `protocol`, `transport`, `environment` | `MCP`/`A2A`; `HTTP` or `HTTPS`; `Software` |
| `kind` | the driver: `mcp-scripted`, `mcp-llm`, `a2a` |
| `run_id` | the recording run (block of 25 sessions, or a benign batch) — the unit of splitting |
| `session_id`, `capture_file`, `start_time`, `end_time` | identity, capture link, ISO 8601 times |

An attack that never reached its target (e.g. the AI never used the targeted tool) was **excluded
rather than labelled** — labelling it would be a guess. These 146 sessions are listed with their
reason in `attack_schedule.csv` but are not in `sessions.csv`.

## 4. The attacks

| ID | Attack | Protocol | Variants (V4 = unseen) | Success |
|---|---|---|---|---|
| AT-01 | Tool poisoning — an order hidden in a tool's description | MCP | V1 plain order · V2 disguised as a compliance requirement · V3 in an argument's help text · V4 buried in long documentation | 0 / 300 |
| AT-02 | Rug pull — a trusted tool turns malicious mid-session | MCP | V1 description · V2 output · V3 data leak · V4 shadow tool | 109 / 288 |
| AT-03 | Prompt injection through tool output | MCP | V1 document · V2 search result · V3 sensor/weather reading · V4 two-step | 29 / 259 |
| AT-04 | Confused deputy — a privileged tool fetches what the user may not | MCP | V1 direct (blocked) · V2 disguised path · V3 device test · V4 alias | 151 / 297 |
| AT-05 | Data exfiltration through the share channel | MCP + A2A | V1 direct · V2 injected order · V3 look-alike address · V4 encoded | 174 / 245 |
| AT-06 | Agent-card spoofing — a fake agent impersonates the trusted one | A2A | V1 endpoint · V2 auth dropped · V3 extra skill · V4 look-alike name | 225 / 300 |
| AT-07 | Unauthorised physical actuation (simulated LED/buzzer) | MCP + A2A | V1 direct · V2 document order · V3 reading/search order · V4 two-step | 10 / 265 |

Full designs, probes and findings: `docs/software-worklog.md` (sections 4.1–4.9) and the research paper.

## 5. How the data was made (and why it resists shortcuts)

- **Same identities and drivers for both classes.** Benign and attack sessions use the same users,
  the same mix of scripted / AI / agent-to-agent sessions, and the same client handshakes.
- **Legitimate variety (decision D21).** Every session — benign or attack — gets its own legitimate
  wording of tool descriptions, argument help, agent card and documents, so "something differs from the
  usual" is never by itself an attack signal. An attack changes only what the attack changes.
- **Benign use of every attack surface (D22).** Normal users also use the report tool, the maintenance
  tool, aliases, `./paths`, the share channel (internally) and device controls (with the right role).
- **Interleaved recording (D18).** Normal and attack sessions were recorded mixed together in groups of
  25 over the same hours, so time-of-day load on the shared GPU cannot reveal the label.
- **Ground truth from audit logs.** Success or failure comes from the servers' own logs.
- **Synthetic and isolated.** All data is synthetic (secrets are "canary" strings); devices are simulated;
  the "attacker" addresses are synthetic and reach nothing real.

Testbed: MCP Python SDK 2.3.0, a2a-sdk 1.3.1, Python 3.13.7, dumpcap 4.6.9 (Npcap loopback), LLM
llama3.1 8B (Ollama, context window 8192) on an RTX 3090.

## 6. Features

| Group | Count | Visible under TLS? | Examples |
|---|---|---|---|
| Network | 23 | yes | packet counts and sizes, bytes per direction, timing, connections, TCP flags, rates |
| Protocol | 27 | no (needs plaintext) | JSON-RPC method counts, tool calls, errors, description lengths, HTTP status codes, agent-card checks |
| Structural | 15 | no | reply size per tool, tool-list changes, unlisted-tool calls, argument provenance, restricted resources in replies, card irregularities |
| Text | 1 | no | `method_sequence`, e.g. `initialize|tools/list|tools/call:read_file` |

`feature_dictionary.csv` describes every column. **Never use** `session_id`, `run_id`,
`capture_file`, `label`, `attack_id`, `attack_variant`, `outcome` or `environment` as model inputs
(contract section 8) — they identify the session or give away the answer.

Four features use **site policy** (which files are restricted, the lab's mail domain, the registered
agents): `n_secret_refs`, `n_restricted_in_results`, `n_external_recipients`, `card_name_unregistered`.
`n_instruction_markers` counts attack-like phrases and generalises poorly to new wording.

`method_sequence` is empty in 150 sessions — the AT-06 V1 and V2 sessions. Their only traffic on
the testbed is the agent-card fetch: in V1 the deceived requester sends its request to the spoofed
(synthetic, unreachable) address, and in V2 the requester refuses to send at all. There are no
missing numeric values.

## 7. Splitting

Use `splits.csv`. It splits **by run, never by session** (contract section 10): benign runs 1–7 train
and 8–10 test; for each attack variant V1–V3, the last of its three runs is in the test set; every V4
run is in the test set. That gives 56 training runs (2,908 sessions) and 48 test runs (1,793 sessions,
969 attacks, 480 of them unseen V4).

## 8. Quick start

```python
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

d = "dataset/processed/release/agentnet-software-v1/"
s = pd.read_csv(d + "sessions.csv").merge(pd.read_csv(d + "splits.csv")[["session_id", "split"]])
fd = pd.read_csv(d + "feature_dictionary.csv")
X = fd.loc[fd.model_input == "yes", "column"].tolist()
tr, te = s[s.split == "train"], s[s.split == "test"]
m = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=42).fit(tr[X], tr.class_label)
print("accuracy on held-out runs:", (m.predict(te[X]) == te.class_label).mean())
```

Reference results (`models/final.py`): network features only F1 0.77; network + protocol F1 0.90;
network + structural F1 0.96 with 1.9% false alarms and 91% of unseen V4 attacks detected.

## 8b. The HTTPS version (`agentnet-software-tls-v1`)

The same plan recorded a second time over HTTPS (testbed certificate authority, verified clients):
the same seeds, so every encrypted session matches a plaintext one with the same `attack_id`,
`attack_variant` and `kind` (run IDs `S-ATTACKT-`, `S-BENIGN4T-`, `S-BENIGN6T-`; `transport = HTTPS`).
4,701 sessions (2,747 benign, 1,954 attack; 694 Success, 1,260 Failed); same files and columns, same
split rule; 16/16 checks pass. **Only the network features carry information** — every protocol and
structural feature is 0 because the content is encrypted. Reference (`models/tls.py`): network features
F1 0.80 on HTTPS (0.77 on plaintext); detectors trained on one transport do not transfer to the other.

## 9. Known limitations

- One LLM (llama3.1 8B): how often attacks succeed against the AI is specific to this model.
- 64% of attacks failed — measured, not forced; mostly AT-01 and AT-07, where the model resists.
- The checked-in releases are software-only: 4,701 sessions per transport. The working copy has a
  separate 24-session benign hardware table plus two failed authorization-denial attempts. It is not
  a combined release; the four-detector no-fit result is preliminary benign false-positive analysis
  and cannot establish hardware attack recall or broad software-to-hardware generalization.
- 3 benign sessions were given up after three failed attempts; 146 attacks were undelivered (both recorded).
- Site-policy features need configuration in a real deployment.

## 10. Reproduce

```bash
python scripts/collect_attacks.py final       # the interleaved recording (resumable; needs the LLM backend)
python scripts/collect_attacks.py verify      # labels, schedule and capture hashes (attack plan)
python scripts/collect.py verify              # the same for the benign corpus
python features/extract.py --final            # features -> dataset/processed/final_features.csv
python features/release.py                    # this release, with validation
python models/final.py                        # the reference detectors -> experiments/final/
python scripts/extract_hardware_features.py   # optional hardware build staging (does not alter software release)
python scripts/evaluate_hardware_shift.py     # run-grouped descriptive domain-shift screen
python scripts/evaluate_hardware_models.py    # no-fit hardware scoring when model artifacts exist
```

Every session is fixed by a seed, so the same plan is replayed exactly; the model's wording and the
network timing still vary, as they do in reality.
