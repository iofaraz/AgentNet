# AgentNet — Phase 7 Report (Software and Hardware)

## Phase Name
Network Traffic Collection and Dataset Creation — software environment

> The software release remains unchanged and separately versioned. Hardware artifacts are a
> preliminary generated working-copy dataset used for validation and cross-environment analysis.

## 1. Objective

Record the benign and attack traffic of the software testbed in one controlled run, turn every
session into a labelled, validated row of features, and prepare leakage-free training and test splits.

## 2. Completed Tasks

- Recorded the final dataset in one **interleaved run** of about 9 hours: the 2,500 benign sessions and
  the 2,100-session attack plan were alternated 25 sessions at a time, always advancing the collection
  that was further behind, so time-of-day load on the shared GPU cannot reveal the label (D18, D22).
  The run is resumable; it survived one tool hang (fixed) and one tunnel outage (waited out automatically).
- Organised and validated the captures: one pcapng per session, each with its SHA-256 in the capture
  log; both collections passed verification; everything is backed up to the shared drive.
- Extracted one row per session with **65 numeric features** — 23 network (visible even under TLS),
  27 protocol, 15 structural — plus the JSON-RPC method sequence.
- Assigned labels and outcomes from the manifest and the servers' audit logs; excluded the earlier runs
  and the undelivered attacks, with recorded reasons.
- Checked data quality against the contract (section 9): all 15 checks pass (unique IDs, every capture
  present and unchanged, valid and consistent labels, ordered timestamps, readable captures, valid
  feature values, no missing numeric values, no duplicate or conflicting feature vectors, failed
  attacks retained, excluded runs absent, no identifiers among model features, split by run,
  V4 only in the test set).
- Prepared the splits by run: 56 training runs (2,908 sessions) and 48 test runs (1,793 sessions,
  969 attacks, 480 of them the unseen V4).
- Built the release folder and the dataset guide (`docs/dataset-guide.md`).

## 3. Implementation Details

| Item | Value |
|---|---|
| Sessions | 4,701 (2,747 benign, 1,954 attack) |
| Protocols | MCP 3,423 · A2A 1,278 |
| Attack outcomes | 698 Success · 1,256 Failed |
| Captures | 4,701 pcapng files, about 118 MB |
| Features | 23 network · 27 protocol · 15 structural · 1 text |
| Split | by run; V4 held out |

## 4. Generated Files

| File | Description |
|---|---|
| `features/extract.py` | Session features from the captures (`--final` for this dataset) |
| `features/release.py` | Builds and validates the release |
| `dataset/processed/release/agentnet-software-v1/` | `sessions.csv`, `splits.csv`, `feature_dictionary.csv`, `captures.csv`, `validation_report.md`, `SHA256SUMS.txt` |
| `docs/dataset-guide.md` | How the dataset was made and how to use it |
| `models/final.py` | Reference detectors on the release (Phases 8–9 preview) |
| `scripts/extract_hardware_features.py` | Hash-checks and extracts the hardware feature table |
| `scripts/evaluate_hardware_shift.py` | Run-grouped descriptive software/hardware shift screen |
| `dataset/processed/release/agentnet-hardware-v1/` | Final benign-only hardware release with sessions, features, captures, splits, and validation metadata |

## 5. Testing Results

- Release validation: 15 of 15 checks passed; every capture re-hashed and unchanged.
- Reference detectors on the held-out runs: network features only F1 0.77 (false alarms 16–20%);
  network + protocol F1 0.90; network + structural F1 0.96 with 1.9% false alarms and 91% of the unseen
  V4 attacks detected. Adding the 12 contract-completion columns changes little (structural F1 0.963).

## 6. Outcome

A structured, labelled, validated software dataset with documented features, reproducible scripts
and leakage-free splits.

### Hardware outcome

The hardware integration is complete for the preliminary evidence slice: 24 valid benign MCP/HTTP
sessions plus two physical authorization-denial attempts, 65 numeric features for the benign
working table, zero missing values, zero duplicate benign feature rows, and five collection runs.
The hardware manifest and capture audit pass, and the descriptive shift screen compares the sample
with 1,929 benign MCP/HTTP software sessions across 20 software runs. This is not a combined release
and does not establish attack detection, hardware attack recall, or hardware generalization.

The two physical denial-only rows are retained separately with `Failed` outcomes. They document
the Pi authorization boundary and zero physical actuation; they are not successful hardware attacks.

## 7. Limitations

- 4,701 software sessions; the 5,000-session project target is met together with the hardware sessions.
- Plaintext HTTP only for this hardware slice; hardware TLS is not implemented.
- The captures are kept on the shared drive, not in git (size); `captures.csv` lists their checksums.
- Hardware PCAPs, labels, and generated feature tables remain outside the checked-in software release.

## 8. Next Phase
The separate `agentnet-hardware-v1` final metadata and run-group inventory are complete.
Phase 8 no-fit hardware scoring is also complete using approved artifacts. The next phase is
**Phase 10 — final hardware limitations, report, presentation, and demonstration**.
