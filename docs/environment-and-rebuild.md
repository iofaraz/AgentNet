# Environment and Rebuild Procedure

This document defines the P1 reproducibility workflow for `agentnet-expanded-v2`.

## Environment policy

- Python target: 3.13.x.
- Dependencies: exact versions are pinned in [`requirements.txt`](../requirements.txt).
- The environment report records Python, operating system, architecture, Git commit, dependency-file hash, installed package versions, and CUDA availability when PyTorch is installed.
- Software experiments may run in Docker or a local virtual environment.
- Hardware capture remains native on the Raspberry Pi because it requires the physical wireless interface, dumpcap permissions, and the installed ESP32 testbed.
- Secrets, Wi-Fi credentials, tokens, and private PCAP locations must never be written into the report.

## Local smoke rebuild

From the repository root:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install --upgrade pip
.venv\Scripts\python -m pip install torch==2.15.0 --index-url https://download.pytorch.org/whl/cpu
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python scripts\rebuild.py --smoke
```

The smoke rebuild does not require the external software PCAPs. It records the environment, validates the shared manifest, verifies checked-in release checksums, checks the evidence-index schema, and runs the dependency-light manifest contract tests.

The local copy of the external software corpus is expected at `AgentNet-software/` when available. This directory is explicitly ignored by Git and must never be committed or pushed. To verify it without modifying the data, run:

```powershell
.venv\Scripts\python.exe scripts\rebuild.py --smoke --external-root AgentNet-software
```

This checks every path listed by `AgentNet-software/SHA256SUMS.txt` and validates the corpus manifest.

After installing every pinned dependency, run the complete non-live suite with:

```powershell
python scripts/rebuild.py --smoke --full-tests
```

If the full suite cannot import the MCP/ML stack, the report identifies the missing packages; the core smoke command remains useful for validating the dataset contract and frozen release artifacts.

The output defaults to `experiments/rebuild/smoke/` and includes `environment.json`, `rebuild_report.json`, and `pytest.txt`.

## Docker smoke rebuild

```powershell
docker compose run --rm agentnet-smoke
```

The Docker image includes TShark for offline parsing. It does not capture traffic from the host Wi-Fi interface and must not be used as a substitute for supervised hardware capture.

## Full experiment rebuild

The full feature/release/model rebuild is intentionally separate from the smoke rebuild because it requires the software PCAP directory that is currently stored outside this checkout. Once that directory is available, the next P1/P4 implementation will add the release-output override and execute the expanded-v2 pipeline without overwriting v1.

Until then, do not run a command that writes `agentnet-software-v1` or `agentnet-software-tls-v1` as a reproducibility test. Those directories are frozen baseline artifacts.

## Hardware environment capture

On the Pi, run the same environment report from the repository root before each collection run:

```sh
python3 scripts/environment_report.py --output dataset/processed/rebuild/<run-id>/environment.json
```

Add the resulting report reference to the run metadata and evidence index. The report is descriptive and does not contain credentials.
