# P0 Baseline Record

This file records the repository state before the P0 completion work and is the reference point for all new software and hardware experiments.

## Baseline identity

| Field | Value |
|---|---|
| Baseline commit | `24b4430775ba5e8eac657aa24a244f6d67897aaa` |
| Branch | `main` |
| Contract | `docs/attack-dataset-contract.md` v1.2 |
| Baseline date | 2026-12-20 |
| New-work policy | Preserve the current software release; version expanded data separately |

The commit above is the recorded baseline. A Git tag may be created later by the repository owner, but the commit hash is the authoritative P0 reference in this checkout.

## Existing release artifacts

| Release | Scope | Checked-in tables |
|---|---|---|
| `agentnet-software-v1` | Plaintext software traffic | `sessions.csv`, `splits.csv`, `captures.csv`, `feature_dictionary.csv`, validation report, checksums |
| `agentnet-software-tls-v1` | HTTPS software traffic | `sessions.csv`, `splits.csv`, `captures.csv`, `feature_dictionary.csv`, validation report, checksums |
| `agentnet-hardware-v1` | Preliminary benign physical Pi–ESP32 MCP/HTTP traffic | benign feature/session tables, splits, metadata, checksums |
| hardware `attacks/` release | Offline/mock attack-boundary evidence | mock attack tables and checksums; not physical attack evidence |

The software PCAPs remain external to Git as documented in the README. Their location and checksum verification procedure must be available before any rebuild or release audit.

## Baseline validation results

Commands run from the repository root:

```text
python scripts/manifest.py validate dataset/labels/manifest.csv
12738 session(s), 0 error(s), 0 warning(s)
```

The manifest contains 12,712 software rows and 26 hardware rows at this baseline. It contains 8,653 benign rows and 4,085 attack rows across the working manifest. These counts are manifest-wide and must not be confused with the separately released 4,701-session software corpus or the 24-session benign physical subset.

The hardware audit currently reports 26 valid hardware rows and 9 excluded attempts, but 11 legacy benign rows lack the newer packet/drop evidence in their notes. Those historical rows are not silently rewritten. New physical sessions must use the P0 evidence index and must include independent packet/capture verification.

## Baseline rules

1. Do not modify the existing software release tables or retrain its reported models as part of P0.
2. Do not change manifest columns, label spellings, attack IDs, or outcome semantics without agreement under contract v1.2.
3. Add new hardware and expanded experiments under a new release/experiment version.
4. Keep failed attacks, broken captures, and excluded runs traceable; never delete them to improve counts.
5. Treat `outcome` as the ground-truth attack objective result, not as a detector prediction.

## Checksums

The release checksum files are the authoritative checksums for the checked-in release tables:

- [`agentnet-software-v1/SHA256SUMS.txt`](../dataset/processed/release/agentnet-software-v1/SHA256SUMS.txt)
- [`agentnet-software-tls-v1/SHA256SUMS.txt`](../dataset/processed/release/agentnet-software-tls-v1/SHA256SUMS.txt)
- [`agentnet-hardware-v1/SHA256SUMS.txt`](../dataset/processed/release/agentnet-hardware-v1/SHA256SUMS.txt)

Future releases must add their own checksum file and must not replace these baseline files.
