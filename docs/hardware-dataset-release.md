# Hardware dataset release policy

The hardware evidence is maintained as a separate hardware artifact,
`agentnet-hardware-v1`. It is not merged into or used to modify the
software release `agentnet-software-v1`.

## Contents

The artifact may contain:

- the hardware manifest subset and capture-log rows;
- hash-checked feature tables using the shared 65 numeric features;
- collection-run metadata and validation reports;
- references to raw PCAPs stored on the Pi or approved external storage.

Raw PCAPs are not committed as part of this artifact. Their filenames and
SHA-256 values remain in the capture log.

## Current verified scope

The final release contains 24 valid sessions across four benign collection
runs:

- 24 benign read-only MCP/HTTP sessions across `H-PILOT-01` and `H-DIV-01` to
  `H-DIV-03`.

The two physical authorization-denial attempts in `H-DENY-01` and all excluded
captures are provenance evidence only and are not included in the final release.
The release separately contains an `attacks/` artifact with 50 authorized offline
mock interactions: ten each for AT-01, AT-02, AT-03, AT-04, and AT-07. These are
not physical attacks and are never merged with the benign subset.

The benign feature table remains the primary hardware shift-analysis input. The
two denial-only rows may be included in a separate descriptive feature table,
but they must not be used to claim hardware attack recall or successful attack
detection.

## Validation and separation rules

1. Validate the shared manifest before building an artifact.
2. Verify every selected capture's PCAPNG header, readability, and SHA-256.
3. Require nonzero packet evidence and zero capture drops for newly collected
   rows.
4. Keep collection runs intact; never perform a random row-level split across
   sessions from the same run.
5. Exclude raw identifiers, addresses, ports, labels, outcomes, and run IDs from
   model features.
6. Do not fit or retrain any model while producing the hardware artifact.
7. Keep unsupported hardware AT-05 and AT-06 out of the artifact while retaining
   them in the global software taxonomy and software dataset.

## Current status

The reproducible final release and run-group splits are complete. It is a
benign-only descriptive release; hardware attack recall, TLS, A2A, and
retraining remain out of scope.
