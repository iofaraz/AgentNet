# AgentNet — Phase 10 Report (Final evaluation boundary)

## Status

Software validation and reporting are substantially complete. Hardware finalization is preliminary:
collection, artifact validation, feature extraction, and descriptive shift screening succeeded, but
final hardware model scoring remains pending approved serialized software-trained model artifacts.

## Verified hardware evidence

- 24 valid benign MCP/HTTP sessions across four benign collection runs, plus two physical
  authorization-denial attempts in `H-DENY-01`.
- 65 numeric features, zero missing values, zero duplicate feature rows.
- Manifest validation: 12,738 sessions, zero errors and zero warnings.
- Hardware audit: 26 valid and 9 excluded attempts when legacy packet-note checks are disabled;
  the two new denial-only rows contain packet/drop evidence and pass strict validation.
- Run-grouped comparison against 1,929 benign MCP/HTTP software sessions.
- Separate Phase 6 mock-attack evidence: 50 valid loopback-only MCP/HTTP sessions, 10 per supported
  scenario across 10 runs, all detected, zero drops, strict audit pass, and canonical
  feature-schema compatibility.

## Remaining hardware work

Run the no-fit evaluator if model artifacts become available, report false-positive behavior by
complete hardware collection run, and preserve the limitation that hardware attack evidence is
limited to mock sessions and two authorization-denial attempts; it cannot measure physical-device
attack recall. Do not modify the software release or retrain models under the current scope.
