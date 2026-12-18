# AgentNet — Phase 8 Report (Software baseline and hardware evaluation boundary)

## Status

The software baseline is implemented and evidenced. Hardware scoring support is implemented as a
no-fit harness, but no serialized software-trained estimators are present, so no hardware model
score is claimed.

## Verified hardware contribution

- `scripts/evaluate_hardware_models.py` loads existing artifacts only and never calls `fit()`.
- It validates numeric feature names, scores hardware rows, and preserves collection-run grouping.
- With no artifact supplied, it writes an explicit blocked result for 24 hardware sessions across
  four runs.

## Limitation and next action

Providing approved serialized model artifacts is required for hardware false-positive scoring.
Retraining and model release changes are outside the current hardware-only scope.
