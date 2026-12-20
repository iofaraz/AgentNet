# AgentNet — Phase 8 Report (Software baseline and hardware evaluation boundary)

## Status

The software baseline is implemented and evidenced. Hardware scoring is now complete as a no-fit
evaluation using the approved serialized software-trained detector artifacts in `experiments/models/`.
No hardware model was fitted or retrained.

## Verified hardware contribution

- `scripts/evaluate_hardware_models.py` loads existing artifacts only and never calls `fit()`.
- It validates numeric feature names, scores hardware rows, and preserves collection-run grouping.
- Four artifacts were scored: RF/XGBoost network-only and RF/XGBoost network-plus-structural.
- The evaluator reports `status=complete` for 24 benign hardware sessions across four benign runs.
- False-positive counts were: RF network 12/24, XGBoost network 10/24, RF structural 9/24, and
  XGBoost structural 3/24. These are descriptive benign false-positive results, not recall scores.

## Limitation and next action

The hardware sample remains small and workflow-specific. The two physical denial-only attempts are
not included in the benign scoring table, and hardware attack recall remains unmeasured. Retraining
and model release changes remain outside the current hardware-only scope.
