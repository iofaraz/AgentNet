# Hardware label validation

`scripts/validate_hardware_labels.py` is the hardware-only independent label
pipeline. It checks the existing physical manifest/capture log and the
separate `HardwareSimulator` collection without modifying either source.

The rule validator independently derives:

- `Benign` from `AT-00` and `benign` simulator evidence;
- `Attack` from AT-01 through AT-07 attack rows;
- simulator outcomes from `attack_detected`, safety flags, packet metadata and
  result/session consistency;
- physical evidence from capture hashes, packet/drop notes and manifest
  attack/label consistency.

Run it with:

```sh
python scripts/validate_hardware_labels.py
```

Outputs are written to `dataset/processed/hardware_validation/`:

- `validated_labels.csv` — rule-derived labels and evidence status;
- `reviewer_template.csv` — blank columns for two independent reviewers;
- `validation_report.json` and `validation_report.md` — counts, errors and
  Cohen's kappa status.

Cohen's kappa is never fabricated. After two reviewers independently fill
`reviewer_a_label` and `reviewer_b_label`, export them as separate CSV files
with `session_id` and `label` columns, then run:

```sh
python scripts/validate_hardware_labels.py \
  --reviewer-a reviewer_a.csv --reviewer-b reviewer_b.csv
```

The current repository run reports the rule validation and deliberately marks
kappa as pending until actual independent reviewer labels are supplied.

The next hardware-only P4 analysis is generated with:

```sh
python scripts/hardware_toollist_analysis.py
```

It writes `dataset/processed/hardware_simulator/tool_list_analysis.csv`,
comparing eligible simulator results with the approved tool-list baseline and
the preceding approved result for the same service. Non-tool-list scenarios
are retained and marked ineligible rather than silently discarded.
