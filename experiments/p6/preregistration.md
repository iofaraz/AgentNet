# P5/P6 pre-registration (software side)

Written before `models/p6.py` was run for the first time. The thresholds below are not changed after seeing results.
Any deviation is listed at the end of `experiments/p6/report.md`.

## Common rules

- **Data:** the frozen releases `agentnet-software-v1` (plaintext) and `agentnet-software-tls-v1` (HTTPS).
  They are read, not changed.
- **Split:** the published run-level split from `models/final.py`.
  - Benign runs 08–10 are used for testing.
  - For variants V1–V3, the last run of each variant is used for testing.
  - Every V4 run is used for testing (V4 is never seen in training).
  - Sessions from one run are never split between train and test.
- **Primary metric:** F1 of the attack class at threshold 0.5 on the whole test split.
- **Also reported:** precision, recall, ROC-AUC, PR-AUC, false-positive rate, V4 recall, and recall on successful and on failed attacks.
- **Uncertainty:** 95% percentile confidence intervals from a run-group bootstrap.
  - 2,000 resamples, seed 42.
  - Benign test runs and attack test runs are resampled separately, with replacement.
  - A resampled run brings all its sessions with it.
  - Comparisons are paired: both models are scored on the same resampled runs.
- **Seeds:** the neural models are trained with seeds 42, 43, 44, 45 and 46.
  - The seed-42 model is the primary one.
  - The mean ± standard deviation over the five seeds is reported for stability.

## H1 — protocol-aware beats network-only

- **Population:** the plaintext test split.
- **Baseline:** Random Forest on the 16 `NETWORK` features.
- **Protocol-aware model:** Random Forest on `NETWORK` plus the structural protocol features. This is the published "network + structural" model.
- **Supported** if the paired bootstrap 95% CI of ΔF1 (protocol-aware minus baseline) lies entirely above 0.

## H2 — a packet-sequence model beats aggregate features on encrypted traffic

- **Population:** the HTTPS (TLS) test split.
- **Aggregate model:** Random Forest on the 16 `NETWORK` features of the TLS captures.
- **Sequence model:** a 1D-CNN on the first 128 TCP packets of each session.
  - Each packet has 4 channels: direction, signed size, log inter-arrival time and log cumulative bytes.
  - No addresses, ports or payload bytes are used. The server port is used only to decide each packet's direction.
- **Ablation:** a GRU on the same input.
- **Also reported:** a late-fusion model that averages the probabilities of the aggregate model and the CNN.
- **Outcome rule** (paired bootstrap 95% CI of ΔF1, CNN minus aggregate):
  - **Supported** if the CI lies entirely above 0.
  - **Refuted** if the CI lies entirely below 0.
  - **Inconclusive** otherwise.

## H3 — software-trained detector transfers to hardware

- **Model:** the software-trained Random Forest (`NETWORK`), trained on all plaintext software training data.
- **Population:** every labelled hardware session in the repository:
  - `agentnet-hardware-v1`: physical, benign;
  - `hardware_simulator`: simulator, failed attacks and benign.
- **Supported only if** all of the following hold:
  - there are at least 30 hardware attack sessions and at least 30 hardware benign sessions;
  - recall is at least 0.5;
  - the false-positive rate is at most 0.10.
- **Otherwise** the result is reported as **not testable / descriptive only**.

## Generalization matrix rows (declared in advance)

- Unseen variant (V4).
- Unseen collection runs (seen variants, later run).
- Plaintext → TLS and TLS → plaintext.
- Software → hardware.
- Rows for another LLM, another MCP server implementation, and other tool names, ports and rates are declared as **not available**. Claims are narrowed accordingly.
