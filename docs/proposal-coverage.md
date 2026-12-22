# How much of the proposal the project covers

This document checks the Stage-1 proposal ("Protocol-Aware, Encryption-Robust Intrusion Detection for MCP
and A2A Agent Networks", 25 Oct 2026) against the repository.

**Method.** The proposal is split into 54 separate promises, taken from its Sections 2, 3, 6, 7 and 8.
Each promise is scored:

| Score | Meaning |
|---|---|
| 1 | Done |
| 0.5 | Partly done, or done differently |
| 0.25 | Small part done |
| 0 | Not done |

Coverage is the average score. Promises that are prepared but still waiting for data or people count
as not done until their results exist.

| | Coverage |
|---|---|
| **Whole proposal** | **74.4 %** (67.1 % before the validity work of 22 Dec 2026; 71.7 % before the third-party server test) |
| Software side (44 promises) | 83.3 % |
| Hardware side (10 promises) | 35.0 % |

## By area

| Area | Coverage | Main gaps |
|---|---|---|
| Release: data, CSVs, labels, datasheet, threat model, rebuild | 100 % | — |
| Detector design | 93 % | Tool-list changes are compared within one session, not between sessions |
| Software testbed | 80 % | LangGraph was not used |
| Metrics | 79 % | Cohen's kappa is still waiting for reviewers |
| Hypotheses H1–H3 | 67 % | H1 met; H2 tested but not met; H3 not testable |
| Experiments E2–E7 | 68 % | E5: unseen server tested with normal traffic only, unseen LLMs waiting for data; E6 hardware attacks; E7 manual check |
| Dataset size and mix (E1) | 69 % | One LLM so far; 4,701 sessions, not 5,000 |
| Attacks | 63 % | All 7 in software; almost none live on hardware |
| Labels and validity | 75 % | Ports and padding are not randomised; kappa waiting for reviewers |
| Hardware testbed | 35 % | ESP32 behind a Pi gateway (agreed deviation D11); no relay, no Pi LLM agent or attacker |

## Validity work added on 22 Dec 2026

| Proposal promise | What was done | Where |
|---|---|---|
| Generator-field negative control "must stay near chance" | Done | [`models/validity.py`](../models/validity.py), [`experiments/validity/report.md`](../experiments/validity/report.md) |
| SHAP per class | Done: TreeExplainer on the 8-class Random Forest | same |
| Session **and flow** CSVs | Done: 14,004 plaintext and 14,030 HTTPS TCP connections | [`features/flows.py`](../features/flows.py), `dataset/processed/flows/` |
| Manual label check and Cohen's kappa | **Ready, waiting for two reviewers** | [`scripts/label_review.py`](../scripts/label_review.py) |
| Benign traffic from third-party MCP servers; "unseen servers" | **Done (23 Dec 2026):** 100 normal sessions, all valid | [`scripts/collect_thirdparty.py`](../scripts/collect_thirdparty.py), [`experiments/thirdparty/report.md`](../experiments/thirdparty/report.md) |
| 3+ local LLMs; "unseen LLMs" | **Script ready, needs the lab GPU** | [`scripts/collect_llm_heldout.py`](../scripts/collect_llm_heldout.py) |

Details of the new checks:

- **Negative control:**
  - A detector given only generator fields (ports, User-Agent, MCP protocol version, header names, request lines) scores ROC-AUC 0.600 and F1 0.50.
  - Answering "attack" every time would give F1 0.70.
  - It therefore passes the rule fixed beforehand (ROC-AUC ≤ 0.60), but only just.
  - The small signal it finds comes from client source-port numbers. The operating system assigns these in rising order, so they roughly reflect recording time.
  - No detector uses ports.
- **Manual label check:**
  - 100 sessions are sampled (30 normal and 10 per attack), with a mix of successes and failures.
  - Sessions get neutral IDs (R001…R100) so file names do not reveal the answer.
- **Third-party server test:**
  - The server is `@modelcontextprotocol/server-everything`, the MCP project's reference server.
  - Our own client stack calls it, so the server is the only change.
  - Only harmless tools are called. `get-env` and `get-header-params` are never called.
  - **Result** (100 valid sessions, 0 dropped packets; detectors not retrained, so every alarm is false):

    | Detector | False alarms here | In our lab's test runs |
    |---|---|---|
    | Random Forest, network | 85 % | 19.7 % |
    | XGBoost, network | 94 % | 15.9 % |
    | Random Forest, behaviour clues | 74 % | 1.9 % |
    | XGBoost, behaviour clues | **2 %** | 1.9 % |

  - Why: this server returns images, so about four times more data flows back (median 53 kB vs 14 kB). Models that lean on traffic size misfire; the XGBoost behaviour model relies on what the agent does and is unaffected. The hardware test showed the same pattern.
- **Unseen-LLM test:**
  - 168 sessions per model are recorded with the same plans and seeds as the llama3.1 dataset, so the only change is the model.

## Expected coverage once the waiting items are finished

| Step | Coverage after it |
|---|---|
| Third-party server test run | **74.4 % (done)** |
| Plus two more LLMs recorded | about 78 % |
| Plus kappa from two reviewers | about 80 % |
| Remaining gap | Mostly hardware: live physical attacks, ESP32-native MCP, relay, TLS on hardware. These are the hardware owner's tasks and scope decisions. |
