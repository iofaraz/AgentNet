# Third-party MCP server: normal traffic

Server: **@modelcontextprotocol/server-everything 2.5.0 (Streamable HTTP)**, the MCP project's reference server (not written by us). 100 valid normal sessions, made with the lab's own client, users and timing. The four software-trained detectors from `experiments/models/` were applied without retraining, so every alarm is a false alarm.

| Detector | False alarms | Rate | Rate on the lab's own normal test traffic |
|---|---|---|---|
| rf_network | 85/100 | 85% | 19.7% |
| xgb_network | 94/100 | 94% | 15.9% |
| rf_structural | 74/100 | 74% | 1.9% |
| xgb_structural | 2/100 | 2% | 1.9% |
