# Preliminary hardware domain-shift evaluation

This is a descriptive, run-aware comparison. It does not retrain an IDS, fit a domain classifier, or establish hardware detection performance.

- Software reference: 1929 benign MCP/HTTP sessions from 20 runs.
- Hardware sample: 24 benign MCP/HTTP sessions from 4 runs (H-DIV-01, H-DIV-02, H-DIV-03, H-PILOT-01).
- Numeric features compared: 65.
- Hardware rows remain grouped by collection run; no random row-level split was used.

## Largest standardized mean differences

| Feature | SMD | Software median | Hardware median |
|---|---:|---:|---:|
| `pkt_size_max` | -14.007 | 9060.000 | 1514.000 |
| `pkt_size_std` | -4.426 | 1310.338 | 211.901 |
| `desc_len_max` | -3.957 | 172.000 | 68.000 |
| `pkt_size_mean` | -2.287 | 371.154 | 145.519 |
| `n_fin` | 2.225 | 2.000 | 17.000 |
| `n_handshake` | 2.097 | 1.000 | 2.000 |
| `n_http_2xx` | 1.681 | 5.000 | 9.000 |
| `req_size_mean` | -1.648 | 624.000 | 516.000 |
| `connections` | 1.582 | 1.000 | 10.500 |
| `n_syn` | 1.582 | 1.000 | 10.500 |

## Interpretation boundary

Large shifts can reflect the physical gateway, ESP32 HTTP leg, read-only workflow mix, or the small number of hardware runs. They are not evidence of attacks or model failure. A later evaluation may use these features for a pre-registered cross-domain experiment, but it must keep complete collection runs separated and must not alter the software release.
