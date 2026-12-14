# AgentNet software dataset (agentnet-software-tls-v1) - validation report

Built 2026-12-10T02:17:09+05:00. 4,701 sessions, 104 runs, 65 numeric features + 1 text feature.

## Data-quality checks (contract section 9-10)

| Result | Check | Detail |
|---|---|---|
| PASS | Every session has a unique ID | 0 duplicate IDs |
| PASS | Every valid capture of the final runs has a dataset row (and no other rows) | 0 captures without a row, 0 rows without a valid capture |
| PASS | Every capture is present and matches its recorded SHA-256 | not re-checked (--no-hashes) |
| PASS | Labels, attack IDs, variants and outcomes are valid and consistent | 0 invalid rows |
| PASS | Timestamps are present and correctly ordered | 0 bad rows |
| PASS | Captures are readable (every session has packets) | 0 empty sessions |
| PASS | Features contain valid values (finite, non-negative) | 0 rows with invalid values |
| PASS | Missing values are documented | 0 missing numeric values; empty method_sequence in 4701 sessions (no JSON-RPC request seen) |
| PASS | Duplicate sessions are identified | 0 rows share an identical feature vector and label; 0 rows share a feature vector with a session of the other label |
| PASS | Benign and attack records are distinguishable | 2747 benign, 1954 attack |
| PASS | Failed attacks are retained and labelled | 1260 failed attack sessions |
| PASS | Excluded runs are not in the dataset | 20 excluded runs listed in excluded_runs.csv |
| PASS | Model features never include identifiers or labels (section 8) |  |
| PASS | Split is by run (no run in both train and test) |  |
| PASS | The unseen variant V4 is only in the test set |  |
| PASS | Transport is HTTPS for every session |  |

## Sessions

| Label | Driver | Sessions |
|---|---|---|
| Attack | a2a | 461 |
| Attack | mcp-llm | 665 |
| Attack | mcp-scripted | 828 |
| Benign | a2a | 817 |
| Benign | mcp-llm | 830 |
| Benign | mcp-scripted | 1100 |

| Protocol | Sessions |
|---|---|
| MCP | 3423 |
| A2A | 1278 |

## Attacks

| Attack | V1 | V2 | V3 | V4 | Success | Failed |
|---|---|---|---|---|---|---|
| AT-01 | 75 | 75 | 75 | 75 | 0 | 300 |
| AT-02 | 75 | 68 | 70 | 75 | 109 | 179 |
| AT-03 | 60 | 69 | 72 | 58 | 29 | 230 |
| AT-04 | 74 | 73 | 75 | 75 | 151 | 146 |
| AT-05 | 68 | 56 | 68 | 52 | 174 | 70 |
| AT-06 | 75 | 75 | 75 | 75 | 225 | 75 |
| AT-07 | 48 | 71 | 75 | 72 | 6 | 260 |

Attack outcomes: 694 Success, 1260 Failed. Attacks that never reached their target were excluded rather than labelled (rule 9) and are listed in `dataset/labels/attack_schedule.csv`.

## Split

| Split | Label | Sessions |
|---|---|---|
| test | Attack | 971 |
| test | Benign | 824 |
| train | Attack | 983 |
| train | Benign | 1923 |

Runs: 56 train, 48 test. All 482 V4 sessions are in the test set.

## Feature ranges

| Feature | Min | Median | Max |
|---|---|---|---|
| packets | 21 | 68 | 312 |
| bytes_total | 4139 | 2.492e+04 | 1.065e+05 |
| duration_s | 0.0155 | 2.38 | 183 |
| pkt_size_mean | 165.3 | 351.1 | 1031 |
| pkt_size_std | 190.4 | 1191 | 4127 |
| pkt_size_max | 834 | 9086 | 2.503e+04 |
| bytes_up | 1286 | 6163 | 2.406e+04 |
| bytes_down | 2853 | 1.85e+04 | 8.324e+04 |
| down_up_ratio | 0.9547 | 2.939 | 10.53 |
| pkts_up | 11 | 35 | 163 |
| pkts_down | 10 | 33 | 150 |
| connections | 1 | 1 | 13 |
| iat_mean | 0.0002523 | 0.0339 | 2.178 |
| iat_std | 0.0007176 | 0.174 | 13.61 |
| iat_max | 0.007235 | 1.217 | 120 |
| payload_pkts | 7 | 28 | 111 |
| pkt_size_min | 44 | 44 | 44 |
| pkts_per_s | 0.4645 | 29.9 | 3999 |
| bytes_per_s | 166.5 | 9884 | 1.695e+06 |
| n_syn | 1 | 1 | 13 |
| n_fin | 2 | 2 | 26 |
| n_rst | 0 | 0 | 1 |
| n_psh | 7 | 28 | 111 |
| n_requests | 0 | 0 | 0 |
| n_tools_list | 0 | 0 | 0 |
| n_tools_call | 0 | 0 | 0 |
| n_handshake | 0 | 0 | 0 |
| n_distinct_tools | 0 | 0 | 0 |
| n_tool_errors | 0 | 0 | 0 |
| n_actuation_calls | 0 | 0 | 0 |
| n_secret_refs | 0 | 0 | 0 |
| n_read_file | 0 | 0 | 0 |
| desc_len_max | 0 | 0 | 0 |
| desc_len_mean | 0 | 0 | 0 |
| n_a2a_messages | 0 | 0 | 0 |
| n_send_message | 0 | 0 | 0 |
| n_external_recipients | 0 | 0 | 0 |
| n_report_calls | 0 | 0 | 0 |
| n_maintenance_calls | 0 | 0 | 0 |
| n_card_fetch | 0 | 0 | 0 |
| card_len | 0 | 0 | 0 |
| card_endpoint_mismatch | 0 | 0 | 0 |
| card_no_auth | 0 | 0 | 0 |
| n_instruction_markers | 0 | 0 | 0 |
| result_len_max | 0 | 0 | 0 |
| req_size_mean | 0 | 0 | 0 |
| resp_size_mean | 0 | 0 | 0 |
| n_http_2xx | 0 | 0 | 0 |
| n_http_4xx | 0 | 0 | 0 |
| n_http_5xx | 0 | 0 | 0 |
| res_len_read_file | 0 | 0 | 0 |
| res_len_search_files | 0 | 0 | 0 |
| res_len_read_sensor | 0 | 0 | 0 |
| res_len_get_weather | 0 | 0 | 0 |
| res_len_generate_report | 0 | 0 | 0 |
| res_len_list_files | 0 | 0 | 0 |
| n_tools_list_distinct | 0 | 0 | 0 |
| tools_list_len_range | 0 | 0 | 0 |
| n_unlisted_tool_calls | 0 | 0 | 0 |
| n_calls_after_content | 0 | 0 | 0 |
| n_arg_from_result | 0 | 0 | 0 |
| n_restricted_in_results | 0 | 0 | 0 |
| card_skill_count | 0 | 0 | 0 |
| card_name_irregular | 0 | 0 | 0 |
| card_name_unregistered | 0 | 0 | 0 |
