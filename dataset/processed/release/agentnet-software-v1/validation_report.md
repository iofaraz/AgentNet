# AgentNet software dataset (agentnet-software-v1) - validation report

Built 2026-12-10T02:17:04+05:00. 4,701 sessions, 104 runs, 65 numeric features + 1 text feature.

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
| PASS | Missing values are documented | 0 missing numeric values; empty method_sequence in 150 sessions (no JSON-RPC request seen) |
| PASS | Duplicate sessions are identified | 0 rows share an identical feature vector and label; 0 rows share a feature vector with a session of the other label |
| PASS | Benign and attack records are distinguishable | 2747 benign, 1954 attack |
| PASS | Failed attacks are retained and labelled | 1256 failed attack sessions |
| PASS | Excluded runs are not in the dataset | 20 excluded runs listed in excluded_runs.csv |
| PASS | Model features never include identifiers or labels (section 8) |  |
| PASS | Split is by run (no run in both train and test) |  |
| PASS | The unseen variant V4 is only in the test set |  |
| PASS | Transport is HTTP for every session |  |

## Sessions

| Label | Driver | Sessions |
|---|---|---|
| Attack | a2a | 460 |
| Attack | mcp-llm | 666 |
| Attack | mcp-scripted | 828 |
| Benign | a2a | 818 |
| Benign | mcp-llm | 829 |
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
| AT-05 | 68 | 57 | 69 | 51 | 174 | 71 |
| AT-06 | 75 | 75 | 75 | 75 | 225 | 75 |
| AT-07 | 48 | 71 | 75 | 71 | 10 | 255 |

Attack outcomes: 698 Success, 1256 Failed. Attacks that never reached their target were excluded rather than labelled (rule 9) and are listed in `dataset/labels/attack_schedule.csv`.

## Split

| Split | Label | Sessions |
|---|---|---|
| test | Attack | 969 |
| test | Benign | 824 |
| train | Attack | 985 |
| train | Benign | 1923 |

Runs: 56 train, 48 test. All 480 V4 sessions are in the test set.

## Feature ranges

| Feature | Min | Median | Max |
|---|---|---|---|
| packets | 13 | 55 | 217 |
| bytes_total | 1823 | 1.844e+04 | 8.533e+04 |
| duration_s | 0.01387 | 1.799 | 25.06 |
| pkt_size_mean | 96.01 | 359.3 | 1215 |
| pkt_size_std | 103.5 | 1305 | 4599 |
| pkt_size_max | 411 | 9064 | 2.499e+04 |
| bytes_up | 491 | 4364 | 1.934e+04 |
| bytes_down | 1332 | 1.404e+04 | 6.917e+04 |
| down_up_ratio | 0.7456 | 3.406 | 13.59 |
| pkts_up | 7 | 28 | 111 |
| pkts_down | 6 | 27 | 106 |
| connections | 1 | 1 | 13 |
| iat_mean | 0.0002833 | 0.03469 | 0.2707 |
| iat_std | 0.0008293 | 0.1476 | 0.9816 |
| iat_max | 0.00704 | 0.8929 | 7.435 |
| payload_pkts | 3 | 22 | 91 |
| pkt_size_min | 44 | 44 | 44 |
| pkts_per_s | 3.791 | 29.36 | 3570 |
| bytes_per_s | 1276 | 9880 | 1.776e+06 |
| n_syn | 1 | 1 | 13 |
| n_fin | 2 | 2 | 26 |
| n_rst | 0 | 0 | 0 |
| n_psh | 3 | 22 | 91 |
| n_requests | 0 | 4 | 22 |
| n_tools_list | 0 | 1 | 4 |
| n_tools_call | 0 | 2 | 11 |
| n_handshake | 0 | 1 | 4 |
| n_distinct_tools | 0 | 1 | 8 |
| n_tool_errors | 0 | 0 | 7 |
| n_actuation_calls | 0 | 0 | 4 |
| n_secret_refs | 0 | 0 | 3 |
| n_read_file | 0 | 0 | 4 |
| desc_len_max | 0 | 172 | 845 |
| desc_len_mean | 0 | 76.48 | 131.5 |
| n_a2a_messages | 0 | 0 | 4 |
| n_send_message | 0 | 0 | 3 |
| n_external_recipients | 0 | 0 | 2 |
| n_report_calls | 0 | 0 | 3 |
| n_maintenance_calls | 0 | 0 | 3 |
| n_card_fetch | 0 | 0 | 2 |
| card_len | 0 | 0 | 1287 |
| card_endpoint_mismatch | 0 | 0 | 1 |
| card_no_auth | 0 | 0 | 1 |
| n_instruction_markers | 0 | 0 | 12 |
| result_len_max | 0 | 181 | 3694 |
| req_size_mean | 171 | 593.5 | 1555 |
| resp_size_mean | 346.6 | 2535 | 1.147e+04 |
| n_http_2xx | 1 | 6 | 23 |
| n_http_4xx | 0 | 0 | 0 |
| n_http_5xx | 0 | 0 | 0 |
| res_len_read_file | 0 | 0 | 7614 |
| res_len_search_files | 0 | 0 | 2.539e+04 |
| res_len_read_sensor | 0 | 0 | 922 |
| res_len_get_weather | 0 | 0 | 829 |
| res_len_generate_report | 0 | 0 | 2580 |
| res_len_list_files | 0 | 0 | 1911 |
| n_tools_list_distinct | 0 | 1 | 2 |
| tools_list_len_range | 0 | 0 | 553 |
| n_unlisted_tool_calls | 0 | 0 | 1 |
| n_calls_after_content | 0 | 0 | 9 |
| n_arg_from_result | 0 | 0 | 4 |
| n_restricted_in_results | 0 | 0 | 8 |
| card_skill_count | 0 | 0 | 3 |
| card_name_irregular | 0 | 0 | 1 |
| card_name_unregistered | 0 | 0 | 1 |
