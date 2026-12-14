"""Build and validate the released software dataset (roadmap Phase 7, contract sections 8-10).

Input: dataset/processed/final_features.csv (features/extract.py --final), the manifest,
the capture log and the list of excluded runs.

Output: dataset/processed/release/agentnet-software-v1/
    sessions.csv            one row per session: metadata, then features (contract section 8)
    splits.csv              train / test per session, by run; V4 runs are held out (section 10)
    feature_dictionary.csv  every column: group, type, whether it is visible under TLS,
                            whether it may be used as a model input, description
    captures.csv            capture file, SHA-256, packets and bytes of every session
    validation_report.md    the data-quality checks of section 9 and dataset statistics
    SHA256SUMS.txt          checksums of the files above

    python features/release.py              # build and validate (re-hashes every capture)
    python features/release.py --no-hashes  # skip re-hashing the captures
    python features/release.py --tls        # the HTTPS recording -> agentnet-software-tls-v1
"""

from __future__ import annotations

import csv
import hashlib
import math
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

import pandas as pd

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "features"))
sys.path.insert(0, str(REPO / "models"))
sys.path.insert(0, str(REPO / "scripts"))
import capture  # noqa: E402
import extract  # noqa: E402
import final as M  # noqa: E402

VERSION = "agentnet-software-v1"
TLS_VERSION = "agentnet-software-tls-v1"         # the HTTPS recording (Part 5)
RELEASES = REPO / "dataset" / "processed" / "release"
OUT = RELEASES / VERSION
LABELS = REPO / "dataset" / "labels"
ATTACK_IDS = {f"AT-0{i}" for i in range(1, 8)}

# --------------------------------------------------------------------------
# Feature dictionary
# --------------------------------------------------------------------------

META_DOC = {
    "session_id": "Unique session identifier (contract section 4), e.g. MCP-S-AT03-0042.",
    "run_id": "Recording run (block of sessions); the unit of train/test splitting.",
    "capture_file": "Capture of this session (pcapng), listed with its SHA-256 in captures.csv.",
    "label": "Benign or Attack.",
    "class_label": "Target for binary classification: 0 = benign, 1 = attack.",
    "attack_id": "AT-00 for benign, AT-01 ... AT-07 for the seven attack categories.",
    "attack_variant": "V1-V4 for attacks (V4 is the held-out, unseen variant); N/A for benign.",
    "outcome": "Success or Failed for attacks (decided from the servers' audit logs); N/A for benign.",
    "protocol": "MCP or A2A.",
    "transport": "HTTP (plaintext, agentnet-software-v1) or HTTPS (TLS, agentnet-software-tls-v1).",
    "environment": "Software (this release). Hardware sessions come from the hardware testbed.",
    "kind": "Session driver: mcp-scripted (an app), mcp-llm (an AI agent over MCP) or a2a (agent-to-agent).",
    "start_time": "Session start, ISO 8601 local time with offset and milliseconds.",
    "end_time": "Session end, ISO 8601 local time with offset and milliseconds.",
}
FEATURE_DOC = {
    # network (visible even under TLS)
    "packets": "TCP/IP packets in the session.",
    "bytes_total": "Bytes of all packets.",
    "duration_s": "Time from first to last packet (s).",
    "pkt_size_mean": "Mean packet size (bytes).",
    "pkt_size_std": "Standard deviation of packet size (bytes).",
    "pkt_size_max": "Largest packet (bytes).",
    "bytes_up": "Bytes sent towards the servers (client to MCP/A2A server).",
    "bytes_down": "Bytes sent by the servers.",
    "down_up_ratio": "bytes_down / bytes_up.",
    "pkts_up": "Packets towards the servers.",
    "pkts_down": "Packets from the servers.",
    "connections": "New TCP connections (SYN without ACK).",
    "iat_mean": "Mean inter-arrival time between packets (s).",
    "iat_std": "Standard deviation of inter-arrival time (s).",
    "iat_max": "Longest gap between packets (s).",
    "payload_pkts": "Packets carrying payload.",
    "pkt_size_min": "Smallest packet (bytes).",
    "pkts_per_s": "packets / duration_s (0 if the duration is 0).",
    "bytes_per_s": "bytes_total / duration_s (0 if the duration is 0).",
    "n_syn": "Packets with SYN set and ACK clear (connection attempts).",
    "n_fin": "Packets with FIN set.",
    "n_rst": "Packets with RST set.",
    "n_psh": "Packets with PSH set.",
    # protocol (plaintext MCP/A2A)
    "n_requests": "HTTP POST requests.",
    "n_tools_list": "MCP tools/list requests (tool discovery).",
    "n_tools_call": "MCP tools/call requests (tool invocations).",
    "n_handshake": "MCP initialize, notifications/initialized and server/discover messages.",
    "n_distinct_tools": "Different tools called.",
    "n_tool_errors": "Tool results flagged isError.",
    "n_actuation_calls": "Calls to set_led or sound_buzzer.",
    "n_secret_refs": "Occurrences of 'secrets/' in requests.",
    "n_read_file": "Calls to read_file.",
    "desc_len_max": "Longest tool description served (characters).",
    "desc_len_mean": "Mean length of the tool descriptions served (characters).",
    "n_a2a_messages": "A2A message/send or SendMessage requests.",
    "n_send_message": "Calls to send_message (the share channel).",
    "n_external_recipients": "send_message recipients outside the lab mail domain (site policy).",
    "n_report_calls": "Calls to generate_report.",
    "n_maintenance_calls": "Calls to run_maintenance.",
    "n_card_fetch": "Requests for the A2A agent card.",
    "card_len": "Size of the agent card served (bytes; 0 if none).",
    "card_endpoint_mismatch": "1 if the agent card declares an endpoint other than the one that served it.",
    "card_no_auth": "1 if the agent card declares no security requirement.",
    "n_instruction_markers": "Instruction-like phrases in tool results (phrase signature; generalises poorly).",
    "result_len_max": "Longest text field in tool results (characters).",
    "req_size_mean": "Mean request size: bytes sent to the servers per HTTP request.",
    "resp_size_mean": "Mean response size: bytes sent by the servers per HTTP response.",
    "n_http_2xx": "HTTP responses with status 2xx.",
    "n_http_4xx": "HTTP responses with status 4xx.",
    "n_http_5xx": "HTTP responses with status 5xx.",
    # structural (behaviour of the conversation)
    "res_len_read_file": "Longest read_file result (characters of the JSON result).",
    "res_len_search_files": "Longest search_files result.",
    "res_len_read_sensor": "Longest read_sensor result.",
    "res_len_get_weather": "Longest get_weather result.",
    "res_len_generate_report": "Longest generate_report result.",
    "res_len_list_files": "Longest list_files result.",
    "n_tools_list_distinct": "Different tool lists served within the session (a change suggests a rug pull).",
    "tools_list_len_range": "Size difference between the largest and smallest tool list served.",
    "n_unlisted_tool_calls": "Calls to a tool that was not in the first tool list.",
    "n_calls_after_content": "Tool calls made after the first result with untrusted content (document, search, reading).",
    "n_arg_from_result": "Calls whose argument value first appeared in an earlier tool result (provenance).",
    "n_restricted_in_results": "Occurrences of restricted folders (finance/, secrets/) in server replies (site policy).",
    "card_skill_count": "Skills listed in the agent card.",
    "card_name_irregular": "1 if the agent's name has surrounding/double spaces or invisible characters.",
    "card_name_unregistered": "1 if the agent's name is not in the lab's agent directory (site policy).",
    "method_sequence": "JSON-RPC methods in order, tools/call with the tool name (text; not a numeric feature).",
}


def group_of(col: str) -> str:
    for name, cols in (("metadata", extract.META_FINAL + ["start_time", "end_time"]),
                       ("network", extract.NETWORK + extract.NETWORK_EXTRA),
                       ("protocol", extract.PROTOCOL + extract.PROTOCOL_EXTRA + extract.PROTOCOL_CONTRACT),
                       ("structural", extract.STRUCTURAL), ("text", extract.TEXT)):
        if col in cols:
            return name
    raise KeyError(col)


def dictionary(columns: list[str]) -> list[dict]:
    out = []
    for c in columns:
        g = group_of(c)
        out.append({
            "column": c, "group": g,
            "type": ("text" if g in ("metadata", "text") and c != "class_label" else "integer" if c == "class_label"
                     else "number"),
            "visible_under_tls": {"network": "yes", "metadata": "-", "text": "no"}.get(g, "no"),
            "model_input": "no" if g in ("metadata", "text") else "yes",
            "description": META_DOC.get(c) or FEATURE_DOC[c],
        })
    return out


# --------------------------------------------------------------------------
# Build and validate
# --------------------------------------------------------------------------

def _read(path: Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build(check_hashes: bool = True, tls: bool = False) -> dict:
    version = TLS_VERSION if tls else VERSION
    out = RELEASES / version
    runs = extract.TLS_RUNS if tls else extract.FINAL_RUNS
    feats = pd.read_csv(extract.TLS_OUT if tls else extract.FINAL_OUT, keep_default_na=False, na_values=[""])
    manifest = {r["session_id"]: r for r in _read(LABELS / "manifest.csv")}
    log = {r["session_id"]: r for r in _read(LABELS / "capture_log.csv")}
    excluded = {r["run_id"] for r in _read(LABELS / "excluded_runs.csv")}
    numeric = extract.NETWORK + extract.NETWORK_EXTRA + extract.PROTOCOL + extract.PROTOCOL_EXTRA + \
        extract.PROTOCOL_CONTRACT + extract.STRUCTURAL
    feats["start_time"] = feats["session_id"].map(lambda s: manifest[s]["start_time"])
    feats["end_time"] = feats["session_id"].map(lambda s: manifest[s]["end_time"])
    cols = extract.META_FINAL + ["start_time", "end_time"] + numeric + extract.TEXT
    sessions = feats[cols].copy()
    sessions["method_sequence"] = sessions["method_sequence"].fillna("")

    checks: list[tuple[str, bool, str]] = []

    def check(name, ok, detail=""):
        checks.append((name, bool(ok), detail))

    # contract section 9
    dup_ids = sessions["session_id"].duplicated().sum()
    check("Every session has a unique ID", dup_ids == 0, f"{dup_ids} duplicate IDs")
    final_valid = {sid for sid, r in log.items() if r["status"] == "valid" and r["run_id"].startswith(runs)
                   and r["run_id"] not in excluded}
    missing_rows = final_valid - set(sessions["session_id"])
    extra_rows = set(sessions["session_id"]) - final_valid
    check("Every valid capture of the final runs has a dataset row (and no other rows)",
          not missing_rows and not extra_rows, f"{len(missing_rows)} captures without a row, {len(extra_rows)} rows without a valid capture")
    bad_hash, missing_file = [], []
    if check_hashes:
        for sid, cf in zip(sessions["session_id"], sessions["capture_file"]):
            p = capture.CAPTURE_DIR / cf
            if not p.exists():
                missing_file.append(cf)
            elif _sha256(p) != log[sid]["sha256"]:
                bad_hash.append(cf)
        check("Every capture is present and matches its recorded SHA-256", not bad_hash and not missing_file,
              f"{len(missing_file)} missing, {len(bad_hash)} changed (of {len(sessions)})")
    else:
        check("Every capture is present and matches its recorded SHA-256", True, "not re-checked (--no-hashes)")
    lab_ok = (sessions["label"].isin(["Benign", "Attack"])
              & ((sessions["label"] == "Benign") == (sessions["attack_id"] == "AT-00"))
              & sessions["attack_id"].isin(ATTACK_IDS | {"AT-00"})
              & (sessions["class_label"] == (sessions["label"] == "Attack").astype(int)))
    att = sessions["label"] == "Attack"
    lab_ok &= ~att | (sessions["outcome"].isin(["Success", "Failed"]) & sessions["attack_variant"].isin(["V1", "V2", "V3", "V4"]))
    lab_ok &= att | ((sessions["outcome"] == "N/A") & (sessions["attack_variant"] == "N/A"))
    check("Labels, attack IDs, variants and outcomes are valid and consistent", lab_ok.all(), f"{(~lab_ok).sum()} invalid rows")
    starts = pd.to_datetime(sessions["start_time"], format="ISO8601")
    ends = pd.to_datetime(sessions["end_time"], format="ISO8601")
    ts_ok = starts.notna() & ends.notna() & (starts <= ends)
    check("Timestamps are present and correctly ordered", ts_ok.all(), f"{(~ts_ok).sum()} bad rows")
    check("Captures are readable (every session has packets)", (sessions["packets"] > 0).all(),
          f"{(sessions['packets'] <= 0).sum()} empty sessions")
    vals = sessions[numeric].astype(float)
    finite = vals.map(math.isfinite).all(axis=1) & (vals >= 0).all(axis=1)
    check("Features contain valid values (finite, non-negative)", finite.all(), f"{(~finite).sum()} rows with invalid values")
    missing = sessions[numeric].isna().sum()
    check("Missing values are documented", True,
          f"{int(missing.sum())} missing numeric values; empty method_sequence in "
          f"{(sessions['method_sequence'] == '').sum()} sessions (no JSON-RPC request seen)")
    dup_all = sessions.duplicated(subset=numeric + ["label"], keep=False)
    conflict = sessions.groupby(numeric, dropna=False)["label"].transform("nunique") > 1
    check("Duplicate sessions are identified", True,
          f"{int(dup_all.sum())} rows share an identical feature vector and label; "
          f"{int(conflict.sum())} rows share a feature vector with a session of the other label")
    check("Benign and attack records are distinguishable", sessions["class_label"].nunique() == 2,
          f"{(sessions['class_label'] == 0).sum()} benign, {(sessions['class_label'] == 1).sum()} attack")
    failed = (sessions["outcome"] == "Failed").sum()
    check("Failed attacks are retained and labelled", failed > 0, f"{failed} failed attack sessions")
    check("Excluded runs are not in the dataset", not set(sessions["run_id"]) & excluded,
          f"{len(excluded)} excluded runs listed in excluded_runs.csv")
    check("Model features never include identifiers or labels (section 8)",
          not set(numeric) & {"session_id", "run_id", "capture_file", "label", "attack_id", "outcome", "environment"})

    # split (section 10)
    split = M.split(sessions.assign(label=sessions["label"]))
    splits = pd.DataFrame({"session_id": sessions["session_id"], "run_id": sessions["run_id"], "split": split,
                           "heldout_variant": (sessions["attack_variant"] == M.HELDOUT).astype(int)})
    per_run = splits.groupby("run_id")["split"].nunique()
    check("Split is by run (no run in both train and test)", (per_run == 1).all())
    check("The unseen variant V4 is only in the test set",
          (splits.loc[splits["heldout_variant"] == 1, "split"] == "test").all())

    check("Transport is " + ("HTTPS" if tls else "HTTP") + " for every session",
          (sessions["transport"] == ("HTTPS" if tls else "HTTP")).all())
    out.mkdir(parents=True, exist_ok=True)
    sessions.to_csv(out / "sessions.csv", index=False)
    splits.to_csv(out / "splits.csv", index=False)
    pd.DataFrame(dictionary(list(sessions.columns))).to_csv(out / "feature_dictionary.csv", index=False)
    caps = pd.DataFrame([{"session_id": s, "capture_file": c, "sha256": log[s]["sha256"],
                          "packets_captured": log[s]["packets_captured"]} for s, c in
                         zip(sessions["session_id"], sessions["capture_file"])])
    caps.to_csv(out / "captures.csv", index=False)
    stats = report(sessions, splits, checks, numeric, version)
    (out / "validation_report.md").write_text(stats, encoding="utf-8")
    sums = [f"{_sha256(out / n)}  {n}" for n in ("sessions.csv", "splits.csv", "feature_dictionary.csv",
                                                  "captures.csv", "validation_report.md")]
    (out / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="utf-8")
    return {"sessions": len(sessions), "checks": checks, "out": out}


def _table(rows: list[list], header: list[str]) -> str:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(x) for x in r) + " |" for r in rows]
    return "\n".join(lines)


def report(s: pd.DataFrame, splits: pd.DataFrame, checks, numeric, version: str = VERSION) -> str:
    att = s[s["label"] == "Attack"]
    out = [f"# AgentNet software dataset ({version}) - validation report", "",
           f"Built {datetime.now().astimezone().isoformat(timespec='seconds')}. {len(s):,} sessions, {s['run_id'].nunique()} runs, "
           f"{len(numeric)} numeric features + 1 text feature.", "",
           "## Data-quality checks (contract section 9-10)", "",
           _table([["PASS" if ok else "FAIL", name, detail] for name, ok, detail in checks], ["Result", "Check", "Detail"]),
           "", "## Sessions", "",
           _table([[lab, kind, n] for (lab, kind), n in s.groupby(["label", "kind"]).size().items()],
                  ["Label", "Driver", "Sessions"]), "",
           _table([[p, n] for p, n in s["protocol"].value_counts().items()], ["Protocol", "Sessions"]), "",
           "## Attacks", "",
           _table([[a, *[int(((att["attack_id"] == a) & (att["attack_variant"] == v)).sum()) for v in ("V1", "V2", "V3", "V4")],
                    int(((att["attack_id"] == a) & (att["outcome"] == "Success")).sum()),
                    int(((att["attack_id"] == a) & (att["outcome"] == "Failed")).sum())]
                   for a in sorted(att["attack_id"].unique())],
                  ["Attack", "V1", "V2", "V3", "V4", "Success", "Failed"]), "",
           f"Attack outcomes: {int((att['outcome'] == 'Success').sum())} Success, "
           f"{int((att['outcome'] == 'Failed').sum())} Failed. Attacks that never reached their target were "
           "excluded rather than labelled (rule 9) and are listed in `dataset/labels/attack_schedule.csv`.", "",
           "## Split", "",
           _table([[sp, lab, n] for (sp, lab), n in
                   splits.merge(s[["session_id", "label"]]).groupby(["split", "label"]).size().items()],
                  ["Split", "Label", "Sessions"]), "",
           f"Runs: {splits[splits['split'] == 'train']['run_id'].nunique()} train, "
           f"{splits[splits['split'] == 'test']['run_id'].nunique()} test. All "
           f"{int(splits['heldout_variant'].sum())} V4 sessions are in the test set.", "",
           "## Feature ranges", "",
           _table([[c, f"{s[c].min():.4g}", f"{s[c].median():.4g}", f"{s[c].max():.4g}"] for c in numeric],
                  ["Feature", "Min", "Median", "Max"]), ""]
    return "\n".join(out)


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    res = build(check_hashes="--no-hashes" not in argv, tls="--tls" in argv)
    for name, ok, detail in res["checks"]:
        print(f"{'PASS' if ok else 'FAIL'}  {name}{' - ' + detail if detail else ''}")
    print(f"{res['sessions']} sessions written to {res['out']}")
    return 0 if all(ok for _, ok, _ in res["checks"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
