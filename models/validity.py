"""Validity checks from the proposal (E7): generator-field negative control and SHAP per class.

1. Negative control. A detector is trained ONLY on fields that come from how the traffic was
   generated, not from what the session does:
       server port(s) contacted, client source-port statistics, HTTP User-Agent,
       MCP protocol-version header, the set of HTTP header names, request lines (method + path).
   Same run-level split and V4 hold-out as models/final.py. The proposal requires this control
   to stay near chance; if it does not, the leaking field is named so it can be ruled out of
   any detector (none of these fields is a detector feature).
   Pre-stated pass rule: ROC-AUC <= 0.60 and F1 no better than always answering "attack".

2. SHAP per class for the multiclass Random Forest (network + structural features).

    python models/validity.py      # writes experiments/validity/{results.json, report.md}
"""

from __future__ import annotations

import json
import re
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction import DictVectorizer
from sklearn.metrics import f1_score, roc_auc_score

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "models"))
sys.path.insert(0, str(REPO / "features"))
import extract  # noqa: E402
import final as M  # noqa: E402

OUT = REPO / "experiments" / "validity"
PCAPS = REPO / "traffic" / "pcaps"
SERVER_PORTS = {8000, 9999}
_REQ = re.compile(rb"^(GET|POST|DELETE|PUT|PATCH|HEAD|OPTIONS) (\S+) HTTP/1\.[01]\r\n")
KEEP_VALUES = ("user-agent", "mcp-protocol-version", "content-type", "accept")


def generator_fields(pcap: Path) -> dict:
    """Generator-side fields of one session (header values only for non-secret headers)."""
    from scapy.all import TCP, Raw, PcapNgReader
    f: dict[str, float] = {}
    sports = []
    with PcapNgReader(str(pcap)) as reader:
        for p in reader:
            if TCP not in p:
                continue
            t = p[TCP]
            if t.dport in SERVER_PORTS:
                f[f"dport={t.dport}"] = 1
                sports.append(t.sport)
                if Raw in p:
                    b = bytes(p[Raw].load)
                    m = _REQ.match(b)
                    if m:
                        path = re.sub(rb"[0-9a-f]{8,}", b"<id>", m.group(2)).decode("latin1")
                        f[f"req={m.group(1).decode()} {path}"] = 1
                        head = b.split(b"\r\n\r\n")[0].decode("latin1").split("\r\n")[1:]
                        names = sorted(h.split(":")[0].strip().lower() for h in head if ":" in h)
                        f["headers=" + ",".join(names)] = 1
                        for h in head:
                            k, _, v = h.partition(":")
                            if k.strip().lower() in KEEP_VALUES:
                                f[f"{k.strip().lower()}={v.strip()}"] = 1
    if sports:
        f["sport_mean"] = float(np.mean(sports))
        f["sport_min"] = float(min(sports))
        f["n_client_ports"] = float(len(set(sports)))
    return f


def negative_control(df: pd.DataFrame) -> dict:
    files = [PCAPS / c for c in df["capture_file"]]
    with ProcessPoolExecutor() as pool:
        rows = list(pool.map(generator_fields, files, chunksize=32))
    vec = DictVectorizer(sparse=False)
    X = vec.fit_transform(rows)
    names = vec.get_feature_names_out()
    tr, te = (df["split"] == "train").to_numpy(), (df["split"] == "test").to_numpy()
    y = df["y"].to_numpy()
    rf = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=M.SEED, n_jobs=-1)
    rf.fit(X[tr], y[tr])
    score = rf.predict_proba(X[te])[:, 1]
    pred = (score >= 0.5).astype(int)
    p = y[te].mean()
    chance_f1 = 2 * p / (1 + p)                       # F1 of always answering "attack"
    auc = float(roc_auc_score(y[te], score))
    f1 = float(f1_score(y[te], pred, zero_division=0))
    # Which single field leaks most: prevalence of each field among benign vs attack sessions.
    leak = []
    for j, n in enumerate(names):
        if n.startswith("sport") or n == "n_client_ports":
            continue
        b, a = X[y == 0, j].mean(), X[y == 1, j].mean()
        leak.append({"field": n, "share_in_benign": float(b), "share_in_attack": float(a), "gap": float(abs(a - b))})
    leak.sort(key=lambda d: -d["gap"])
    imp = sorted(zip(names, map(float, rf.feature_importances_)), key=lambda kv: -kv[1])[:10]
    return {"fields": len(names), "test_sessions": int(te.sum()), "f1": f1, "roc_auc": auc,
            "chance_f1_always_attack": float(chance_f1), "passes": bool(auc <= 0.60 and f1 <= chance_f1),
            "top_importances": dict(imp), "largest_benign_attack_gaps": leak[:8]}


def shap_per_class(df: pd.DataFrame) -> dict:
    import shap
    cols = M.NETWORK + M.STRUCTURED_PROTOCOL
    cls = np.where(df["y"] == 1, df["attack_id"], "Benign")
    tr, te = (df["split"] == "train").to_numpy(), (df["split"] == "test").to_numpy()
    rf = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=M.SEED, n_jobs=-1)
    rf.fit(df.loc[tr, cols].fillna(0), cls[tr])
    sample = df.loc[te, cols].fillna(0).sample(n=min(400, int(te.sum())), random_state=M.SEED)
    sv = shap.TreeExplainer(rf).shap_values(sample)
    sv = np.asarray(sv)
    if sv.ndim == 3 and sv.shape[0] == len(sample):          # (n, features, classes)
        sv = np.moveaxis(sv, 2, 0)
    out = {}
    for k, c in enumerate(rf.classes_):
        mean_abs = np.abs(sv[k]).mean(0)
        top = np.argsort(-mean_abs)[:5]
        out[str(c)] = {cols[i]: float(mean_abs[i]) for i in top}
    return {"model": "RF multiclass (network + structural)", "explainer": "shap.TreeExplainer",
            "sample": int(len(sample)), "top5_mean_abs_shap_per_class": out}


def report(r: dict) -> str:
    n = r["negative_control"]
    L = ["# Validity checks (proposal E7)", "",
         "Generated by `models/validity.py` on the plaintext release `agentnet-software-v1`, with the published run-level split.", "",
         "## 1. Generator-field negative control", "",
         "A Random Forest sees **only** generator fields: server ports, client source ports, User-Agent, the MCP protocol-version "
         "header, HTTP header names and request lines. None of these is a detector feature. The pass rule, stated beforehand, is "
         "ROC-AUC ≤ 0.60 and F1 no better than always answering \"attack\".", "",
         f"| Fields | Test sessions | F1 | F1 of always \"attack\" | ROC-AUC | Result |", "|---|---|---|---|---|---|",
         f"| {n['fields']} | {n['test_sessions']} | {n['f1']:.3f} | {n['chance_f1_always_attack']:.3f} | {n['roc_auc']:.3f} | "
         f"**{'PASS' if n['passes'] else 'FAIL'}** |", "",
         "Fields whose share differs most between normal and attack sessions:", "",
         "| Field | In normal sessions | In attack sessions |", "|---|---|---|"]
    for g in n["largest_benign_attack_gaps"]:
        L.append(f"| `{g['field']}` | {g['share_in_benign']:.0%} | {g['share_in_attack']:.0%} |")
    L += ["", "## 2. SHAP per class", "", f"{r['shap']['model']}, {r['shap']['explainer']}, {r['shap']['sample']} test sessions. "
          "Top 5 features by mean |SHAP| for each class:", ""]
    for c, feats in r["shap"]["top5_mean_abs_shap_per_class"].items():
        L.append(f"- **{c}:** " + ", ".join(f"`{k}`" for k in feats))
    return "\n".join(L) + "\n"


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    df = M.load()
    r = {"negative_control": negative_control(df), "shap": shap_per_class(df)}
    (OUT / "results.json").write_text(json.dumps(r, indent=2) + "\n", encoding="utf-8")
    (OUT / "report.md").write_text(report(r), encoding="utf-8")
    n = r["negative_control"]
    print(f"negative control: F1 {n['f1']:.3f} (always-attack {n['chance_f1_always_attack']:.3f}), "
          f"AUC {n['roc_auc']:.3f} -> {'PASS' if n['passes'] else 'FAIL'}")
    for g in n["largest_benign_attack_gaps"][:5]:
        print(f"  {g['field'][:70]:70s} benign {g['share_in_benign']:.2f} attack {g['share_in_attack']:.2f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
