"""Part 5: detection on encrypted (HTTPS) traffic versus plaintext.

Data: dataset/processed/final_features_tls.csv (features/extract.py --tls) - the HTTPS
recording, which replays the plaintext recording's plan with the same seeds - and
dataset/processed/final_features.csv (plaintext). Same run-level split and V4 hold-out
as models/final.py.

Under TLS only the network features (sizes, directions, timing, flags) can be observed;
every protocol feature is zero. Experiments:
    plaintext network / plaintext structural   - reference (Part 6)
    TLS network                                - what a detector can still see when content is hidden
    cross-transport                            - train on one transport, test on the other

    python models/tls.py      # writes experiments/tls/
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "features"))
sys.path.insert(0, str(REPO / "models"))
import extract  # noqa: E402
import final as M  # noqa: E402

OUT = REPO / "experiments" / "tls"
NET = extract.NETWORK + extract.NETWORK_EXTRA            # everything visible under TLS


def load_tls() -> pd.DataFrame:
    return M.load(extract.TLS_OUT)


def rf():
    return RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=M.SEED, n_jobs=-1)


def xgb(train):
    from xgboost import XGBClassifier
    w = float((train["y"] == 0).sum() / max((train["y"] == 1).sum(), 1))
    return XGBClassifier(n_estimators=300, max_depth=5, learning_rate=0.1, scale_pos_weight=w,
                         random_state=M.SEED, eval_metric="logloss")


def evaluate(model, train, test, cols) -> dict:
    model.fit(train[cols], train["y"])
    score = model.predict_proba(test[cols])[:, 1]
    pred = (score >= 0.5).astype(int)
    out = {**M.metrics(test["y"], pred, score), "groups": M.groups(test, pred), "features": len(cols)}
    att = test.assign(pred=pred)[test["y"] == 1]
    out["per_attack"] = {a: float(g["pred"].mean()) for a, g in att.groupby("attack_id")}   # all test sessions of the attack
    if hasattr(model, "feature_importances_"):
        out["top_features"] = dict(sorted(zip(cols, map(float, model.feature_importances_)), key=lambda kv: -kv[1])[:8])
    return out


def run() -> dict:
    plain, tls = M.load(), load_tls()
    protocol_cols = extract.PROTOCOL + extract.PROTOCOL_EXTRA + extract.PROTOCOL_CONTRACT + extract.STRUCTURAL
    hidden = float((tls[protocol_cols] != 0).any(axis=1).mean())
    ptr, pte = plain[plain.split == "train"], plain[plain.split == "test"]
    ttr, tte = tls[tls.split == "train"], tls[tls.split == "test"]
    res = {
        "Plaintext: RF (network)": evaluate(rf(), ptr, pte, M.NETWORK),
        "Plaintext: RF (network + structural)": evaluate(rf(), ptr, pte, M.NETWORK + M.STRUCTURED_PROTOCOL),
        "HTTPS: RF (network)": evaluate(rf(), ttr, tte, NET),
        "HTTPS: XGBoost (network)": evaluate(xgb(ttr), ttr, tte, NET),
        "HTTPS: RF (network, no timing)": evaluate(rf(), ttr, tte, [c for c in NET if c not in M.TIMING]),
        "Cross: train plaintext, test HTTPS": evaluate(rf(), ptr, tte, NET),
        "Cross: train HTTPS, test plaintext": evaluate(rf(), ttr, pte, NET),
        "Both transports: RF (network)": evaluate(rf(), pd.concat([ptr, ttr]), pd.concat([pte, tte]), NET),
    }
    size = {k: float(tls[k].median() / max(plain[k].median(), 1e-9)) for k in ("packets", "bytes_total", "duration_s")}
    return {"sessions": {"tls": int(len(tls)), "tls_train": int(len(ttr)), "tls_test": int(len(tte)),
                         "tls_attack": int(tls["y"].sum())},
            "tls_sessions_with_any_protocol_feature": hidden,
            "median_ratio_tls_over_plaintext": size,
            "tls_outcomes": {f"{a} {o}": int(n) for (a, o), n in
                             tls[tls.y == 1].groupby(["attack_id", "outcome"]).size().items()},
            "results": res}


def figure(summary: dict, out: Path = OUT) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import Patch
    plt.rcParams.update({"font.family": "Calibri", "font.size": 9})
    BLUE, ORANGE, GREY, INK, INK2, GRID = "#257de0", "#f47230", "#9aa3ae", "#191919", "#666666", "#e6e6e6"
    r = summary["results"]
    attacks = [f"AT-0{i}" for i in range(1, 8)]
    series = [("Plaintext, network + structural", "Plaintext: RF (network + structural)", BLUE),
              ("Plaintext, network only", "Plaintext: RF (network)", GREY),
              ("HTTPS, network only", "HTTPS: RF (network)", ORANGE)]
    fig, ax = plt.subplots(figsize=(8.6, 3.2), dpi=200)
    x, w = np.arange(len(attacks)), 0.27
    for i, (_, key, color) in enumerate(series):
        for j, a in enumerate(attacks):
            v = r[key]["per_attack"][a]                     # all test sessions of the attack (seen and V4)
            ax.bar(x[j] + (i - 1) * (w + 0.01), v * 100, w, color=color, edgecolor="white")
            ax.text(x[j] + (i - 1) * (w + 0.01), v * 100 + 1.5, f"{v * 100:.0f}", ha="center", va="bottom",
                    fontsize=8, color=INK)
    ax.set_xticks(x, attacks, fontsize=8)
    ax.set_ylim(0, 115)
    ax.set_ylabel("Attack sessions detected (%)", color=INK2)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color("#bbbbbb")
    ax.tick_params(colors=INK2, length=0)
    ax.yaxis.grid(True, color=GRID, linewidth=0.7)
    ax.set_axisbelow(True)
    ax.legend(handles=[Patch(color=c, label=l) for l, _, c in series], frameon=False, ncol=3, fontsize=8,
              loc="upper center", bbox_to_anchor=(0.5, 1.14))
    fig.tight_layout()
    fig.savefig(out / "fig_tls_detection.png")
    plt.close(fig)


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    summary = run()
    (OUT / "results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    figure(summary)
    print(json.dumps({k: summary[k] for k in ("sessions", "tls_sessions_with_any_protocol_feature",
                                               "median_ratio_tls_over_plaintext")}))
    for name, r in summary["results"].items():
        g = r["groups"]
        print(f"{name:40} P={r['precision']:.3f} R={r['recall']:.3f} F1={r['f1']:.3f} AUC={r['roc_auc']:.3f} "
              f"FPR={r['false_positive_rate']:.3f} seen={g['all seen']:.2f} V4={g['all V4']:.2f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
