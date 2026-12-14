"""Part 6: intrusion detection on the final dataset.

Data: dataset/processed/final_features.csv (features/extract.py --final): the
final runs S-BENIGN6 (benign corpus), S-BENIGN4 (benign interleaved with the
attacks) and S-ATTACK (all seven attacks), excluded runs dropped.

Split by run, never by session (contract section 10, D19):
    benign   S-BENIGN6-01..07 and S-BENIGN4-01..07 train; -08..-10 test
    attacks  V1-V3: of each variant's runs, the last one tests, the others train
             V4:    every run tests - a variant the models have never seen

Models:
    network features only (visible even under TLS):
        Random Forest, XGBoost, Isolation Forest (unsupervised, benign-only training)
    network + protocol features (the proposed protocol-aware IDS):
        Random Forest, XGBoost
    ablations:
        network without timing        - is detection riding on timing drift (D18)?
        protocol without content      - without the features that read message text
                                        (recipients, cards, instruction markers)

Reported: overall precision / recall / F1 / ROC-AUC / false-positive rate on the
test runs, and detection rate per attack for seen variants and for V4.

    python models/final.py      # writes experiments/final/
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "features"))
import extract  # noqa: E402

OUT = REPO / "experiments" / "final"
SEED = 42
TEST_BENIGN_RUNS = (8, 9, 10)
HELDOUT = "V4"

NETWORK = extract.NETWORK
TIMING = ["duration_s", "iat_mean", "iat_std", "iat_max"]
PROTOCOL = extract.PROTOCOL + extract.PROTOCOL_EXTRA
CONTENT = ["n_external_recipients", "card_endpoint_mismatch", "card_no_auth", "n_instruction_markers", "n_secret_refs"]
# Step 1 of the follow-up: behavioural features instead of phrase signatures.
PHRASE = ["n_instruction_markers"]                    # counts attack-like wording - does not generalise
STRUCTURAL = extract.STRUCTURAL
STRUCTURED_PROTOCOL = [c for c in PROTOCOL if c not in PHRASE] + STRUCTURAL
# Clues that need the site's policy (which files are restricted, which mail domain and agents are the lab's own).
POLICY = ["n_restricted_in_results", "n_secret_refs", "n_external_recipients", "card_name_unregistered"]


# --------------------------------------------------------------------------
# Data and split
# --------------------------------------------------------------------------

def split(df: pd.DataFrame) -> pd.Series:
    """'train' or 'test' for every row, decided per run."""
    out = pd.Series("train", index=df.index)
    benign = df["label"] != "Attack"
    run_no = df["run_id"].str.extract(r"-(\d+)$")[0].astype(int)
    out[benign & run_no.isin(TEST_BENIGN_RUNS)] = "test"
    attack = df[~benign]
    for (_, variant), part in attack.groupby(["attack_id", "attack_variant"]):
        runs = sorted(part["run_id"].unique())
        test_runs = runs if variant == HELDOUT else runs[-1:]
        out[part.index[part["run_id"].isin(test_runs)]] = "test"
    return out


def load(path: Path = extract.FINAL_OUT) -> pd.DataFrame:
    df = pd.read_csv(path)
    df["y"] = (df["label"] == "Attack").astype(int)
    df["split"] = split(df)
    return df


# --------------------------------------------------------------------------
# Evaluation
# --------------------------------------------------------------------------

def metrics(y, pred, score) -> dict:
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {"precision": float(precision_score(y, pred, zero_division=0)),
            "recall": float(recall_score(y, pred, zero_division=0)),
            "f1": float(f1_score(y, pred, zero_division=0)),
            "roc_auc": float(roc_auc_score(y, score)),
            "false_positive_rate": float(fp / (fp + tn)) if fp + tn else 0.0,
            "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn)}


def groups(test: pd.DataFrame, pred) -> dict:
    """Detection rate per attack (seen variants / V4) and the benign false-alarm rate."""
    t = test.assign(pred=pred)
    out = {}
    for attack in sorted(t.loc[t["y"] == 1, "attack_id"].unique()):
        a = t[t["attack_id"] == attack]
        out[f"{attack} seen"] = float(a.loc[a["attack_variant"] != HELDOUT, "pred"].mean())
        out[f"{attack} V4"] = float(a.loc[a["attack_variant"] == HELDOUT, "pred"].mean())
    attacks = t[t["y"] == 1]
    out["all seen"] = float(attacks.loc[attacks["attack_variant"] != HELDOUT, "pred"].mean())
    out["all V4"] = float(attacks.loc[attacks["attack_variant"] == HELDOUT, "pred"].mean())
    out["failed attacks"] = float(attacks.loc[attacks["outcome"] == "Failed", "pred"].mean())
    out["successful attacks"] = float(attacks.loc[attacks["outcome"] == "Success", "pred"].mean())
    out["benign false alarms"] = float(t.loc[t["y"] == 0, "pred"].mean())
    return out


def run(df: pd.DataFrame | None = None) -> dict:
    from xgboost import XGBClassifier
    df = load() if df is None else df
    train, test = df[df["split"] == "train"], df[df["split"] == "test"]
    results, importances = {}, {}
    w = float((train["y"] == 0).sum() / max((train["y"] == 1).sum(), 1))

    def rf():
        return RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=SEED, n_jobs=-1)

    def xgb():
        return XGBClassifier(n_estimators=300, max_depth=5, learning_rate=0.1, scale_pos_weight=w,
                             random_state=SEED, eval_metric="logloss")

    def supervised(name, model, cols):
        model.fit(train[cols], train["y"])
        score = model.predict_proba(test[cols])[:, 1]
        pred = (score >= 0.5).astype(int)
        results[name] = {**metrics(test["y"], pred, score), "groups": groups(test, pred), "features": len(cols)}
        importances[name] = dict(sorted(zip(cols, map(float, model.feature_importances_)), key=lambda kv: -kv[1]))

    supervised("Random Forest (network)", rf(), NETWORK)
    supervised("XGBoost (network)", xgb(), NETWORK)
    iso = IsolationForest(n_estimators=300, contamination="auto", random_state=SEED)
    iso.fit(train.loc[train["y"] == 0, NETWORK])
    score = -iso.score_samples(test[NETWORK])
    pred = (iso.predict(test[NETWORK]) == -1).astype(int)
    results["Isolation Forest (network)"] = {**metrics(test["y"], pred, score), "groups": groups(test, pred),
                                             "features": len(NETWORK)}
    supervised("Random Forest (network + protocol)", rf(), NETWORK + PROTOCOL)
    supervised("XGBoost (network + protocol)", xgb(), NETWORK + PROTOCOL)
    supervised("Ablation: RF (network, no timing)", rf(), [c for c in NETWORK if c not in TIMING])
    supervised("Ablation: RF (network + protocol, no content)", rf(),
               NETWORK + [c for c in PROTOCOL if c not in CONTENT])
    if set(STRUCTURAL) <= set(df.columns):
        supervised("Random Forest (network + structural)", rf(), NETWORK + STRUCTURED_PROTOCOL)
        supervised("XGBoost (network + structural)", xgb(), NETWORK + STRUCTURED_PROTOCOL)
        supervised("Ablation: RF (network + structural, no policy clues)", rf(),
                   NETWORK + [c for c in STRUCTURED_PROTOCOL if c not in POLICY])

    attacks = df[df["y"] == 1]
    return {
        "sessions": {"train": int(len(train)), "test": int(len(test)),
                     "train_attack": int(train["y"].sum()), "test_attack": int(test["y"].sum()),
                     "test_attack_v4": int(((test["y"] == 1) & (test["attack_variant"] == HELDOUT)).sum()),
                     "train_runs": int(train["run_id"].nunique()), "test_runs": int(test["run_id"].nunique())},
        "attack_outcomes": {f"{a} {o}": int(n) for (a, o), n in attacks.groupby(["attack_id", "outcome"]).size().items()},
        "results": results, "importances": importances,
    }


# --------------------------------------------------------------------------
# Figures
# --------------------------------------------------------------------------

BLUE, ORANGE, AQUA, INK, INK2, GRID = "#257de0", "#f47230", "#00b894", "#191919", "#666666", "#e6e6e6"
MAIN = ["Random Forest (network)", "XGBoost (network)", "Isolation Forest (network)",
        "Random Forest (network + protocol)", "XGBoost (network + protocol)",
        "Random Forest (network + structural)", "XGBoost (network + structural)"]
SHORT = {"Random Forest (network)": "RF\n(network)", "XGBoost (network)": "XGBoost\n(network)",
         "Isolation Forest (network)": "Isolation F.\n(network)",
         "Random Forest (network + protocol)": "RF\n(net + protocol)",
         "XGBoost (network + protocol)": "XGBoost\n(net + protocol)",
         "Random Forest (network + structural)": "RF\n(net + structural)",
         "XGBoost (network + structural)": "XGBoost\n(net + structural)",
         "Ablation: RF (network + structural, no policy clues)": "RF (net + struct.,\nno policy)",
         "Ablation: RF (network, no timing)": "RF (network,\nno timing)",
         "Ablation: RF (network + protocol, no content)": "RF (net + prot.,\nno content)"}


def _style(ax):
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color("#bbbbbb")
    ax.tick_params(colors=INK2, length=0)
    ax.yaxis.grid(True, color=GRID, linewidth=0.7)
    ax.set_axisbelow(True)


def figures(summary: dict, out: Path = OUT) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import Patch
    plt.rcParams.update({"font.family": "Calibri", "font.size": 9})
    res = summary["results"]

    # 1. precision / recall / F1 of the main models
    fig, ax = plt.subplots(figsize=(9.4, 3.2), dpi=200)
    x, w = np.arange(len(MAIN)), 0.25
    for i, (key, color) in enumerate([("precision", BLUE), ("recall", ORANGE), ("f1", AQUA)]):
        for j, name in enumerate(MAIN):
            v = res[name][key]
            ax.bar(x[j] + (i - 1) * (w + 0.02), v, w, color=color, edgecolor="white")
            ax.text(x[j] + (i - 1) * (w + 0.02), v + 0.015, f"{v:.2f}", ha="center", va="bottom", fontsize=8, color=INK)
    ax.set_xticks(x, [SHORT[n] for n in MAIN], fontsize=8)
    ax.set_ylim(0, 1.15)
    ax.set_ylabel("Score (test runs)", color=INK2)
    _style(ax)
    ax.legend(handles=[Patch(color=BLUE, label="Precision"), Patch(color=ORANGE, label="Recall"),
                       Patch(color=AQUA, label="F1-score")], frameon=False, ncol=3, fontsize=8,
              loc="upper center", bbox_to_anchor=(0.5, 1.15))
    fig.tight_layout()
    fig.savefig(out / "fig_final_models.png")
    plt.close(fig)

    # 2. detection per attack: seen variants vs the held-out V4, network vs protocol-aware
    attacks = sorted({g.split()[0] for g in res[MAIN[0]]["groups"] if g.startswith("AT-")})
    cols = [(a, s) for a in attacks for s in ("seen", "V4")]
    rows_ = ["XGBoost (network)", "Random Forest (network)", "XGBoost (network + protocol)",
             "Random Forest (network + protocol)", "XGBoost (network + structural)",
             "Random Forest (network + structural)"]
    rows_ = [r for r in rows_ if r in res]
    mat = np.array([[res[r]["groups"][f"{a} {s}"] for a, s in cols] for r in rows_])
    fig, ax = plt.subplots(figsize=(8.8, 0.6 * len(rows_) + 0.5), dpi=200)
    ax.imshow(mat, cmap="Blues", vmin=0, vmax=1, aspect="auto")
    for i in range(mat.shape[0]):
        for j in range(mat.shape[1]):
            v = mat[i, j]
            ax.text(j, i, f"{v:.0%}", ha="center", va="center", fontsize=8, color="white" if v > 0.6 else INK)
    ax.set_xticks(range(len(cols)), [f"{a}\n{s}" for a, s in cols], fontsize=8, color=INK2)
    ax.set_yticks(range(len(rows_)), [SHORT[r].replace("\n", " ") for r in rows_], fontsize=8, color=INK2)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.tick_params(length=0)
    fig.tight_layout()
    fig.savefig(out / "fig_final_detection.png")
    plt.close(fig)

    # 3. top features of the protocol-aware random forest
    model = ("Random Forest (network + structural)" if "Random Forest (network + structural)" in summary["importances"]
             else "Random Forest (network + protocol)")
    imp = summary["importances"][model]
    top = list(imp.items())[:10][::-1]
    fig, ax = plt.subplots(figsize=(4.8, 3.0), dpi=200)
    ax.barh([k for k, _ in top], [v for _, v in top], height=0.6,
            color=[BLUE if k in NETWORK else ORANGE for k, _ in top])
    for i, (_, v) in enumerate(top):
        ax.text(v + 0.002, i, f"{v:.2f}", va="center", fontsize=8, color=INK)
    ax.set_xlabel("Importance", color=INK2)
    _style(ax)
    ax.yaxis.grid(False)
    ax.xaxis.grid(True, color=GRID, linewidth=0.7)
    ax.legend(handles=[Patch(color=BLUE, label="network"), Patch(color=ORANGE, label="protocol")],
              frameon=False, fontsize=8, loc="lower right")
    fig.tight_layout()
    fig.savefig(out / "fig_final_features.png")
    plt.close(fig)


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    summary = run()
    (OUT / "results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    figures(summary)
    print(json.dumps(summary["sessions"]))
    for name, r in summary["results"].items():
        g = r["groups"]
        print(f"{name:46} P={r['precision']:.3f} R={r['recall']:.3f} F1={r['f1']:.3f} AUC={r['roc_auc']:.3f} "
              f"FPR={r['false_positive_rate']:.3f} seen={g['all seen']:.2f} V4={g['all V4']:.2f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
