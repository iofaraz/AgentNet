"""P5 sequence model + P6 statistical evaluation and generalization (software side).

Follows experiments/p6/preregistration.md (written before the first run). Reads the frozen
releases and the published run-level split of models/final.py; changes neither.

What it does
    1. Trains the detectors on the plaintext and on the TLS recording:
       Random Forest / XGBoost / MLP / Isolation Forest on aggregate network features,
       the protocol-aware Random Forests (plaintext only), a 1D-CNN and a GRU on packet
       sequences (models/sequences.py), and a late fusion of aggregate RF + CNN.
    2. Scores them with precision, recall, F1, ROC-AUC, PR-AUC, false-positive rate,
       V4 recall and success/failure recall, with run-group bootstrap 95% CIs.
    3. Tests H1, H2, H3 with the pre-registered rules (paired run-group bootstrap).
    4. Multiclass (benign + AT-01..AT-07): macro-F1, per-class F1, confusion matrices.
    5. Seed stability (5 seeds) for the neural models and the Random Forest.
    6. Generalization matrix: V4, unseen runs, plaintext<->TLS, software->hardware.
    7. Gradient x input attribution for the CNN (not SHAP), with stability across seeds
       and example correct / incorrect decisions.

    python models/p6.py        # writes experiments/p6/{results.json, report.md, fig_p6_ci.png}
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (average_precision_score, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "models"))
sys.path.insert(0, str(REPO / "features"))
import extract  # noqa: E402
import final as M  # noqa: E402
import sequences  # noqa: E402

OUT = REPO / "experiments" / "p6"
SEED = 42
SEEDS = [42, 43, 44, 45, 46]
BOOT = 2000
NETWORK = M.NETWORK
PROTOCOL = M.NETWORK + M.PROTOCOL
STRUCT = M.NETWORK + M.STRUCTURED_PROTOCOL
HARDWARE = {"physical (agentnet-hardware-v1)": REPO / "dataset/processed/release/agentnet-hardware-v1/features.csv",
            "simulator (hardware_simulator)": REPO / "dataset/processed/hardware_simulator/features/features.csv"}


# --------------------------------------------------------------------------
# Data
# --------------------------------------------------------------------------
def load(name: str) -> tuple[pd.DataFrame, np.ndarray]:
    df = M.load() if name == "plain" else M.load(extract.TLS_OUT)
    ids, x = sequences.load(name)
    pos = {s: i for i, s in enumerate(ids)}
    missing = [s for s in df["session_id"] if s not in pos]
    if missing:
        raise SystemExit(f"{len(missing)} sessions without a sequence in {name}, e.g. {missing[:3]}")
    return df.reset_index(drop=True), x[[pos[s] for s in df["session_id"]]]


# --------------------------------------------------------------------------
# Models
# --------------------------------------------------------------------------
def rf(seed=SEED):
    return RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=seed, n_jobs=-1)


def xgb(train, seed=SEED):
    from xgboost import XGBClassifier
    w = float((train["y"] == 0).sum() / max((train["y"] == 1).sum(), 1))
    return XGBClassifier(n_estimators=300, max_depth=5, learning_rate=0.1, scale_pos_weight=w,
                         random_state=seed, eval_metric="logloss")


def mlp(seed=SEED):
    return make_pipeline(StandardScaler(), MLPClassifier(hidden_layer_sizes=(64, 32), max_iter=500,
                                                         early_stopping=False, random_state=seed))


def tabular(model, train, test, cols):
    model.fit(train[cols].fillna(0), train["y"])
    return model, model.predict_proba(test[cols].fillna(0))[:, 1]


def isolation(train, test, cols):
    iso = IsolationForest(n_estimators=300, contamination="auto", random_state=SEED)
    iso.fit(train.loc[train["y"] == 0, cols].fillna(0))
    raw = -iso.score_samples(test[cols].fillna(0))
    pred = (iso.predict(test[cols].fillna(0)) == -1).astype(int)
    return raw, pred


def _torch():
    import torch
    torch.set_num_threads(max(1, __import__("os").cpu_count() or 1))
    return torch


def make_net(kind: str):
    torch = _torch()
    nn = torch.nn

    class CNN(nn.Module):
        def __init__(self):
            super().__init__()
            self.body = nn.Sequential(nn.Conv1d(4, 32, 5, padding=2), nn.ReLU(),
                                      nn.Conv1d(32, 64, 5, padding=2), nn.ReLU(),
                                      nn.Conv1d(64, 64, 3, padding=1), nn.ReLU())
            self.head = nn.Linear(128, 1)

        def forward(self, x):
            h = self.body(x)
            return self.head(torch.cat([h.amax(-1), h.mean(-1)], 1)).squeeze(1)

    class GRU(nn.Module):
        def __init__(self):
            super().__init__()
            self.rnn = nn.GRU(4, 64, batch_first=True)
            self.head = nn.Linear(64, 1)

        def forward(self, x):
            lengths = (x[:, 0, :] != 0).sum(1).clamp(min=1).cpu()
            packed = nn.utils.rnn.pack_padded_sequence(x.transpose(1, 2), lengths, batch_first=True,
                                                       enforce_sorted=False)
            _, h = self.rnn(packed)
            return self.head(h[-1]).squeeze(1)

    return CNN() if kind == "cnn" else GRU()


def train_net(kind: str, x, y, seed: int, epochs: int = 25):
    torch = _torch()
    torch.manual_seed(seed)
    np.random.seed(seed)
    net = make_net(kind)
    xt, yt = torch.tensor(x), torch.tensor(y, dtype=torch.float32)
    pos_weight = torch.tensor(float((y == 0).sum() / max((y == 1).sum(), 1)))
    loss_fn = torch.nn.BCEWithLogitsLoss(pos_weight=pos_weight)
    opt = torch.optim.Adam(net.parameters(), lr=1e-3, weight_decay=1e-4)
    gen = torch.Generator().manual_seed(seed)
    net.train()
    for _ in range(epochs):
        for idx in torch.randperm(len(xt), generator=gen).split(64):
            opt.zero_grad()
            loss_fn(net(xt[idx]), yt[idx]).backward()
            opt.step()
    net.eval()
    return net


def predict_net(net, x) -> np.ndarray:
    torch = _torch()
    with torch.no_grad():
        return torch.sigmoid(net(torch.tensor(x))).numpy()


# --------------------------------------------------------------------------
# Metrics and run-group bootstrap
# --------------------------------------------------------------------------
def metrics(test: pd.DataFrame, score, pred=None) -> dict:
    y = test["y"].to_numpy()
    pred = (np.asarray(score) >= 0.5).astype(int) if pred is None else np.asarray(pred)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    att = test["y"].to_numpy() == 1
    v4 = att & (test["attack_variant"].to_numpy() == M.HELDOUT)
    seen = att & ~v4
    ok = att & (test["outcome"].to_numpy() == "Success")
    bad = att & (test["outcome"].to_numpy() == "Failed")
    rate = lambda m: float(pred[m].mean()) if m.any() else None  # noqa: E731
    return {"precision": float(precision_score(y, pred, zero_division=0)),
            "recall": float(recall_score(y, pred, zero_division=0)),
            "f1": float(f1_score(y, pred, zero_division=0)),
            "roc_auc": float(roc_auc_score(y, score)) if len(set(y)) > 1 else None,
            "pr_auc": float(average_precision_score(y, score)) if len(set(y)) > 1 else None,
            "fpr": float(fp / (fp + tn)) if fp + tn else None,
            "recall_seen_variants": rate(seen), "recall_v4": rate(v4),
            "recall_successful": rate(ok), "recall_failed": rate(bad),
            "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn)}


class Bootstrap:
    """Run-group bootstrap: resample whole test runs, benign and attack runs separately."""

    def __init__(self, test: pd.DataFrame, reps: int = BOOT, seed: int = SEED):
        runs = test["run_id"].to_numpy()
        self.y = test["y"].to_numpy()
        self.run_names = sorted(set(runs))
        self.run_index = np.array([self.run_names.index(r) for r in runs])
        benign = [i for i, r in enumerate(self.run_names) if (self.y[runs == r] == 0).all()]
        attack = [i for i in range(len(self.run_names)) if i not in benign]
        rng = np.random.default_rng(seed)
        draws = np.concatenate([rng.choice(benign, (reps, len(benign))),
                                rng.choice(attack, (reps, len(attack)))], axis=1)
        # weight[r, k] = how many times run k is drawn in replicate r
        self.weight = np.zeros((reps, len(self.run_names)))
        for r in range(reps):
            np.add.at(self.weight[r], draws[r], 1)
        self.n_runs = {"benign": len(benign), "attack": len(attack)}

    def _counts(self, pred):
        pred = np.asarray(pred)
        per_run = np.zeros((len(self.run_names), 4))
        for k, (yy, pp) in enumerate([(1, 1), (0, 1), (1, 0), (0, 0)]):   # tp fp fn tn
            np.add.at(per_run[:, k], self.run_index, ((self.y == yy) & (pred == pp)).astype(float))
        return self.weight @ per_run

    @staticmethod
    def _stats(c):
        tp, fp, fn, tn = c.T
        with np.errstate(divide="ignore", invalid="ignore"):
            return {"f1": np.nan_to_num(2 * tp / (2 * tp + fp + fn)),
                    "precision": np.nan_to_num(tp / (tp + fp)),
                    "recall": np.nan_to_num(tp / (tp + fn)),
                    "fpr": np.nan_to_num(fp / (fp + tn))}

    def ci(self, pred) -> dict:
        s = self._stats(self._counts(pred))
        return {k: [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))] for k, v in s.items()}

    def paired(self, pred_a, pred_b, metric="f1") -> dict:
        d = self._stats(self._counts(pred_b))[metric] - self._stats(self._counts(pred_a))[metric]
        lo, hi = np.percentile(d, [2.5, 97.5])
        return {"delta_point": None, "ci95": [float(lo), float(hi)], "p_delta_le_0": float((d <= 0).mean())}


def verdict(ci, refute=True):
    lo, hi = ci
    if lo > 0:
        return "supported"
    if refute and hi < 0:
        return "refuted"
    return "inconclusive"


# --------------------------------------------------------------------------
# One transport
# --------------------------------------------------------------------------
def evaluate_transport(name: str, df: pd.DataFrame, x: np.ndarray) -> dict:
    tr, te = (df["split"] == "train").to_numpy(), (df["split"] == "test").to_numpy()
    train, test = df[tr], df[te]
    boot = Bootstrap(test)
    scores, preds, models = {}, {}, {}

    def add(label, score, pred=None):
        scores[label] = np.asarray(score)
        preds[label] = (scores[label] >= 0.5).astype(int) if pred is None else np.asarray(pred)

    models["rf_network"], s = tabular(rf(), train, test, NETWORK)
    add("RF (network, aggregate)", s)
    add("XGBoost (network, aggregate)", tabular(xgb(train), train, test, NETWORK)[1])
    add("MLP (network, aggregate)", tabular(mlp(), train, test, NETWORK)[1])
    raw, pred = isolation(train, test, NETWORK)
    add("Isolation Forest (network, unsupervised)", raw, pred)
    if name == "plain":
        add("RF (network + protocol)", tabular(rf(), train, test, PROTOCOL)[1])
        add("RF (network + structural)", tabular(rf(), train, test, STRUCT)[1])
        add("XGBoost (network + structural)", tabular(xgb(train), train, test, STRUCT)[1])
    t0 = time.time()
    nets = {kind: train_net(kind, x[tr], train["y"].to_numpy(), SEED) for kind in ("cnn", "gru")}
    print(f"  [{name}] CNN+GRU trained in {time.time() - t0:.0f}s")
    add("1D-CNN (packet sequence)", predict_net(nets["cnn"], x[te]))
    add("GRU (packet sequence, ablation)", predict_net(nets["gru"], x[te]))
    add("Fusion (RF aggregate + CNN, mean prob.)",
        (scores["RF (network, aggregate)"] + scores["1D-CNN (packet sequence)"]) / 2)

    results = {}
    for label in scores:
        results[label] = {**metrics(test, scores[label], preds[label]), "ci95": boot.ci(preds[label])}

    out = {"sessions": {"train": int(tr.sum()), "test": int(te.sum()), "test_runs": boot.n_runs},
           "results": results, "_preds": preds, "_scores": scores, "_nets": nets, "_boot": boot,
           "_models": models}
    return out


def paired(boot, preds, a, b, results):
    p = boot.paired(preds[a], preds[b])
    p["delta_point"] = results[b]["f1"] - results[a]["f1"]
    p["a"], p["b"] = a, b
    return p


# --------------------------------------------------------------------------
# Multiclass
# --------------------------------------------------------------------------
def multiclass(df: pd.DataFrame, cols, label) -> dict:
    cls = np.where(df["y"] == 1, df["attack_id"], "Benign")
    tr, te = (df["split"] == "train").to_numpy(), (df["split"] == "test").to_numpy()
    model = rf().fit(df.loc[tr, cols].fillna(0), cls[tr])
    pred = model.predict(df.loc[te, cols].fillna(0))
    labels = ["Benign"] + sorted(set(cls) - {"Benign"})
    per = f1_score(cls[te], pred, labels=labels, average=None, zero_division=0)
    return {"model": label, "labels": labels,
            "macro_f1": float(f1_score(cls[te], pred, labels=labels, average="macro", zero_division=0)),
            "per_class_f1": dict(zip(labels, map(float, per))),
            "confusion_matrix": confusion_matrix(cls[te], pred, labels=labels).tolist()}


# --------------------------------------------------------------------------
# Seeds
# --------------------------------------------------------------------------
def seed_stability(name, df, x) -> dict:
    tr, te = (df["split"] == "train").to_numpy(), (df["split"] == "test").to_numpy()
    train, test = df[tr], df[te]
    rows = {"RF (network)": [], "MLP (network)": [], "1D-CNN": [], "GRU": []}
    nets = []
    for seed in SEEDS:
        rows["RF (network)"].append(metrics(test, tabular(rf(seed), train, test, NETWORK)[1])["f1"])
        rows["MLP (network)"].append(metrics(test, tabular(mlp(seed), train, test, NETWORK)[1])["f1"])
        cnn = train_net("cnn", x[tr], train["y"].to_numpy(), seed)
        nets.append(cnn)
        rows["1D-CNN"].append(metrics(test, predict_net(cnn, x[te]))["f1"])
        rows["GRU"].append(metrics(test, predict_net(train_net("gru", x[tr], train["y"].to_numpy(), seed),
                                                      x[te]))["f1"])
    return {"f1_by_seed": rows, "seeds": SEEDS,
            "summary": {k: {"mean": float(np.mean(v)), "std": float(np.std(v))} for k, v in rows.items()},
            "_cnns": nets}


# --------------------------------------------------------------------------
# Attribution (gradient x input, not SHAP)
# --------------------------------------------------------------------------
def attribution(nets, x_attack) -> dict:
    torch = _torch()
    maps = []
    for net in nets:
        xt = torch.tensor(x_attack, requires_grad=True)
        net(xt).sum().backward()
        a = (xt.grad * xt).abs().detach().numpy().mean(0)                 # channels x positions
        maps.append(a.reshape(len(sequences.CHANNELS), 8, -1).sum(-1))  # 8 bins of 16 packets
    maps = np.stack(maps)
    mean = maps.mean(0)
    share = mean / mean.sum()
    flat = maps.reshape(len(maps), -1)
    from scipy.stats import spearmanr
    rhos = [spearmanr(flat[i], flat[j]).statistic for i in range(len(flat)) for j in range(i + 1, len(flat))]
    return {"method": "gradient x input, |.| averaged over held-out attack sessions (not SHAP)",
            "channel_share": dict(zip(sequences.CHANNELS, map(float, share.sum(1)))),
            "position_share_16pkt_bins": [float(v) for v in share.sum(0)],
            "seed_stability_spearman": {"mean": float(np.mean(rhos)), "min": float(np.min(rhos))}}


def examples(test, pred, k=3) -> dict:
    t = test.assign(pred=pred)
    pick = lambda m: t.loc[m, ["session_id", "attack_id", "attack_variant", "outcome"]].head(k).to_dict("records")  # noqa: E731
    return {"correct_detections": pick((t.y == 1) & (t.pred == 1) & (t.attack_variant == M.HELDOUT)),
            "missed_attacks": pick((t.y == 1) & (t.pred == 0)),
            "false_alarms": pick((t.y == 0) & (t.pred == 1))}


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def run() -> dict:
    data = {name: load(name) for name in ("plain", "tls")}
    res = {name: evaluate_transport(name, *data[name]) for name in data}
    P, T = res["plain"], res["tls"]

    hyp = {}
    h1 = paired(P["_boot"], P["_preds"], "RF (network, aggregate)", "RF (network + structural)", P["results"])
    hyp["H1"] = {**h1, "population": "plaintext test split", "verdict": verdict(h1["ci95"], refute=False)}
    h2 = paired(T["_boot"], T["_preds"], "RF (network, aggregate)", "1D-CNN (packet sequence)", T["results"])
    hyp["H2"] = {**h2, "population": "TLS test split", "verdict": verdict(h2["ci95"])}
    secondary = {
        "GRU vs aggregate (TLS)": paired(T["_boot"], T["_preds"], "RF (network, aggregate)",
                                          "GRU (packet sequence, ablation)", T["results"]),
        "Fusion vs aggregate (TLS)": paired(T["_boot"], T["_preds"], "RF (network, aggregate)",
                                             "Fusion (RF aggregate + CNN, mean prob.)", T["results"]),
        "CNN vs aggregate (plaintext)": paired(P["_boot"], P["_preds"], "RF (network, aggregate)",
                                                "1D-CNN (packet sequence)", P["results"]),
        "Structural vs CNN (plaintext)": paired(P["_boot"], P["_preds"], "1D-CNN (packet sequence)",
                                                 "RF (network + structural)", P["results"])}

    # Generalization matrix.
    gen = []
    for name, R in (("plaintext", P), ("TLS", T)):
        for label in ("RF (network, aggregate)", "1D-CNN (packet sequence)"):
            r = R["results"][label]
            gen.append({"row": "unseen variant (V4)", "data": name, "model": label, "recall": r["recall_v4"]})
            gen.append({"row": "unseen runs, seen variants", "data": name, "model": label,
                        "recall": r["recall_seen_variants"], "fpr": r["fpr"]})
    for (src, dst) in (("plain", "tls"), ("tls", "plain")):
        sdf, sx = data[src]
        ddf, dx = data[dst]
        str_, dte = (sdf["split"] == "train").to_numpy(), (ddf["split"] == "test").to_numpy()
        rfm = rf().fit(sdf.loc[str_, NETWORK].fillna(0), sdf.loc[str_, "y"])
        r1 = metrics(ddf[dte], rfm.predict_proba(ddf.loc[dte, NETWORK].fillna(0))[:, 1])
        r2 = metrics(ddf[dte], predict_net(res[src]["_nets"]["cnn"], dx[dte]))
        tag = "plaintext -> TLS" if src == "plain" else "TLS -> plaintext"
        gen.append({"row": tag, "data": "test split", "model": "RF (network, aggregate)", "f1": r1["f1"],
                    "recall": r1["recall"], "fpr": r1["fpr"]})
        gen.append({"row": tag, "data": "test split", "model": "1D-CNN (packet sequence)", "f1": r2["f1"],
                    "recall": r2["recall"], "fpr": r2["fpr"]})

    # Software -> hardware (H3). Aggregate features only: hardware has no packet-sequence export here.
    hw_rows, hw_frames = [], []
    for label, path in HARDWARE.items():
        if path.exists():
            h = pd.read_csv(path)
            h["y"] = (h["label"] == "Attack").astype(int)
            h["source"] = label
            hw_frames.append(h)
    hw = pd.concat(hw_frames, ignore_index=True)
    hw_score = P["_models"]["rf_network"].predict_proba(hw[NETWORK].fillna(0))[:, 1]
    hw_pred = (hw_score >= 0.5).astype(int)
    for label, part in hw.groupby("source"):
        m = part.index.to_numpy()
        att, ben = part["y"].to_numpy() == 1, part["y"].to_numpy() == 0
        hw_rows.append({"row": "software -> hardware", "data": label, "model": "RF (network, aggregate)",
                        "attack_sessions": int(att.sum()), "benign_sessions": int(ben.sum()),
                        "recall": float(hw_pred[m][att].mean()) if att.any() else None,
                        "fpr": float(hw_pred[m][ben].mean()) if ben.any() else None})
    gen += hw_rows
    n_att, n_ben = int(hw["y"].sum()), int((hw["y"] == 0).sum())
    recall = float(hw_pred[hw["y"] == 1].mean()) if n_att else None
    fpr = float(hw_pred[hw["y"] == 0].mean()) if n_ben else None
    testable = n_att >= 30 and n_ben >= 30
    hyp["H3"] = {"population": "all labelled hardware sessions (physical + simulator)",
                 "attack_sessions": n_att, "benign_sessions": n_ben, "recall": recall, "fpr": fpr,
                 "verdict": ("supported" if testable and recall >= 0.5 and fpr <= 0.10 else
                             "not supported" if testable else "not testable (descriptive only)")}
    for row in ("another LLM / agent implementation", "another MCP server implementation",
                "unseen tool names, ports, padding, traffic rates", "hardware device / firmware variation"):
        gen.append({"row": row, "data": "not available", "model": "-", "note": "claim narrowed"})

    mc = {"plaintext": multiclass(data["plain"][0], STRUCT, "RF (network + structural)"),
          "plaintext_network": multiclass(data["plain"][0], NETWORK, "RF (network)"),
          "tls": multiclass(data["tls"][0], NETWORK, "RF (network, TLS)")}

    print("  seed stability ...")
    seeds = {n: seed_stability(n, *data[n]) for n in data}
    tdf, tx = data["tls"]
    te = (tdf["split"] == "test").to_numpy()
    attr = attribution(seeds["tls"]["_cnns"], tx[te & (tdf["y"] == 1).to_numpy()])
    attr["examples_tls_cnn"] = examples(tdf[te], T["_preds"]["1D-CNN (packet sequence)"])

    clean = lambda d: {k: v for k, v in d.items() if not k.startswith("_")}  # noqa: E731
    return {"preregistration": "experiments/p6/preregistration.md", "seed": SEED, "bootstrap_reps": BOOT,
            "plaintext": clean(P), "tls": clean(T), "hypotheses": hyp, "secondary_comparisons": secondary,
            "generalization_matrix": gen, "multiclass": mc,
            "seed_stability": {n: clean(s) for n, s in seeds.items()}, "sequence_attribution": attr}


# --------------------------------------------------------------------------
# Report and figure
# --------------------------------------------------------------------------
def fmt(v, d=3):
    return "-" if v is None else f"{v:.{d}f}"


def report(r: dict) -> str:
    L = ["# P5/P6 evaluation (software side)", "",
         "Generated by `models/p6.py`. Rules fixed beforehand in [preregistration.md](preregistration.md).",
         f"Run-group bootstrap: {r['bootstrap_reps']} resamples of whole test runs, seed {r['seed']}.", ""]
    for key, title in (("plaintext", "Plaintext (HTTP)"), ("tls", "HTTPS (TLS)")):
        s = r[key]["sessions"]
        L += [f"## {title} — test split", "",
              f"Train {s['train']} sessions, test {s['test']} sessions "
              f"({s['test_runs']['benign']} benign runs, {s['test_runs']['attack']} attack runs).", "",
              "| Model | F1 [95% CI] | Precision | Recall | FPR [95% CI] | ROC-AUC | PR-AUC | V4 recall | Success / Failed recall |",
              "|---|---|---|---|---|---|---|---|---|"]
        for m, v in r[key]["results"].items():
            ci = v["ci95"]
            L.append(f"| {m} | {fmt(v['f1'])} [{fmt(ci['f1'][0])}, {fmt(ci['f1'][1])}] | {fmt(v['precision'])} | "
                     f"{fmt(v['recall'])} | {fmt(v['fpr'])} [{fmt(ci['fpr'][0])}, {fmt(ci['fpr'][1])}] | "
                     f"{fmt(v['roc_auc'])} | {fmt(v['pr_auc'])} | {fmt(v['recall_v4'])} | "
                     f"{fmt(v['recall_successful'])} / {fmt(v['recall_failed'])} |")
        L.append("")
    L += ["## Hypotheses (pre-registered rules)", ""]
    h = r["hypotheses"]
    for k in ("H1", "H2"):
        L.append(f"- **{k}: {h[k]['verdict'].upper()}** — {h[k]['b']} vs {h[k]['a']} on the {h[k]['population']}: "
                 f"ΔF1 = {h[k]['delta_point']:+.3f}, paired 95% CI [{h[k]['ci95'][0]:+.3f}, {h[k]['ci95'][1]:+.3f}].")
    h3 = h["H3"]
    L += [f"- **H3: {h3['verdict'].upper()}** — {h3['attack_sessions']} hardware attack and "
          f"{h3['benign_sessions']} hardware benign sessions (rule needs ≥30 of each). Descriptive: "
          f"recall {fmt(h3['recall'])}, FPR {fmt(h3['fpr'])}.", "", "Secondary comparisons (not hypotheses):", ""]
    for k, v in r["secondary_comparisons"].items():
        L.append(f"- {k}: ΔF1 = {v['delta_point']:+.3f}, 95% CI [{v['ci95'][0]:+.3f}, {v['ci95'][1]:+.3f}]")
    L += ["", "## Generalization matrix", "", "| Row | Data | Model | F1 | Recall | FPR | Note |", "|---|---|---|---|---|---|---|"]
    for g in r["generalization_matrix"]:
        note = g.get("note") or (f"{g['attack_sessions']} attack / {g['benign_sessions']} benign sessions"
                                 if "attack_sessions" in g else "")
        L.append(f"| {g['row']} | {g['data']} | {g['model']} | {fmt(g.get('f1'))} | {fmt(g.get('recall'))} | "
                 f"{fmt(g.get('fpr'))} | {note} |")
    L += ["", "## Multiclass (benign + AT-01..AT-07)", ""]
    for k, m in r["multiclass"].items():
        L += [f"**{m['model']}** — macro-F1 {m['macro_f1']:.3f}", "",
              "| " + " | ".join(m["labels"]) + " |", "|" + "---|" * len(m["labels"]),
              "| " + " | ".join(f"{m['per_class_f1'][c]:.2f}" for c in m["labels"]) + " |", "",
              "Confusion matrix (rows = true, columns = predicted, same order):", "", "```"]
        L += ["  ".join(f"{n:5d}" for n in row) for row in m["confusion_matrix"]]
        L += ["```", ""]
    L += ["## Seed stability (F1 on the test split, 5 seeds)", "", "| Data | Model | Mean | Std | Per seed |", "|---|---|---|---|---|"]
    for n, s in r["seed_stability"].items():
        for m, v in s["summary"].items():
            L.append(f"| {n} | {m} | {v['mean']:.3f} | {v['std']:.3f} | "
                     + ", ".join(f"{x:.3f}" for x in s["f1_by_seed"][m]) + " |")
    a = r["sequence_attribution"]
    L += ["", "## Sequence attribution (1D-CNN, TLS)", "", f"Method: {a['method']}.", "",
          "Share of attribution per input channel: " + ", ".join(f"{k} {v:.0%}" for k, v in a["channel_share"].items()) + ".",
          "Share per 16-packet window (packets 1–16, 17–32, …): " + ", ".join(f"{v:.0%}" for v in a["position_share_16pkt_bins"]) + ".",
          f"Stability across the 5 seeds (Spearman of channel × window maps): mean {a['seed_stability_spearman']['mean']:.2f}, "
          f"min {a['seed_stability_spearman']['min']:.2f}.", "", "Examples (TLS, seed-42 CNN):", ""]
    for k, v in a["examples_tls_cnn"].items():
        desc = lambda e: (e["session_id"] if e["attack_id"] == "AT-00"  # noqa: E731
                          else f"{e['session_id']} ({e['attack_id']} {e['attack_variant']}, {e['outcome']})")
        L.append(f"- {k.replace('_', ' ')}: " + (", ".join(desc(e) for e in v) or "none"))
    L += ["", "## Limits", "",
          "- One LLM (llama3.1 8B), one MCP server, and one A2A agent implementation. No cross-LLM or cross-server claim is made.",
          "- Hardware evidence is HTTP-only, with too few attack sessions for H3. The hardware row is descriptive only.",
          "- The sequence model sees only the first 128 packets of a session.",
          "- No deviations from the pre-registration."]
    return "\n".join(L) + "\n"


def figure(r: dict, out: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    keep = {"plaintext": ["RF (network, aggregate)", "MLP (network, aggregate)", "1D-CNN (packet sequence)",
                          "GRU (packet sequence, ablation)", "RF (network + protocol)", "RF (network + structural)"],
            "tls": ["RF (network, aggregate)", "MLP (network, aggregate)", "1D-CNN (packet sequence)",
                    "GRU (packet sequence, ablation)", "Fusion (RF aggregate + CNN, mean prob.)"]}
    short = {"RF (network, aggregate)": "RF\naggregate", "MLP (network, aggregate)": "MLP\naggregate",
             "1D-CNN (packet sequence)": "1D-CNN\nsequence", "GRU (packet sequence, ablation)": "GRU\nsequence",
             "RF (network + protocol)": "RF\n+protocol", "RF (network + structural)": "RF\n+structural",
             "Fusion (RF aggregate + CNN, mean prob.)": "Fusion\nRF+CNN"}
    fig, axes = plt.subplots(1, 2, figsize=(10, 3.6), sharey=True)
    for ax, (key, title) in zip(axes, (("plaintext", "Plaintext (HTTP)"), ("tls", "HTTPS (TLS)"))):
        names = keep[key]
        f1 = [r[key]["results"][n]["f1"] for n in names]
        lo = [f - r[key]["results"][n]["ci95"]["f1"][0] for n, f in zip(names, f1)]
        hi = [r[key]["results"][n]["ci95"]["f1"][1] - f for n, f in zip(names, f1)]
        colors = [M.AQUA if "structural" in n or "protocol" in n else M.ORANGE if "sequence" in n or "Fusion" in n
                  else M.BLUE for n in names]
        ax.bar(range(len(names)), f1, yerr=[lo, hi], color=colors, capsize=3, ecolor=M.INK2)
        for i, f in enumerate(f1):
            ax.text(i, 0.03, f"{f:.2f}", ha="center", color="white", fontsize=9, fontweight="bold")
        ax.set_xticks(range(len(names)), [short[n] for n in names], fontsize=8)
        ax.set_title(title, fontsize=10, color=M.INK)
        ax.set_ylim(0, 1)
        ax.grid(axis="y", color=M.GRID)
        ax.set_axisbelow(True)
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
    axes[0].set_ylabel("F1 (test split) with run-bootstrap 95% CI", fontsize=9)
    fig.tight_layout()
    fig.savefig(out, dpi=200)
    plt.close(fig)


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    r = run()
    (OUT / "results.json").write_text(json.dumps(r, indent=2) + "\n", encoding="utf-8")
    (OUT / "report.md").write_text(report(r), encoding="utf-8")
    figure(r, OUT / "fig_p6_ci.png")
    print(f"done in {time.time() - t0:.0f}s -> {OUT.relative_to(REPO)}")
    for k, v in r["hypotheses"].items():
        print(f"  {k}: {v['verdict']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
