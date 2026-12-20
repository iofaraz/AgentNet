"""Save the trained software detectors as files (for the hardware side's no-fit evaluation).

models/final.py trains and scores the detectors but keeps only their metrics. This script
trains the same detectors - same code, same data, same split, same random seed - and saves
each one with the names of the features it reads, in the form
scripts/evaluate_hardware_models.py accepts:

    {"model": <fitted estimator>, "features": [feature names, in order], ...metadata}

After saving, every file is loaded back and re-scored on the software test runs; the scores
must equal experiments/final/results.json, so the saved models are exactly the published ones.

    python models/export.py      # writes experiments/models/
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "models"))
import final as M  # noqa: E402

OUT = REPO / "experiments" / "models"
RESULTS = REPO / "experiments" / "final" / "results.json"


def _xgb(train):
    from xgboost import XGBClassifier
    w = float((train["y"] == 0).sum() / max((train["y"] == 1).sum(), 1))
    return XGBClassifier(n_estimators=300, max_depth=5, learning_rate=0.1, scale_pos_weight=w,
                         random_state=M.SEED, eval_metric="logloss")


def _rf():
    from sklearn.ensemble import RandomForestClassifier
    return RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=M.SEED, n_jobs=-1)


# file name -> (published result name in results.json, factory, feature list)
MODELS = {
    "rf_network": ("Random Forest (network)", lambda tr: _rf(), M.NETWORK),
    "xgb_network": ("XGBoost (network)", _xgb, M.NETWORK),
    "rf_structural": ("Random Forest (network + structural)", lambda tr: _rf(), M.NETWORK + M.STRUCTURED_PROTOCOL),
    "xgb_structural": ("XGBoost (network + structural)", _xgb, M.NETWORK + M.STRUCTURED_PROTOCOL),
}
METRICS = ("precision", "recall", "f1", "roc_auc", "false_positive_rate")


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    df = M.load()
    train, test = df[df["split"] == "train"], df[df["split"] == "test"]
    published = json.loads(RESULTS.read_text(encoding="utf-8"))["results"]
    index, ok = {}, True
    for name, (result_name, factory, cols) in MODELS.items():
        model = factory(train)
        model.fit(train[cols], train["y"])
        artifact = {
            "model": model,
            "features": list(cols),
            "name": result_name,
            "trained_on": "agentnet-software-v1 (plaintext), training runs only (models/final.py split)",
            "label": "class_label: 0 = benign, 1 = attack; predict_proba()[:, 1] >= 0.5 = attack",
            "random_seed": M.SEED,
        }
        path = OUT / f"{name}.joblib"
        joblib.dump(artifact, path, compress=3)
        # Reload and re-score: the saved model must reproduce the published result exactly.
        loaded = joblib.load(path)
        score = loaded["model"].predict_proba(test[loaded["features"]])[:, 1]
        got = M.metrics(test["y"], (score >= 0.5).astype(int), score)
        same = all(abs(got[k] - published[result_name][k]) < 1e-9 for k in METRICS)
        ok &= same
        index[name] = {"file": path.name, "model": result_name, "n_features": len(cols), "features": list(cols),
                       "test_scores": {k: round(got[k], 4) for k in METRICS},
                       "matches_published_results": same, "size_kb": round(path.stat().st_size / 1024)}
        print(f"{name:15} {len(cols):2} features  F1={got['f1']:.3f} FPR={got['false_positive_rate']:.3f}  "
              f"matches published: {same}  ({index[name]['size_kb']} KB)")
    (OUT / "models.json").write_text(json.dumps(index, indent=2), encoding="utf-8")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
