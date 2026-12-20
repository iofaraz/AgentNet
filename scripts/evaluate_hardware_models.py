"""Score hardware features with existing serialized IDS models only.

This command never calls ``fit``.  The repository currently stores software
metrics and figures, not serialized estimators, so running it without
``--model`` creates a clear blocked report instead of silently retraining.

Supported artifact forms are a joblib/pickle estimator with
``feature_names_in_`` or a dictionary containing ``model``/``estimator`` and
``features``/``feature_names``.

    python scripts/evaluate_hardware_models.py
    python scripts/evaluate_hardware_models.py --model experiments/models/rf.joblib
"""

from __future__ import annotations

import argparse
import json
import pickle
from pathlib import Path

import pandas as pd

REPO = Path(__file__).resolve().parent.parent
DEFAULT_HARDWARE = REPO / "dataset/processed/release/agentnet-hardware-v1/features.csv"
DEFAULT_OUTPUT = REPO / "dataset/processed/hardware_evaluation"
META = {"session_id", "run_id", "capture_file", "label", "class_label", "attack_id",
        "attack_variant", "outcome", "protocol", "transport", "environment", "kind",
        "start_time", "end_time", "method_sequence"}


def _load(path: Path):
    try:
        import joblib
        return joblib.load(path)
    except ImportError:
        with path.open("rb") as stream:
            return pickle.load(stream)


def _parts(artifact, requested_features: list[str] | None):
    if isinstance(artifact, dict):
        model = artifact.get("model", artifact.get("estimator"))
        features = artifact.get("features", artifact.get("feature_names"))
    else:
        model, features = artifact, None
    if model is None or not hasattr(model, "predict"):
        raise ValueError("model artifact must contain an estimator with predict()")
    features = list(requested_features or features or getattr(model, "feature_names_in_", []))
    if not features:
        raise ValueError("feature names are required: use --features or include them in the artifact")
    return model, features


def evaluate(hardware_path: Path, model_paths: list[Path], output_dir: Path,
             requested_features: list[str] | None = None) -> dict:
    hardware = pd.read_csv(hardware_path, keep_default_na=False)
    if hardware.empty:
        raise ValueError("hardware feature table is empty")
    output_dir.mkdir(parents=True, exist_ok=True)
    report = {"status": "complete" if model_paths else "blocked",
              "reason": "" if model_paths else "No serialized model artifacts were supplied or found; retraining is prohibited.",
              "hardware_sessions": len(hardware), "hardware_runs": int(hardware["run_id"].nunique()),
              "models": []}
    if not model_paths:
        (output_dir / "hardware_model_evaluation.md").write_text(
            "# Hardware model evaluation\n\n**Status: blocked**\n\n"
            "No serialized software-trained model artifacts are present in this repository. "
            "The historical `experiments/final/results.json` contains metrics only. This evaluator "
            "does not retrain models. Provide a model artifact and its feature names, then rerun "
            "the command.\n\n"
            f"Hardware sample: {len(hardware)} sessions across {hardware['run_id'].nunique()} collection runs.\n",
            encoding="utf-8")
        (output_dir / "hardware_model_evaluation.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        return report

    numeric = [column for column in hardware.columns if column not in META]
    predictions = hardware[["session_id", "run_id"]].copy()
    for path in model_paths:
        if not path.is_file():
            raise FileNotFoundError(path)
        model, features = _parts(_load(path), requested_features)
        missing = [feature for feature in features if feature not in hardware.columns]
        if missing:
            raise ValueError(f"{path.name}: hardware table lacks features {missing}")
        if not all(feature in numeric for feature in features):
            raise ValueError(f"{path.name}: model features must be numeric feature columns")
        x = hardware[features].astype(float)
        prediction = model.predict(x)
        column = path.stem
        predictions[f"{column}_prediction"] = prediction
        if hasattr(model, "predict_proba"):
            probabilities = model.predict_proba(x)
            if getattr(probabilities, "shape", (0, 0))[1] >= 2:
                predictions[f"{column}_attack_score"] = probabilities[:, 1]
        report["models"].append({"path": str(path), "features": features,
                                 "sessions": len(prediction)})
    predictions.to_csv(output_dir / "hardware_model_predictions.csv", index=False)
    by_run = predictions.groupby("run_id", as_index=False).size()
    by_run.to_csv(output_dir / "hardware_model_run_counts.csv", index=False)
    (output_dir / "hardware_model_evaluation.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (output_dir / "hardware_model_evaluation.md").write_text(
        "# Hardware model evaluation\n\n**Status: complete**\n\n"
        "Existing serialized models were scored without fitting. Results are grouped by hardware "
        "collection run; this benign-only sample cannot measure recall or attack performance.\n",
        encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hardware", type=Path, default=DEFAULT_HARDWARE)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--model", type=Path, action="append", default=[])
    parser.add_argument("--features", nargs="+", help="numeric feature names when the artifact does not contain them")
    args = parser.parse_args(argv)
    result = evaluate(args.hardware, args.model, args.output_dir, args.features)
    print(f"status={result['status']}; hardware_sessions={result['hardware_sessions']}; models={len(result['models'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
