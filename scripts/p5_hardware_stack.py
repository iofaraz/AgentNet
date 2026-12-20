"""P5 IDS stack in a separate, read-only hardware evaluation area.

The finalized software releases are inputs only. This command writes new
results under ``experiments/p5_hardware`` and never changes software datasets,
models or experiment outputs.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "features"))
import extract  # noqa: E402

NETWORK = list(extract.NETWORK) + list(extract.NETWORK_EXTRA)
PROTOCOL = list(extract.PROTOCOL) + list(extract.PROTOCOL_EXTRA) + list(extract.PROTOCOL_CONTRACT) + list(extract.STRUCTURAL)
NUMERIC = NETWORK + PROTOCOL
SEED = 42


def metrics(y_true, score) -> dict[str, float]:
    prediction = (np.asarray(score) >= 0.5).astype(int)
    return {"precision": float(precision_score(y_true, prediction, zero_division=0)),
            "recall": float(recall_score(y_true, prediction, zero_division=0)),
            "f1": float(f1_score(y_true, prediction, zero_division=0)),
            "roc_auc": float(roc_auc_score(y_true, score)) if len(set(y_true)) == 2 else None}


def load_release(path: Path) -> pd.DataFrame:
    frame = pd.read_csv(path / "sessions.csv")
    frame["y"] = (frame["label"] == "Attack").astype(int)
    split = pd.read_csv(path / "splits.csv", usecols=["session_id", "split"])
    return frame.merge(split, on="session_id", validate="one_to_one")


def fit_baselines(frame: pd.DataFrame, columns: list[str]) -> tuple[dict, object, object, StandardScaler]:
    train, test = frame[frame.split == "train"], frame[frame.split == "test"]
    x_train, x_test = train[columns].fillna(0), test[columns].fillna(0)
    y_train, y_test = train.y.to_numpy(), test.y.to_numpy()
    scaler = StandardScaler().fit(x_train)
    mlp = MLPClassifier(hidden_layer_sizes=(64, 32), alpha=1e-4, max_iter=300,
                        early_stopping=True, random_state=SEED)
    mlp.fit(scaler.transform(x_train), y_train)
    rf = RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=SEED, n_jobs=-1)
    rf.fit(x_train, y_train)
    results = {"MLP": metrics(y_test, mlp.predict_proba(scaler.transform(x_test))[:, 1]),
               "RandomForest": metrics(y_test, rf.predict_proba(x_test)[:, 1]),
               "train_sessions": int(len(train)), "test_sessions": int(len(test)),
               "features": len(columns)}
    return results, mlp, rf, scaler


def shap_summary(model, frame: pd.DataFrame, columns: list[str], output: Path) -> str:
    try:
        import shap
        sample = frame[columns].fillna(0).sample(min(128, len(frame)), random_state=SEED)
        values = shap.TreeExplainer(model)(sample).values
        if values.ndim == 3:
            values = values[:, :, 1]
        importance = sorted(zip(columns, np.abs(values).mean(axis=0)), key=lambda pair: -pair[1])
        output.write_text(json.dumps({"model": "RandomForest", "method": "SHAP TreeExplainer",
                                      "top_features": [{"feature": name, "mean_abs_shap": float(value)} for name, value in importance[:20]]}, indent=2) + "\n", encoding="utf-8")
        return "computed"
    except Exception as exc:  # optional explainability dependency/runtime
        output.write_text(json.dumps({"status": "skipped", "reason": f"{type(exc).__name__}: {exc}"}, indent=2) + "\n", encoding="utf-8")
        return "skipped"


def sequence_model_smoke() -> dict[str, object]:
    """Build the PyTorch 1D-CNN architecture without claiming trained H2 results."""
    try:
        import torch
        from torch import nn
        class PacketCNN(nn.Module):
            def __init__(self):
                super().__init__()
                self.net = nn.Sequential(nn.Conv1d(4, 32, 5, padding=2), nn.ReLU(),
                                         nn.AdaptiveMaxPool1d(1), nn.Flatten(), nn.Linear(32, 1))
            def forward(self, x):
                return self.net(x).squeeze(1)
        model = PacketCNN()
        output = model(torch.zeros((2, 4, 128)))
        return {"status": "architecture_verified", "model": "1D-CNN", "input_channels": 4,
                "sequence_length": 128, "output_shape": list(output.shape),
                "features": ["signed_direction", "packet_length", "inter_arrival_time", "cumulative_bytes"],
                "address_port_masking": True, "trained_claim": False}
    except Exception as exc:
        return {"status": "unavailable", "reason": f"{type(exc).__name__}: {exc}"}


def run(*, software: Path, hardware: Path, output: Path) -> dict[str, object]:
    output.mkdir(parents=True, exist_ok=True)
    plaintext = load_release(software)
    baseline_results, mlp, rf, scaler = fit_baselines(plaintext, NETWORK)
    protocol_results, _, _, _ = fit_baselines(plaintext, NETWORK + PROTOCOL)
    hardware_frame = pd.read_csv(hardware / "features.csv")
    hardware_y = hardware_frame["class_label"].astype(int).to_numpy()
    h3_score = mlp.predict_proba(scaler.transform(hardware_frame[NETWORK].fillna(0)))[:, 1]
    h3 = {"status": "descriptive_only_small_hardware_simulator_sample", "sessions": int(len(hardware_frame)),
          "software_trained_model": "MLP network features", "metrics": metrics(hardware_y, h3_score),
          "claim_allowed": False, "reason": "HardwareSimulator is not physical hardware and has only ten sessions."}
    shap_status = shap_summary(rf, plaintext[plaintext.split == "test"], NETWORK,
                               output / "shap_random_forest.json")
    report = {"p5_status": "implemented_separate_read_only_pipeline", "seed": SEED,
              "software_inputs": {"plaintext": str(software), "tls_read_only_reference": str(REPO / "dataset/processed/release/agentnet-software-tls-v1")},
              "h1_candidate": {"baseline": baseline_results, "protocol_aware": protocol_results,
                               "confidence_intervals": "P6 paired bootstrap not implemented here"},
              "h2": {"status": "blocked_for_final_claim", "sequence_model": sequence_model_smoke(),
                     "reason": "This run verifies the 1D-CNN architecture only; a full held-out TLS sequence training/evaluation requires the declared sequence split and larger run-group experiment."},
              "h3": h3, "shap": {"status": shap_status, "model": "RandomForest"},
              "software_artifacts_modified": False}
    (output / "p5_report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (output / "p5_report.md").write_text("# P5 hardware evaluation\n\n"
        f"- Software artifacts modified: **No**\n- H1 candidate models: MLP, Random Forest\n"
        f"- SHAP: `{shap_status}`\n- H2: architecture implemented; final claim blocked pending full sequence/TLS evaluation\n"
        f"- H3: descriptive only on {len(hardware_frame)} HardwareSimulator sessions; no transfer claim\n",
        encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--software", type=Path, default=REPO / "dataset/processed/release/agentnet-software-v1")
    parser.add_argument("--hardware", type=Path, default=REPO / "dataset/processed/hardware_simulator/features")
    parser.add_argument("--output", type=Path, default=REPO / "experiments/p5_hardware")
    args = parser.parse_args(argv)
    print(json.dumps(run(software=args.software, hardware=args.hardware, output=args.output), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
