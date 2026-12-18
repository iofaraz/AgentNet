import pandas as pd

from scripts import evaluate_hardware_models as evaluator


def test_missing_models_are_reported_without_fitting(tmp_path):
    hardware = tmp_path / "hardware.csv"
    pd.DataFrame({"session_id": ["h1"], "run_id": ["H-01"], "packets": [3]}).to_csv(hardware, index=False)
    result = evaluator.evaluate(hardware, [], tmp_path / "out")
    assert result["status"] == "blocked"
    assert "retraining is prohibited" in result["reason"]
    assert (tmp_path / "out/hardware_model_evaluation.md").is_file()


class NoFitModel:
    feature_names_in_ = ["packets"]

    def fit(self, *_args, **_kwargs):
        raise AssertionError("evaluation must not fit")

    def predict(self, frame):
        return (frame["packets"] > 2).astype(int).to_numpy()


def test_existing_model_is_only_scored(tmp_path):
    hardware = tmp_path / "hardware.csv"
    pd.DataFrame({"session_id": ["h1", "h2"], "run_id": ["H-01", "H-02"], "packets": [1, 3]}).to_csv(hardware, index=False)
    artifact = tmp_path / "model.pkl"
    import pickle
    with artifact.open("wb") as stream:
        pickle.dump(NoFitModel(), stream)
    result = evaluator.evaluate(hardware, [artifact], tmp_path / "out")
    assert result["status"] == "complete"
    output = pd.read_csv(tmp_path / "out/hardware_model_predictions.csv")
    assert output["model_prediction"].tolist() == [0, 1]
