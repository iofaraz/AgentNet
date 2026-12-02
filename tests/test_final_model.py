"""Tests for the Part 6 split (models/final.py): by run, V4 held out."""

import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "models"))
import final as M  # noqa: E402


def _df():
    rows = []
    for b in range(1, 11):
        for prefix in ("S-BENIGN6", "S-BENIGN4"):
            rows += [{"run_id": f"{prefix}-{b:02d}", "label": "Benign", "attack_id": "AT-00", "attack_variant": "N/A"}] * 3
    n = 0
    for attack in ("AT-01", "AT-06"):
        for variant in ("V1", "V2", "V3", "V4"):
            for _ in range(3):
                n += 1
                rows += [{"run_id": f"S-ATTACK-{n:03d}", "label": "Attack", "attack_id": attack,
                          "attack_variant": variant}] * 2
    return pd.DataFrame(rows)


def test_split_is_by_run_and_holds_out_v4():
    df = _df()
    df["split"] = M.split(df)
    per_run = df.groupby("run_id")["split"].nunique()
    assert (per_run == 1).all()                                          # no run on both sides
    assert (df.loc[df["attack_variant"] == "V4", "split"] == "test").all()  # unseen variant only in test
    seen = df[(df["label"] == "Attack") & (df["attack_variant"] != "V4")]
    for (_, _v), part in seen.groupby(["attack_id", "attack_variant"]):
        assert set(part["split"]) == {"train", "test"}                     # every seen variant is trained on
        assert part.loc[part["split"] == "test", "run_id"].nunique() == 1
    benign = df[df["label"] == "Benign"]
    test_runs = set(benign.loc[benign["split"] == "test", "run_id"])
    assert test_runs == {f"{p}-{b:02d}" for p in ("S-BENIGN6", "S-BENIGN4") for b in (8, 9, 10)}


def test_feature_groups_do_not_leak_identity():
    banned = {"session_id", "run_id", "label", "attack_id", "attack_variant", "outcome", "protocol", "kind"}
    assert not banned & set(M.NETWORK + M.PROTOCOL)
    assert set(M.TIMING) <= set(M.NETWORK) and set(M.CONTENT) <= set(M.PROTOCOL)
