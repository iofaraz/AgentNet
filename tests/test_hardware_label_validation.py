from pathlib import Path

from validate_hardware_labels import kappa


def test_kappa_perfect_agreement():
    assert kappa(["Benign", "Attack", "Attack"], ["Benign", "Attack", "Attack"]) == 1.0


def test_kappa_detects_chance_adjusted_disagreement():
    value = kappa(["Benign", "Benign", "Attack", "Attack"], ["Benign", "Attack", "Benign", "Attack"])
    assert 0 <= value < 1
