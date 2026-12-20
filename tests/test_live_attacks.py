from __future__ import annotations

import pytest

from hardware_testbed.live_attacks import BLOCKERS, run
from hardware_testbed.preflight import CONFIRMATION


def test_live_runner_requires_confirmation():
    with pytest.raises(PermissionError):
        run("AT-07", "H-AT07-TEST", "")


def test_unavailable_real_scenarios_are_explicitly_blocked():
    result = run("AT-05", "H-AT05-TEST", CONFIRMATION)
    assert result.status == "blocked"
    assert result.success is None
    assert "sink" in result.detail
    assert set(BLOCKERS) == {"AT-01", "AT-02", "AT-03", "AT-05", "AT-06"}
