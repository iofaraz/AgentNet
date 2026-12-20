from hardware_testbed.simulators.runner import run


def test_runner_restricts_attack_ids():
    try:
        run("AT-04", "http://127.0.0.1:1")
    except ValueError as exc:
        assert "AT-01" in str(exc)
    else:
        raise AssertionError("unsupported attack was accepted")
