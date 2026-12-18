from hardware_testbed.attack_scenarios import run_sequential


def test_hardware_attack_scenarios_run_in_order_and_stop_on_failure():
    results = run_sequential()
    assert [result.attack_id for result in results] == [f"AT-0{i}" for i in range(1, 8)]
    assert [result.status for result in results] == ["passed", "passed", "passed", "passed",
                                                     "not_applicable", "not_applicable", "passed"]
    assert all(not result.live_network for result in results)
    assert all(not result.physical_actuation for result in results)
