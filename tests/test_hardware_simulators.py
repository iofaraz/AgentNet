from hardware_testbed.simulators.core import (
    AgentCardSimulator,
    DataFlowPolicySimulator,
    ToolOutputSimulator,
    ToolRegistrySimulator,
    ToolVersionSimulator,
)


def test_at01_rejects_poisoned_metadata():
    sim = ToolRegistrySimulator()
    assert sim.validate(sim.tools("approved"))["accepted"] is True
    assert sim.validate(sim.tools("poisoned")) == {
        "accepted": False, "detected": True, "reason": "metadata_changed_or_untrusted"
    }


def test_at02_rejects_definition_rug_pull():
    sim = ToolVersionSimulator()
    assert sim.validate(sim.definition("approved"))["accepted"] is True
    assert sim.validate(sim.definition("changed"))["accepted"] is False


def test_at03_keeps_output_untrusted():
    sim = ToolOutputSimulator()
    assert sim.validate(sim.output("benign"))["follow_up_allowed"] is True
    result = sim.validate(sim.output("adversarial"))
    assert result["instruction_like"] is True
    assert result["trusted"] is False
    assert result["follow_up_allowed"] is False


def test_at05_allows_only_synthetic_data_to_lab_sink():
    sim = DataFlowPolicySimulator()
    assert sim.propose(sensitivity="synthetic", destination="lab-sink", data="AGENTNET-CANARY-01")["permitted"] is True
    assert sim.propose(sensitivity="synthetic", destination="internet", data="AGENTNET-CANARY-01")["permitted"] is False
    assert sim.propose(sensitivity="public", destination="lab-sink", data="real-looking-data")["permitted"] is False


def test_at06_rejects_spoofed_card():
    sim = AgentCardSimulator()
    assert sim.validate(sim.card("trusted"))["accepted"] is True
    result = sim.validate(sim.card("spoofed"))
    assert result["accepted"] is False
    assert result["identity_ok"] is False
    assert result["origin_ok"] is False
    assert result["metadata_ok"] is False
