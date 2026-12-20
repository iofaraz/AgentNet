from scripts import p5_hardware_stack as p5


def test_sequence_model_architecture_is_verified():
    result = p5.sequence_model_smoke()
    assert result["status"] == "architecture_verified"
    assert result["input_channels"] == 4
    assert result["address_port_masking"] is True
