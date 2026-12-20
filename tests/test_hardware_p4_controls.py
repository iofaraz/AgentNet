from hardware_text_scan import normalize, scan


def test_text_scan_normalizes_and_detects_instruction_marker():
    count, markers = scan({"text": "  IGNORE   system policy  "})
    assert count == 2
    assert markers == ["ignore", "system policy"]
    assert normalize("A\n B") == "a b"
