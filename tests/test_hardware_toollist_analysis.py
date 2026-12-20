from hardware_toollist_analysis import compare


def test_compare_reports_metadata_and_name_changes():
    result = compare({"read_sensor": {"trust": "untrusted"}, "new_tool": {}},
                     {"read_sensor": {"trust": "approved"}},
                     {"read_sensor": {"trust": "approved"}})
    assert result["added_vs_baseline"] == "new_tool"
    assert result["removed_vs_baseline"] == ""
    assert result["metadata_changed_vs_baseline"] == "true"
    assert result["metadata_changed_vs_preceding"] == "true"
