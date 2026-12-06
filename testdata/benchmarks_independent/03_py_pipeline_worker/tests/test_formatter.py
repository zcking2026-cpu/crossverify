from pipeline.formatter import format_record


def test_format_record_sorted():
    got = format_record(" Billing ", {"b": "2", "a": "1"})
    assert got == "billing|a=1;b=2"
