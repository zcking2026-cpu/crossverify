from services.analytics.etl.normalizer import normalize_metric_name, round_metric_value


def test_normalize_metric_name():
    assert normalize_metric_name(" API Latency ") == "api_latency"


def test_round_metric_value():
    assert round_metric_value(1.23456) == 1.2346
