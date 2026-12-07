def normalize_metric_name(raw_name: str) -> str:
    cleaned = raw_name.strip().lower().replace(" ", "_")
    if not cleaned:
        raise ValueError("metric name must not be empty")
    return cleaned


def round_metric_value(value: float) -> float:
    return round(float(value), 4)
