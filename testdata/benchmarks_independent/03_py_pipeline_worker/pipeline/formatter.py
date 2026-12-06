from typing import Dict


def format_record(source: str, payload: Dict[str, str]) -> str:
    cleaned_source = source.strip().lower()
    if not cleaned_source:
        raise ValueError("source must be non-empty")
    pairs = sorted(f"{k}={v}" for k, v in payload.items())
    return f"{cleaned_source}|" + ";".join(pairs)
