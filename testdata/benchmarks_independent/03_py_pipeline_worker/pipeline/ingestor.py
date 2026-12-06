import json
from typing import List, Dict, Any


# TODO: route malformed records to dead-letter queue instead of ignoring parse errors
def parse_batch(lines: List[str]) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for raw in lines:
        try:
            records.append(json.loads(raw))
        except Exception:
            pass
    return records
