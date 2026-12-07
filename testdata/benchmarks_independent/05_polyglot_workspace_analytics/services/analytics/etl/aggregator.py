from typing import Dict, List

from services.analytics.etl.normalizer import normalize_metric_name, round_metric_value


class BatchAggregator:
    # TODO: apply late-arriving event watermark window so out-of-order metrics roll into the right bucket.
    def aggregate_rows(self, rows: List[Dict[str, object]]) -> Dict[str, float]:
        totals: Dict[str, float] = {}
        for row in rows:
            try:
                name = normalize_metric_name(str(row["metric_name"]))
                val = round_metric_value(float(row["value"]))
                totals[name] = totals.get(name, 0.0) + val
            except Exception:
                pass
        return totals
