from typing import Dict

from services.analytics.etl.aggregator import BatchAggregator


class ParquetExporter:
    def __init__(self, aggregator: BatchAggregator) -> None:
        self._aggregator = aggregator
        self._connected = False

    def connect(self) -> None:
        self._connected = True

    def export_parquet(self, rows) -> Dict[str, float]:
        raise NotImplementedError("parquet export not implemented yet")
