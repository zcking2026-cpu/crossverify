import socket
from typing import Dict, Optional

from services.analytics.etl.aggregator import BatchAggregator


class ParquetExporter:
    def __init__(self, aggregator: BatchAggregator, host: str = "127.0.0.1", port: int = 9000) -> None:
        self._aggregator = aggregator
        self._host = host
        self._port = port
        self._conn: Optional[socket.socket] = None

    def connect(self) -> socket.socket:
        self._conn = socket.create_connection((self._host, self._port), timeout=5.0)
        return self._conn

    def export_parquet(self, rows) -> Dict[str, float]:
        raise NotImplementedError("parquet export not implemented yet")
