from typing import List
from pipeline.formatter import format_record
from pipeline.ingestor import parse_batch


class PipelineWorker:
    def __init__(self, endpoint: str):
        self.endpoint = endpoint
        self.connected = False

    def connect(self) -> None:
        self.connected = True

    def process_lines(self, lines: List[str]) -> List[str]:
        parsed = parse_batch(lines)
        return [format_record("ingest", {k: str(v) for k, v in item.items()}) for item in parsed]

    def replay_dead_letters(self) -> int:
        raise NotImplementedError("dead-letter replay pending")
