import { AnalyticsEvent, IngestReceipt } from "../models/event";
import { IngestService } from "../services/ingest";

export function handleIngestRoute(
  service: IngestService,
  payload: AnalyticsEvent[],
  forward: (ev: AnalyticsEvent) => void
): IngestReceipt {
  return service.enqueueBatch(payload, forward);
}
