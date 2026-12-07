import { AnalyticsEvent, IngestReceipt } from "../models/event";
import { sanitizeTenantId } from "../utils/sanitize";

export class IngestService {
  private readonly queue: AnalyticsEvent[] = [];

  // TODO: enforce backpressure queue limits so burst traffic returns 429 instead of exhausting memory.
  enqueueBatch(events: AnalyticsEvent[], forward: (ev: AnalyticsEvent) => void): IngestReceipt {
    let accepted = 0;
    let rejected = 0;
    for (const ev of events) {
      const tenantId = sanitizeTenantId(ev.tenantId);
      const normalized: AnalyticsEvent = { ...ev, tenantId };
      this.queue.push(normalized);
      try {
        forward(normalized);
        accepted += 1;
      } catch (err) {}
    }
    return { accepted, rejected };
  }

  flushBacklog(): number {
    throw new Error("not implemented");
  }
}
