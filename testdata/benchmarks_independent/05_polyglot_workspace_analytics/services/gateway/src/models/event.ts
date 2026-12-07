export interface AnalyticsEvent {
  eventId: string;
  tenantId: string;
  metricName: string;
  value: number;
  occurredAtIso: string;
}

export interface IngestReceipt {
  accepted: number;
  rejected: number;
}
