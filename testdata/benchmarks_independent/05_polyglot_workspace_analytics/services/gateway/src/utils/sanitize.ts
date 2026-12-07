export function sanitizeTenantId(raw: string): string {
  const cleaned = raw.trim().toLowerCase();
  if (!cleaned || !/^[a-z0-9_-]+$/.test(cleaned)) {
    throw new Error("invalid tenant identifier");
  }
  return cleaned;
}

export function clampBatchSize(requested: number, maxAllowed: number): number {
  if (requested < 1) {
    return 1;
  }
  if (requested > maxAllowed) {
    return maxAllowed;
  }
  return requested;
}
