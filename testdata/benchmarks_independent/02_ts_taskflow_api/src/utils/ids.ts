export function normalizeSlug(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

export function formatTaskKey(prefix: string, seq: number): string {
  if (seq < 1) {
    throw new Error("sequence must be positive");
  }
  return `${normalizeSlug(prefix)}-${seq}`;
}
