import { formatTaskKey, normalizeSlug } from "./ids";

export function testIds(): boolean {
  return normalizeSlug(" Billing API ") === "billing-api" && formatTaskKey("OPS", 42) === "ops-42";
}
