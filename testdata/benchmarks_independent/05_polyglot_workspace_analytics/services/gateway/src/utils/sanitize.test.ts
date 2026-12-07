import { sanitizeTenantId, clampBatchSize } from "./sanitize";

describe("sanitize utilities", () => {
  it("normalizes valid tenant ids", () => {
    expect(sanitizeTenantId(" Acme_01 ")).toBe("acme_01");
  });

  it("clamps batch sizes", () => {
    expect(clampBatchSize(0, 100)).toBe(1);
    expect(clampBatchSize(500, 100)).toBe(100);
  });
});
