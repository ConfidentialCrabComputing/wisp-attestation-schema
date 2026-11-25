import { describe, it, expect } from "vitest";
import { loadDcapVerifyQuote } from "../../src/browser.js";

function verifierRequests(): number {
  return performance
    .getEntriesByType("resource")
    .filter((entry) => entry.name.includes("@phala_dcap-qvl") || entry.name.includes("@phala/dcap-qvl")).length;
}

describe("the browser build", () => {
  it("loads the verifier on the first verification, once", async () => {
    const verifyQuote = loadDcapVerifyQuote("https://pccs.invalid/tdx/certification/v4");
    await new Promise((resolve) => setTimeout(resolve, 500));
    expect(verifierRequests()).toBe(0);

    await verifyQuote(new Uint8Array([1, 2, 3])).catch(() => {});
    expect(verifierRequests()).toBe(1);

    await verifyQuote(new Uint8Array([1, 2, 3])).catch(() => {});
    expect(verifierRequests()).toBe(1);
  });
});
