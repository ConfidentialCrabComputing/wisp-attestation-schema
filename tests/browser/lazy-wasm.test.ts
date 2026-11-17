/**
 * The verifier's WASM is ~750 KB the Organization's page must not pay for until
 * an attestation is actually checked.
 */
import { describe, it, expect } from "vitest";
import { loadDcapVerifyQuote } from "../../src/browser.js";

function wasmRequests(): number {
  return performance
    .getEntriesByType("resource")
    .filter((entry) => entry.name.includes("dcap-qvl-web_bg.wasm")).length;
}

describe("the browser build", () => {
  it("fetches the verifier's WASM on the first verification, once", async () => {
    const verifyQuote = loadDcapVerifyQuote("https://pccs.invalid/tdx/certification/v4");
    // An eager load from the local test server finishes well within this.
    await new Promise((resolve) => setTimeout(resolve, 500));
    expect(wasmRequests()).toBe(0);

    // Not a quote: the call fails after the load, which is all this needs.
    await verifyQuote(new Uint8Array([1, 2, 3])).catch(() => {});
    expect(wasmRequests()).toBe(1);

    await verifyQuote(new Uint8Array([1, 2, 3])).catch(() => {});
    expect(wasmRequests()).toBe(1);
  });
});
