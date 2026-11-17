/**
 * The real dcap-qvl verifier against a real TDX quote and the PCCS responses
 * recorded for it (`fixtures/recorded-quote.json`). Runs in both the Node and
 * the browser project, each against its own build of the package.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { loadDcapVerifyQuote } from "../src/index.js";
import recorded from "./fixtures/recorded-quote.json";

const quote = Uint8Array.from(
  recorded.quoteHex.match(/../g)!.map((byte) => parseInt(byte, 16)),
);
const tcbInfo = JSON.parse(
  recorded.responses.find((r) => r.url.includes("/tcb?"))!.body,
).tcbInfo as { issueDate: string; nextUpdate: string };

const realFetch = globalThis.fetch;

/** Serve the recorded PCCS responses; anything else goes to the real fetch. */
function replayPccs() {
  return vi
    .spyOn(globalThis, "fetch")
    .mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input);
      const hit = recorded.responses.find((r) => r.url === url);
      if (!hit) return realFetch(input, init);
      const response = new Response(hit.body, { status: hit.status, headers: hit.headers });
      // dcap-qvl parses `response.url`, which a constructed Response leaves empty.
      Object.defineProperty(response, "url", { value: hit.url });
      return response;
    });
}

function at(iso: string, offsetSeconds = 0) {
  vi.setSystemTime(new Date(Date.parse(iso) + offsetSeconds * 1000));
}

describe("the recorded quote", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    replayPccs();
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("verifies against its recorded collateral", async () => {
    at(tcbInfo.issueDate, 24 * 3600);
    const verification = await loadDcapVerifyQuote(recorded.pccsUrl)(quote);
    expect(verification.status).toBe("UpToDate");
  });

  it("still verifies at the TCB Info's signed nextUpdate", async () => {
    at(tcbInfo.nextUpdate);
    const verification = await loadDcapVerifyQuote(recorded.pccsUrl)(quote);
    expect(verification.status).toBe("UpToDate");
  });

  it("refuses a TCB Info one second past its signed nextUpdate", async () => {
    at(tcbInfo.nextUpdate, 1);
    await expect(loadDcapVerifyQuote(recorded.pccsUrl)(quote)).rejects.toThrow(
      /tcb ?info.*expired/i,
    );
  });
});
