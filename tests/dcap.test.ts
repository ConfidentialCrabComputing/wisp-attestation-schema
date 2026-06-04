import { describe, it, expect, vi } from "vitest";
import {
  makeQuoteVerifier,
  makeCollateralVerifier,
  type DcapQvl,
  type DcapQvlWithCollateral,
} from "../src/index.js";

describe("makeQuoteVerifier", () => {
  const quote = Uint8Array.from([1, 2, 3]);

  it("maps dcap-qvl's status/advisory_ids into a QuoteVerification", async () => {
    const qvl: DcapQvl = {
      js_verify: vi.fn(() => ({
        status: "UpToDate",
        advisory_ids: ["INTEL-SA-00001"],
      })),
    };
    const verify = makeQuoteVerifier(qvl, { col: true }, () => new Date("2026-06-02T00:00:00Z"));
    const result = await verify(quote);

    expect(result).toEqual({ status: "UpToDate", advisoryIds: ["INTEL-SA-00001"] });
    expect(qvl.js_verify).toHaveBeenCalledWith(
      quote,
      { col: true },
      BigInt(Math.floor(new Date("2026-06-02T00:00:00Z").getTime() / 1000)),
    );
  });

  it("defaults advisoryIds to an empty array", async () => {
    const qvl: DcapQvl = { js_verify: () => ({ status: "SWHardeningNeeded" }) };
    const result = await makeQuoteVerifier(qvl, null)(quote);
    expect(result).toEqual({ status: "SWHardeningNeeded", advisoryIds: [] });
  });

  it("propagates a thrown signature error (becomes bad_signature upstream)", async () => {
    const qvl: DcapQvl = {
      js_verify: () => {
        throw new Error("signature invalid");
      },
    };
    await expect(makeQuoteVerifier(qvl, null)(quote)).rejects.toThrow("signature invalid");
  });

  it("throws when dcap-qvl returns no status", async () => {
    const qvl: DcapQvl = { js_verify: () => ({}) };
    await expect(makeQuoteVerifier(qvl, null)(quote)).rejects.toThrow("no TCB status");
  });
});

describe("makeCollateralVerifier", () => {
  const quote = Uint8Array.from([9, 9, 9]);
  const PCCS = "https://pccs.example/tdx/certification/v4";

  it("fetches per-quote collateral, then verifies offline with it", async () => {
    const js_get_collateral = vi.fn(async () => ({ fmspc: "00906ed50000" }));
    const js_verify = vi.fn(() => ({ status: "UpToDate", advisory_ids: [] }));
    const qvl: DcapQvlWithCollateral = { js_get_collateral, js_verify };

    const now = () => new Date("2026-06-02T00:00:00Z");
    const result = await makeCollateralVerifier(qvl, PCCS, now)(quote);

    expect(js_get_collateral).toHaveBeenCalledWith(PCCS, quote);
    // js_verify requires the collateral as a JSON string, not the object
    // js_get_collateral returns — the verifier serializes it at the boundary.
    expect(js_verify).toHaveBeenCalledWith(
      quote,
      JSON.stringify({ fmspc: "00906ed50000" }),
      BigInt(Math.floor(new Date("2026-06-02T00:00:00Z").getTime() / 1000)),
    );
    expect(result).toEqual({ status: "UpToDate", advisoryIds: [] });
  });

  it("propagates a collateral-fetch failure", async () => {
    const qvl: DcapQvlWithCollateral = {
      js_get_collateral: async () => {
        throw new Error("pccs 503");
      },
      js_verify: () => ({ status: "UpToDate" }),
    };
    await expect(
      makeCollateralVerifier(qvl, PCCS)(quote),
    ).rejects.toThrow("pccs 503");
  });
});
