import { describe, it, expect, vi } from "vitest";
import {
  makeQuoteVerifier,
  makeCollateralVerifier,
  isCollateralFetchError,
  COLLATERAL_TIMEOUT_MS,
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

  it("wraps a collateral-fetch failure in a CollateralFetchError naming the host", async () => {
    const qvl: DcapQvlWithCollateral = {
      js_get_collateral: async () => {
        throw new Error("pccs 503");
      },
      js_verify: () => ({ status: "UpToDate" }),
    };

    const rejection = makeCollateralVerifier(qvl, PCCS)(quote);
    await expect(rejection).rejects.toSatisfy(isCollateralFetchError);
    await expect(rejection).rejects.toMatchObject({ host: "pccs.example" });
    await expect(rejection).rejects.toThrow("pccs 503");
  });

  it("retries a rejecting collateral fetch once, then verifies normally", async () => {
    const js_get_collateral = vi
      .fn<DcapQvlWithCollateral["js_get_collateral"]>()
      .mockRejectedValueOnce(new Error("connection reset"))
      .mockResolvedValueOnce({ fmspc: "00906ed50000" });
    const qvl: DcapQvlWithCollateral = {
      js_get_collateral,
      js_verify: () => ({ status: "UpToDate", advisory_ids: [] }),
    };

    const result = await makeCollateralVerifier(qvl, PCCS)(quote);

    expect(result).toEqual({ status: "UpToDate", advisoryIds: [] });
    expect(js_get_collateral).toHaveBeenCalledTimes(2);
  });

  it("gives up after one retry, reporting the last cause", async () => {
    const js_get_collateral = vi
      .fn<DcapQvlWithCollateral["js_get_collateral"]>()
      .mockRejectedValueOnce(new Error("connection reset"))
      .mockRejectedValueOnce(new Error("pccs 503"));
    const qvl: DcapQvlWithCollateral = {
      js_get_collateral,
      js_verify: () => ({ status: "UpToDate" }),
    };

    await expect(makeCollateralVerifier(qvl, PCCS)(quote)).rejects.toThrow("pccs 503");
    expect(js_get_collateral).toHaveBeenCalledTimes(2);
  });

  it("fails at the shared budget when the fetch never settles, and does not retry", async () => {
    vi.useFakeTimers();
    try {
      const js_get_collateral = vi
        .fn<DcapQvlWithCollateral["js_get_collateral"]>()
        .mockImplementation(() => new Promise<never>(() => {}));
      const qvl: DcapQvlWithCollateral = {
        js_get_collateral,
        js_verify: () => ({ status: "UpToDate" }),
      };

      const settled = makeCollateralVerifier(qvl, PCCS)(quote).then(
        () => null,
        (err: unknown) => err,
      );
      await vi.advanceTimersByTimeAsync(COLLATERAL_TIMEOUT_MS);
      const err = await settled;

      expect(isCollateralFetchError(err)).toBe(true);
      expect(String(err)).toContain(`${COLLATERAL_TIMEOUT_MS}ms`);
      // The budget covers the first attempt and the retry together, so a stall
      // spends it whole — there is nothing left to retry with.
      expect(js_get_collateral).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it("names a cause when the fetch rejects with a JsValue rather than an Error", async () => {
    // wasm-bindgen rejects with a JsValue, so `err.message` is undefined — the
    // shape that produced `bad_signature: undefined` in the field.
    const js_get_collateral = vi
      .fn<DcapQvlWithCollateral["js_get_collateral"]>()
      .mockRejectedValue({ code: 503, detail: "pccs down" });
    const qvl: DcapQvlWithCollateral = {
      js_get_collateral,
      js_verify: () => ({ status: "UpToDate" }),
    };

    const err = await makeCollateralVerifier(qvl, PCCS)(quote).then(
      () => null,
      (e: unknown) => e,
    );

    expect(String(err)).toContain("503");
    expect(String(err)).not.toContain("undefined");
  });

  it("tags a collateral that will not serialize, rather than letting it read as a bad signature", async () => {
    // serde_wasm_bindgen hands back a BigInt for a u64 field, and JSON.stringify
    // throws on one — collateral handling, not cryptography.
    const js_verify = vi.fn(() => ({ status: "UpToDate" }));
    const qvl: DcapQvlWithCollateral = {
      js_get_collateral: async () => ({ fmspc: "00906ed50000", tcb_evaluation: 17n }),
      js_verify,
    };

    const rejection = makeCollateralVerifier(qvl, PCCS)(quote);
    await expect(rejection).rejects.toSatisfy(isCollateralFetchError);
    await expect(rejection).rejects.toMatchObject({ host: "pccs.example" });
    expect(js_verify).not.toHaveBeenCalled();
  });

  it("tags a collateral JSON.stringify answers `undefined` for", async () => {
    const qvl: DcapQvlWithCollateral = {
      js_get_collateral: async () => undefined,
      js_verify: () => ({ status: "UpToDate" }),
    };

    const rejection = makeCollateralVerifier(qvl, PCCS)(quote);
    await expect(rejection).rejects.toSatisfy(isCollateralFetchError);
    await expect(rejection).rejects.toThrow("not JSON-serializable");
  });

  it("does not retry the fetch when only the serialization fails", async () => {
    const js_get_collateral = vi
      .fn<DcapQvlWithCollateral["js_get_collateral"]>()
      .mockResolvedValue({ tcb_evaluation: 17n });
    const qvl: DcapQvlWithCollateral = {
      js_get_collateral,
      js_verify: () => ({ status: "UpToDate" }),
    };

    await expect(makeCollateralVerifier(qvl, PCCS)(quote)).rejects.toSatisfy(
      isCollateralFetchError,
    );
    expect(js_get_collateral).toHaveBeenCalledTimes(1);
  });

  it("passes a collateral that is already a JSON string through untouched", async () => {
    const collateralJson = JSON.stringify({ fmspc: "00906ed50000" });
    const js_verify = vi.fn(() => ({ status: "UpToDate", advisory_ids: [] }));
    const qvl: DcapQvlWithCollateral = {
      js_get_collateral: async () => collateralJson,
      js_verify,
    };

    const now = () => new Date("2026-06-02T00:00:00Z");
    await makeCollateralVerifier(qvl, PCCS, now)(quote);

    expect(js_verify).toHaveBeenCalledWith(
      quote,
      collateralJson,
      BigInt(Math.floor(new Date("2026-06-02T00:00:00Z").getTime() / 1000)),
    );
  });

  it("leaves a throw from the quote check itself untagged", async () => {
    const qvl: DcapQvlWithCollateral = {
      js_get_collateral: async () => ({ fmspc: "00906ed50000" }),
      js_verify: () => {
        throw new Error("signature invalid");
      },
    };

    const rejection = makeCollateralVerifier(qvl, PCCS)(quote);
    await expect(rejection).rejects.toThrow("signature invalid");
    await expect(rejection).rejects.not.toSatisfy(isCollateralFetchError);
  });
});
