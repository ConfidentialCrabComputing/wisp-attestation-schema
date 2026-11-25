import { describe, it, expect, vi } from "vitest";
import {
  makeQuoteVerifier,
  makeCollateralVerifier,
  isCollateralFetchError,
  COLLATERAL_TIMEOUT_MS,
  COLLATERAL_RETRY_DELAY_MS,
  type DcapQvl,
  type DcapQvlWithCollateral,
} from "../src/index.js";
import { collateral as fakeCollateral, crl, quoteParser } from "./helpers/collateral.js";

describe("makeQuoteVerifier", () => {
  const quote = Uint8Array.from([1, 2, 3]);
  const given = fakeCollateral();

  it("maps dcap-qvl's status/advisory_ids into a QuoteVerification", async () => {
    const qvl: DcapQvl = {
      verify: vi.fn(() => ({
        status: "UpToDate",
        advisory_ids: ["INTEL-SA-00001"],
      })),
    };
    const verify = makeQuoteVerifier(qvl, given, () => new Date("2026-06-02T00:00:00Z"));
    const result = await verify(quote);

    expect(result).toEqual({ status: "UpToDate", advisoryIds: ["INTEL-SA-00001"] });
    expect(qvl.verify).toHaveBeenCalledWith(quote, given, Date.parse("2026-06-02T00:00:00Z") / 1000);
  });

  it("defaults advisoryIds to an empty array", async () => {
    const qvl: DcapQvl = { verify: () => ({ status: "SWHardeningNeeded" }) };
    const result = await makeQuoteVerifier(qvl, given)(quote);
    expect(result).toEqual({ status: "SWHardeningNeeded", advisoryIds: [] });
  });

  it("propagates a thrown verdict (becomes bad_signature upstream)", async () => {
    const qvl: DcapQvl = {
      verify: () => {
        throw new Error("Signature is invalid for qe_identity");
      },
    };
    await expect(makeQuoteVerifier(qvl, given)(quote)).rejects.toThrow("qe_identity");
  });

  it("throws when dcap-qvl returns no status", async () => {
    const qvl: DcapQvl = { verify: () => ({}) };
    await expect(makeQuoteVerifier(qvl, given)(quote)).rejects.toThrow("no TCB status");
  });
});

describe("makeCollateralVerifier", () => {
  const quote = Uint8Array.from([9, 9, 9]);
  const PCCS = "https://pccs.example/tdx/certification/v4";

  it("fetches per-quote collateral, then verifies offline with it", async () => {
    const fetched = fakeCollateral();
    const getCollateral = vi.fn(async () => fetched);
    const verify = vi.fn(() => ({ status: "UpToDate", advisory_ids: [] }));
    const qvl: DcapQvlWithCollateral = { ...quoteParser, getCollateral, verify };

    const now = () => new Date("2026-06-02T00:00:00Z");
    const result = await makeCollateralVerifier(qvl, PCCS, now)(quote);

    expect(getCollateral).toHaveBeenCalledWith(PCCS, quote, { signal: expect.any(AbortSignal), timeoutMs: 0 });
    expect(verify).toHaveBeenCalledWith(quote, fetched, Date.parse("2026-06-02T00:00:00Z") / 1000);
    expect(result).toEqual({ status: "UpToDate", advisoryIds: [] });
  });

  it.each([
    ["TCB Info issueDate", { tcbInfo: "2026-06-02T00:05:00Z" }],
    ["QE Identity issueDate", { qeIdentity: "2026-06-02T00:05:00Z" }],
    ["PCK CRL thisUpdate", { pckCrl: "2026-06-02T00:05:00Z" }],
    ["root CA CRL thisUpdate", { rootCaCrl: "2026-06-02T00:05:00Z" }],
  ])("verifies at the %s when the device clock is behind it", async (_, dates) => {
    const verify = vi.fn(() => ({ status: "UpToDate" }));
    const qvl: DcapQvlWithCollateral = { ...quoteParser, getCollateral: async () => fakeCollateral(dates), verify };

    await makeCollateralVerifier(qvl, PCCS, () => new Date("2026-06-02T00:00:00Z"))(quote);

    expect(verify.mock.calls[0][2]).toBe(Date.parse("2026-06-02T00:05:00Z") / 1000);
  });

  it("keeps the device time when it is past every issue date", async () => {
    const verify = vi.fn(() => ({ status: "UpToDate" }));
    const qvl: DcapQvlWithCollateral = {
      ...quoteParser,
      getCollateral: async () => fakeCollateral({ tcbInfo: "2026-06-02T00:05:00Z" }),
      verify,
    };

    await makeCollateralVerifier(qvl, PCCS, () => new Date("2026-06-03T00:00:00Z"))(quote);

    expect(verify.mock.calls[0][2]).toBe(Date.parse("2026-06-03T00:00:00Z") / 1000);
  });

  it("reads a CRL handed over as hex text", async () => {
    const verify = vi.fn(() => ({ status: "UpToDate" }));
    const hex = crl("2026-06-02T00:05:00Z")
      .map((byte) => byte.toString(16).padStart(2, "0"))
      .join("");
    const qvl: DcapQvlWithCollateral = { ...quoteParser, getCollateral: async () => ({ ...fakeCollateral(), root_ca_crl: hex }), verify };

    await makeCollateralVerifier(qvl, PCCS, () => new Date("2026-06-02T00:00:00Z"))(quote);

    expect(verify.mock.calls[0][2]).toBe(Date.parse("2026-06-02T00:05:00Z") / 1000);
  });

  it.each([
    ["a TCB Info without issueDate", { tcb_info: JSON.stringify({ nextUpdate: "2026-07-01T00:00:00Z" }) }],
    ["a QE Identity with an unreadable issueDate", { qe_identity: JSON.stringify({ issueDate: "soon" }) }],
    ["a QE Identity that is not JSON", { qe_identity: "{" }],
    ["a PCK CRL that is not DER", { pck_crl: [1, 2, 3] }],
    ["a root CA CRL that is not hex", { root_ca_crl: "zz" }],
  ])("refuses %s, untagged and without falling back to the device clock", async (_, broken) => {
    const verify = vi.fn(() => ({ status: "UpToDate" }));
    const qvl: DcapQvlWithCollateral = { ...quoteParser, getCollateral: async () => ({ ...fakeCollateral(), ...broken }), verify };

    const rejection = makeCollateralVerifier(qvl, PCCS)(quote);

    await expect(rejection).rejects.toThrow();
    await expect(rejection).rejects.not.toSatisfy(isCollateralFetchError);
    expect(verify).not.toHaveBeenCalled();
  });

  it("wraps a collateral-fetch failure in a CollateralFetchError naming the host", async () => {
    const qvl: DcapQvlWithCollateral = {
      ...quoteParser,
      getCollateral: async () => {
        throw new Error("pccs 503");
      },
      verify: () => ({ status: "UpToDate" }),
    };

    const rejection = makeCollateralVerifier(qvl, PCCS)(quote);
    await expect(rejection).rejects.toSatisfy(isCollateralFetchError);
    await expect(rejection).rejects.toMatchObject({ host: "pccs.example" });
    await expect(rejection).rejects.toThrow("pccs 503");
  });

  it("retries a rejecting collateral fetch once, then verifies normally", async () => {
    vi.useFakeTimers();
    try {
      const getCollateral = vi
        .fn<DcapQvlWithCollateral["getCollateral"]>()
        .mockRejectedValueOnce(new Error("connection reset"))
        .mockResolvedValueOnce(fakeCollateral());
      const qvl: DcapQvlWithCollateral = {
        ...quoteParser,
        getCollateral,
        verify: () => ({ status: "UpToDate", advisory_ids: [] }),
      };

      const settled = makeCollateralVerifier(qvl, PCCS)(quote);
      // Let the first attempt reject, putting the pause on the clock.
      await vi.advanceTimersByTimeAsync(0);
      // A host that just refused does not take the second request in the same
      // instant as the first.
      expect(getCollateral).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(2 * COLLATERAL_RETRY_DELAY_MS);

      expect(await settled).toEqual({ status: "UpToDate", advisoryIds: [] });
      expect(getCollateral).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("draws the retry delay from a jitter window, not a fixed beat", async () => {
    // Clients failing off one PCCS event wait different amounts, so the second
    // wave arrives spread out rather than as another synchronized burst.
    const retryFiresAt = async (draw: number, delay: number): Promise<void> => {
      vi.useFakeTimers();
      const random = vi.spyOn(Math, "random").mockReturnValue(draw);
      try {
        const getCollateral = vi
          .fn<DcapQvlWithCollateral["getCollateral"]>()
          .mockRejectedValueOnce(new Error("connection reset"))
          .mockResolvedValueOnce(fakeCollateral());
        const qvl: DcapQvlWithCollateral = {
          ...quoteParser,
          getCollateral,
          verify: () => ({ status: "UpToDate", advisory_ids: [] }),
        };

        const settled = makeCollateralVerifier(qvl, PCCS)(quote);
        await vi.advanceTimersByTimeAsync(0);
        await vi.advanceTimersByTimeAsync(delay - 1);
        expect(getCollateral).toHaveBeenCalledTimes(1);
        await vi.advanceTimersByTimeAsync(1);
        expect(getCollateral).toHaveBeenCalledTimes(2);
        await settled;
      } finally {
        random.mockRestore();
        vi.useRealTimers();
      }
    };

    await retryFiresAt(0, COLLATERAL_RETRY_DELAY_MS);
    await retryFiresAt(0.5, COLLATERAL_RETRY_DELAY_MS * 1.5);
  });

  it("gives up after one retry, reporting the last cause", async () => {
    vi.useFakeTimers();
    try {
      const getCollateral = vi
        .fn<DcapQvlWithCollateral["getCollateral"]>()
        .mockRejectedValueOnce(new Error("connection reset"))
        .mockRejectedValueOnce(new Error("pccs 503"));
      const qvl: DcapQvlWithCollateral = {
        ...quoteParser,
        getCollateral,
        verify: () => ({ status: "UpToDate" }),
      };

      const settled = makeCollateralVerifier(qvl, PCCS)(quote).then(
        () => null,
        (err: unknown) => err,
      );
      await vi.advanceTimersByTimeAsync(2 * COLLATERAL_RETRY_DELAY_MS);

      expect(String(await settled)).toContain("pccs 503");
      expect(getCollateral).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("fails at the budget when it runs out during the retry pause", async () => {
    vi.useFakeTimers();
    try {
      const getCollateral = vi
        .fn<DcapQvlWithCollateral["getCollateral"]>()
        .mockImplementation(
          () =>
            new Promise<never>((_, reject) => {
              setTimeout(
                () => reject(new Error("connection reset")),
                COLLATERAL_TIMEOUT_MS - 1,
              );
            }),
        );
      const qvl: DcapQvlWithCollateral = {
        ...quoteParser,
        getCollateral,
        verify: () => ({ status: "UpToDate" }),
      };

      const settled = makeCollateralVerifier(qvl, PCCS)(quote).then(
        () => null,
        (err: unknown) => err,
      );
      await vi.advanceTimersByTimeAsync(COLLATERAL_TIMEOUT_MS + 2 * COLLATERAL_RETRY_DELAY_MS);
      const err = await settled;

      expect(isCollateralFetchError(err)).toBe(true);
      expect(String(err)).toContain(`${COLLATERAL_TIMEOUT_MS}ms`);
      // Waiting spends the same budget the fetch does: a pause that outlives it
      // buys no second attempt.
      expect(getCollateral).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it("fails at the shared budget when the fetch never settles, and does not retry", async () => {
    vi.useFakeTimers();
    try {
      const getCollateral = vi
        .fn<DcapQvlWithCollateral["getCollateral"]>()
        .mockImplementation(() => new Promise<never>(() => {}));
      const qvl: DcapQvlWithCollateral = {
        ...quoteParser,
        getCollateral,
        verify: () => ({ status: "UpToDate" }),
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
      expect(getCollateral).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it("names a cause when the fetch rejects with a value rather than an Error", async () => {
    // A rejection that is not an Error has no `err.message` — the shape that
    // produced `bad_signature: undefined` in the field.
    const getCollateral = vi
      .fn<DcapQvlWithCollateral["getCollateral"]>()
      .mockRejectedValue({ code: 503, detail: "pccs down" });
    const qvl: DcapQvlWithCollateral = {
      ...quoteParser,
      getCollateral,
      verify: () => ({ status: "UpToDate" }),
    };

    const err = await makeCollateralVerifier(qvl, PCCS)(quote).then(
      () => null,
      (e: unknown) => e,
    );

    expect(String(err)).toContain("503");
    expect(String(err)).not.toContain("undefined");
  });

  it("aborts the request in flight when the budget runs out", async () => {
    vi.useFakeTimers();
    try {
      const getCollateral = vi.fn<DcapQvlWithCollateral["getCollateral"]>(() => new Promise<never>(() => {}));
      const qvl: DcapQvlWithCollateral = { ...quoteParser, getCollateral, verify: () => ({ status: "UpToDate" }) };

      const settled = makeCollateralVerifier(qvl, PCCS)(quote).catch((err: unknown) => err);
      await vi.advanceTimersByTimeAsync(COLLATERAL_TIMEOUT_MS);
      const err = await settled;

      const { signal } = getCollateral.mock.calls[0][2];
      expect(signal?.aborted).toBe(true);
      expect(signal?.reason).toBe(err);
      expect(isCollateralFetchError(err)).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });

  it("leaves a throw from the quote check itself untagged", async () => {
    const qvl: DcapQvlWithCollateral = {
      ...quoteParser,
      getCollateral: async () => fakeCollateral(),
      verify: () => {
        throw new Error("signature invalid");
      },
    };

    const rejection = makeCollateralVerifier(qvl, PCCS)(quote);
    await expect(rejection).rejects.toThrow("signature invalid");
    await expect(rejection).rejects.not.toSatisfy(isCollateralFetchError);
  });
});
