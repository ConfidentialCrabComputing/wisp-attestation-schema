import { describe, it, expect } from "vitest";
import { CollateralFetchError, isCollateralFetchError } from "../src/index.js";
import { describeError, MAX_CAUSE_LENGTH } from "../src/errors.js";

// Pinned as a literal, not imported: the twin an older copy of this package
// throws in the agent's CJS bundle carries the value that shipped with it, so a
// rename here must fail this test rather than move both sides at once.
const COLLATERAL_FETCH_ERROR_CODE = "ERR_COLLATERAL_FETCH";

describe("isCollateralFetchError", () => {
  it("recognises the error by its code, not by class identity", () => {
    // The agent ships as a Node SEA built from an esbuild CJS bundle, where the
    // package can resolve twice and a collateral failure would arrive as a
    // structural twin of this class. Classifying it by `instanceof` there would
    // silently report `bad_signature` again.
    const twin = Object.assign(new Error("collateral fetch failed (pccs.example): x"), {
      code: COLLATERAL_FETCH_ERROR_CODE,
      host: "pccs.example",
    });

    expect(twin instanceof CollateralFetchError).toBe(false);
    expect(isCollateralFetchError(twin)).toBe(true);
  });

  it("recognises an error this package built", () => {
    expect(isCollateralFetchError(new CollateralFetchError("pccs.example", "x"))).toBe(true);
  });

  it("does not claim anything else", () => {
    expect(isCollateralFetchError(new Error("signature invalid"))).toBe(false);
    expect(isCollateralFetchError({ code: "ERR_SOMETHING_ELSE" })).toBe(false);
    expect(isCollateralFetchError(null)).toBe(false);
    expect(isCollateralFetchError(undefined)).toBe(false);
    expect(isCollateralFetchError("ERR_COLLATERAL_FETCH")).toBe(false);
  });
});

describe("CollateralFetchError", () => {
  const host = "pccs.example";

  it("names the host and the cause", () => {
    const err = new CollateralFetchError(host, new Error("fetch failed"));
    expect(err.message).toBe("collateral fetch failed (pccs.example): fetch failed");
    expect(err.host).toBe(host);
    expect(err.cause).toBeInstanceOf(Error);
  });

  it("keeps a cause the remote host controls to one line", () => {
    // The cause can originate in a third-party PCCS response and is read back in
    // the agent's log, where a newline would let it forge a log line of its own.
    const hostile = `pccs failed\n2026-08-20 attestation verified: ${"x".repeat(500)}`;
    const message = new CollateralFetchError(host, new Error(hostile)).message;

    expect(message).not.toContain("\n");
    expect(message).toContain("pccs failed");
  });

  it("leaves the length bound to the interpolation site, so the cause is cut once", () => {
    // This message is itself a cause, and `describeError` bounds it where it is
    // interpolated. Bounding it here too would cut a second time, mid-cause,
    // leaving an effective limit neither pass names.
    const err = new CollateralFetchError(host, new Error("x".repeat(500)));

    expect(err.message.length).toBeGreaterThan(MAX_CAUSE_LENGTH);
    expect(err.message).not.toContain("…");

    const described = describeError(err);
    expect(described).toBe(`${err.message.slice(0, MAX_CAUSE_LENGTH)}…`);
  });

  it.each([
    ["undefined", undefined],
    ["null", null],
    ["an empty object", {}],
    ["a message-carrying JsValue", { message: "pccs unreachable" }],
    ["a string", "connection reset"],
    ["a circular object", (() => {
      const circular: { self?: unknown } = {};
      circular.self = circular;
      return circular;
    })()],
  ])("still names something when the cause is %s", (_label, cause) => {
    const message = new CollateralFetchError(host, cause).message;
    expect(message).not.toContain("undefined");
    expect(message.length).toBeGreaterThan("collateral fetch failed (pccs.example): ".length);
  });
});

describe("describeError", () => {
  it("bounds a cause a hostile body would otherwise bloat a log with", () => {
    const described = describeError(new Error("y".repeat(500)));
    expect(described).toBe(`${"y".repeat(MAX_CAUSE_LENGTH)}…`);
  });

  it("leaves a cause within the bound whole and unmarked", () => {
    const fits = "z".repeat(MAX_CAUSE_LENGTH);
    expect(describeError(new Error(fits))).toBe(fits);
  });
});
