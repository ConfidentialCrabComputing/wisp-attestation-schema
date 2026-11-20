import { describe, it, expect, vi } from "vitest";

const readFile = vi.fn(async () => {
  throw new Error("EMFILE: too many open files");
});
vi.mock("node:fs/promises", () => ({ readFile }));

const { loadDcapVerifyQuote } = await import("../src/dcap-runtime.js");
const { isVerifierLoadError, VerifierLoadError } = await import("../src/index.js");

describe("loadDcapVerifyQuote", () => {
  it("tags a load failure and retries the load on the next quote", async () => {
    const verify = loadDcapVerifyQuote("https://pccs.example");
    const first = await verify(new Uint8Array()).catch((e: unknown) => e);
    expect(isVerifierLoadError(first)).toBe(true);
    expect(first).toBeInstanceOf(VerifierLoadError);
    expect((first as Error).message).toBe("dcap-qvl failed to load: EMFILE: too many open files");

    await verify(new Uint8Array()).catch(() => {});
    expect(readFile).toHaveBeenCalledTimes(2);
  });
});
