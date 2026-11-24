import { describe, it, expect, vi } from "vitest";
import { lazyDcapVerifyQuote } from "../src/dcap.js";
import { isVerifierLoadError, VerifierLoadError } from "../src/index.js";

describe("lazyDcapVerifyQuote", () => {
  it("tags a load failure and retries the load on the next quote", async () => {
    const init = vi.fn(async () => {
      throw new Error("Failed to fetch dynamically imported module");
    });
    const verify = lazyDcapVerifyQuote(init)("https://pccs.example");
    const first = await verify(new Uint8Array()).catch((e: unknown) => e);
    expect(isVerifierLoadError(first)).toBe(true);
    expect(first).toBeInstanceOf(VerifierLoadError);
    expect((first as Error).message).toBe("dcap-qvl failed to load: Failed to fetch dynamically imported module");

    await verify(new Uint8Array()).catch(() => {});
    expect(init).toHaveBeenCalledTimes(2);
  });
});
