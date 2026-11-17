/**
 * Node wiring of the dcap-qvl WASM verifier into a {@link QuoteVerifyFn}
 * (PRD §B3 — "the attestor holds the verifier"): reads the bundled `.wasm` and
 * calls `initSync`, the Node-correct path vs. the web build's default URL fetch
 * (see `dcap-runtime.browser.ts`). The module is initialised lazily on the first
 * quote so boot never pays for it in direct-LLM mode.
 */

import { createRequire } from "node:module";
import { readFile } from "node:fs/promises";
import { lazyDcapVerifyQuote, type DcapQvlWithCollateral } from "./dcap.js";

/** A {@link QuoteVerifyFn} backed by dcap-qvl, loaded on the first quote. */
export const loadDcapVerifyQuote = lazyDcapVerifyQuote(async () => {
  const require = createRequire(import.meta.url);
  const wasmBytes = await readFile(require.resolve("dcap-qvl/dcap-qvl-web_bg.wasm"));
  const mod = await import("dcap-qvl");
  mod.initSync({ module: wasmBytes });
  // The WASM `.d.ts` types every export as `any`; assert our minimal, checked
  // surface ({@link DcapQvlWithCollateral}) over it.
  return mod as unknown as DcapQvlWithCollateral;
});
