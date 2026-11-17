/**
 * Browser wiring of the dcap-qvl WASM verifier: the twin of `dcap-runtime.ts`
 * without `node:*`. The glue and its ~750 KB `.wasm` are fetched on the first
 * quote, never with the page that imports this.
 */

import { lazyDcapVerifyQuote, type DcapQvlWithCollateral } from "./dcap.js";

/** A {@link QuoteVerifyFn} backed by dcap-qvl, loaded on the first quote. */
export const loadDcapVerifyQuote = lazyDcapVerifyQuote(async () => {
  const mod = await import("dcap-qvl");
  // The default init fetches `dcap-qvl-web_bg.wasm` relative to the glue's own
  // URL, which bundlers rewrite to the emitted asset.
  await mod.default();
  return mod as unknown as DcapQvlWithCollateral;
});
