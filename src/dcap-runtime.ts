/**
 * Wiring of `@phala/dcap-qvl` into a {@link QuoteVerifyFn} (PRD §B3 — "the
 * attestor holds the verifier"), for both builds. The package is pure
 * JavaScript: Node uses `crypto.X509Certificate`, and a bundler maps `crypto`
 * to nothing so the browser uses `elliptic` and `asn1.js`. It is imported on the
 * first quote, so neither boot nor the Organization's page pays for it.
 */

import { lazyDcapVerifyQuote, type DcapQvlWithCollateral } from "./dcap.js";

/** A {@link QuoteVerifyFn} backed by `@phala/dcap-qvl`, loaded on the first quote. */
export const loadDcapVerifyQuote = lazyDcapVerifyQuote(async () => {
  const mod: { default?: DcapQvlWithCollateral } & DcapQvlWithCollateral = await import("@phala/dcap-qvl");
  return mod.default ?? mod;
});
