/**
 * Production wiring of the verifier's injected {@link QuoteVerifyFn} on top of
 * `dcap-qvl` (Phala's offline Intel DCAP verifier; PRD Decision E).
 *
 * `dcap-qvl`'s `js_verify(quote, collateral, now)` performs the Intel signature
 * check and returns the TCB status offline — but it needs *collateral* (the
 * Intel PCS certificate chain / TCB info) which is fetched over the network via
 * `js_get_collateral`. That network fetch is the caller's job (the attestor,
 * §B3): keeping it out of here leaves both this adapter and the verifier free of
 * I/O and unit-testable.
 *
 * `js_verify` throws when the quote's signature is invalid — which is exactly
 * the contract {@link QuoteVerifyFn} requires (throw ⇒ `bad_signature`).
 */

import type { QuoteVerifyFn, QuoteVerification } from "./verifier.js";

/** Minimal surface of the `dcap-qvl` WASM module we depend on. */
export interface DcapQvl {
  js_verify(rawQuote: Uint8Array, collateral: unknown, now: bigint): unknown;
}

/** `DcapQvl` plus the async collateral fetch (`js_get_collateral`). */
export interface DcapQvlWithCollateral extends DcapQvl {
  js_get_collateral(pccsUrl: string, rawQuote: Uint8Array): Promise<unknown>;
}

/** Shape of `dcap-qvl`'s verification result we read. */
interface DcapVerifyResult {
  status?: string;
  advisory_ids?: string[];
}

function toVerification(raw: unknown): QuoteVerification {
  const result = (raw ?? {}) as DcapVerifyResult;
  if (typeof result.status !== "string") {
    throw new Error("dcap-qvl returned no TCB status");
  }
  return { status: result.status, advisoryIds: result.advisory_ids ?? [] };
}

/**
 * Build a {@link QuoteVerifyFn} bound to an initialised `dcap-qvl` module, the
 * fetched Intel collateral, and a clock. `now` defaults to wall-clock seconds.
 */
export function makeQuoteVerifier(
  qvl: DcapQvl,
  collateral: unknown,
  now: () => Date = () => new Date(),
): QuoteVerifyFn {
  return async (rawQuote: Uint8Array): Promise<QuoteVerification> => {
    const nowSecs = BigInt(Math.floor(now().getTime() / 1000));
    // js_verify throws on an invalid signature; let it propagate so the verifier
    // maps it to `bad_signature`.
    return toVerification(qvl.js_verify(rawQuote, collateral, nowSecs));
  };
}

/**
 * Build a {@link QuoteVerifyFn} that fetches the Intel collateral for *this*
 * quote (the FMSPC-specific PCS cert chain + TCB info is implied by the quote)
 * and then verifies offline. Per-quote because the collateral is quote-specific;
 * the network fetch is the attestor's job (§B3), kept out of the pure verifier.
 */
export function makeCollateralVerifier(
  qvl: DcapQvlWithCollateral,
  pccsUrl: string,
  now: () => Date = () => new Date(),
): QuoteVerifyFn {
  return async (rawQuote: Uint8Array): Promise<QuoteVerification> => {
    const collateral = await qvl.js_get_collateral(pccsUrl, rawQuote);
    // `js_get_collateral` returns a deserialized object, but `js_verify` requires
    // the collateral as a JSON string (else it throws "quote_collateral is not a
    // valid string"). Serialize at the WASM boundary.
    const collateralJson =
      typeof collateral === "string" ? collateral : JSON.stringify(collateral);
    return makeQuoteVerifier(qvl, collateralJson, now)(rawQuote);
  };
}
