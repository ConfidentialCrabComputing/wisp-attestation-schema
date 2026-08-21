/**
 * Production wiring of the verifier's injected {@link QuoteVerifyFn} on top of
 * `dcap-qvl` (Phala's offline Intel DCAP verifier; PRD Decision E).
 *
 * `dcap-qvl`'s `js_verify(quote, collateral, now)` performs the Intel signature
 * check and returns the TCB status offline — but it needs *collateral* (the
 * Intel PCS certificate chain / TCB info) which is fetched over the network via
 * `js_get_collateral`. {@link makeQuoteVerifier} takes that collateral as given
 * and stays free of I/O; {@link makeCollateralVerifier} is the wiring that
 * fetches it.
 *
 * Both failures travel the single {@link QuoteVerifyFn} channel, so the fetch
 * failure is tagged as a {@link CollateralFetchError} on the way out: only a
 * throw from `js_verify` itself is a cryptographic verdict.
 */

import { CollateralFetchError, isCollateralFetchError } from "./errors.js";
import type { QuoteVerifyFn, QuoteVerification } from "./verifier.js";

/**
 * How long one verifier call may spend fetching Intel collateral, across the
 * first attempt and the retry together.
 */
export const COLLATERAL_TIMEOUT_MS = 12_000;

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
 * and then verifies offline. Per-quote because the collateral is quote-specific.
 *
 * The fetch stays *inside* the verifier so the caller's cheap→expensive ordering
 * holds: a replayed nonce or an unbound signer is rejected before any PCCS
 * round-trip is paid for.
 */
export function makeCollateralVerifier(
  qvl: DcapQvlWithCollateral,
  pccsUrl: string,
  now: () => Date = () => new Date(),
): QuoteVerifyFn {
  return async (rawQuote: Uint8Array): Promise<QuoteVerification> => {
    const collateral = await fetchCollateral(qvl, pccsUrl, rawQuote);
    // `js_get_collateral` returns a deserialized object, but `js_verify` requires
    // the collateral as a JSON string (else it throws "quote_collateral is not a
    // valid string"). Serialize at the WASM boundary.
    const collateralJson =
      typeof collateral === "string" ? collateral : JSON.stringify(collateral);
    return makeQuoteVerifier(qvl, collateralJson, now)(rawQuote);
  };
}

/**
 * Fetch the collateral, surviving one immediate rejection — the observed failure
 * is a dropped packet, which costs nothing to retry. Any rejection leaves as a
 * {@link CollateralFetchError} so the verifier can tell transport from signature.
 *
 * One {@link COLLATERAL_TIMEOUT_MS} budget covers the first attempt and the retry
 * together, so a stalled connection fails the cycle rather than wedging the
 * caller's in-flight slot forever. The budget cannot cancel the work — the
 * wasm-bindgen promise takes no `AbortSignal` — it only stops the wait.
 */
async function fetchCollateral(
  qvl: DcapQvlWithCollateral,
  pccsUrl: string,
  rawQuote: Uint8Array,
): Promise<unknown> {
  const host = pccsHost(pccsUrl);
  let expired = false;
  let expiry: ReturnType<typeof setTimeout> | undefined;
  const budget = new Promise<never>((_, reject) => {
    expiry = setTimeout(() => {
      expired = true;
      reject(
        new CollateralFetchError(
          host,
          new Error(`timed out after ${COLLATERAL_TIMEOUT_MS}ms`),
        ),
      );
    }, COLLATERAL_TIMEOUT_MS);
  });

  const attempt = async (): Promise<unknown> => {
    try {
      return await Promise.race([qvl.js_get_collateral(pccsUrl, rawQuote), budget]);
    } catch (err) {
      throw isCollateralFetchError(err) ? err : new CollateralFetchError(host, err);
    }
  };

  try {
    try {
      return await attempt();
    } catch (err) {
      // The retry runs only if budget remains.
      if (expired) throw err;
      return await attempt();
    }
  } finally {
    clearTimeout(expiry);
  }
}

/**
 * The host a support engineer needs to tell a PCCS outage from a proxy one.
 * Falls back to the configured string when it is not a parseable URL.
 */
function pccsHost(pccsUrl: string): string {
  try {
    return new URL(pccsUrl).hostname;
  } catch {
    return pccsUrl;
  }
}
