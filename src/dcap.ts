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
 * Both failures travel the single {@link QuoteVerifyFn} channel, so everything
 * the collateral costs — the fetch and the serialization that hands it to
 * `js_verify` — is tagged as a {@link CollateralFetchError} on the way out: only
 * a throw from `js_verify` itself is a cryptographic verdict.
 */

import { CollateralFetchError, isCollateralFetchError, VerifierLoadError } from "./errors.js";
import type { QuoteVerifyFn, QuoteVerification } from "./verifier.js";

/**
 * How long one verifier call may spend fetching Intel collateral, across the
 * first attempt, the pause, and the retry together.
 */
export const COLLATERAL_TIMEOUT_MS = 12_000;

/**
 * How long to wait before retrying a refused collateral fetch: at least this,
 * at most twice it.
 *
 * The floor keeps a verifier from hitting a host that just refused twice in the
 * same instant; the jitter above it is what matters during a PCCS outage, when
 * every client is failing off the same event and a *fixed* delay would only move
 * the synchronized second wave rather than break it up. The window is small
 * against {@link COLLATERAL_TIMEOUT_MS} — a dropped packet, the failure this
 * retry is for, still recovers well inside the budget.
 */
export const COLLATERAL_RETRY_DELAY_MS = 250;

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
  return async (rawQuote: Uint8Array, signal?: AbortSignal): Promise<QuoteVerification> => {
    signal?.throwIfAborted();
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
  return async (rawQuote: Uint8Array, signal?: AbortSignal): Promise<QuoteVerification> => {
    const collateralJson = await fetchCollateralJson(qvl, pccsUrl, rawQuote, signal);
    return makeQuoteVerifier(qvl, collateralJson, now)(rawQuote, signal);
  };
}

/**
 * Start `work` unless `signal` already aborted, then settle with it, or with the
 * signal's reason as soon as it aborts. Only the wait stops: work already started
 * runs on, which for the WASM load is what the next quote reuses.
 */
function unlessAborted<T>(work: () => Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return work();
  if (signal.aborted) return Promise.reject(signal.reason);
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(signal.reason);
    signal.addEventListener("abort", onAbort, { once: true });
    new Promise<T>((run) => run(work()))
      .then(resolve, reject)
      .finally(() => signal.removeEventListener("abort", onAbort));
  });
}

/**
 * The `loadDcapVerifyQuote` of one build, given how that build instantiates the
 * WASM. `init` runs on the first quote, so nothing loads before verification is
 * asked for; its result is shared, and a failure is not — a transient one
 * (EMFILE, a dropped request) must not fail every later verification. The
 * failure leaves as a {@link VerifierLoadError}, a setup fault rather than a
 * signature verdict. An aborted signal stops the wait for the load, and no
 * collateral fetch starts once it aborted.
 */
export function lazyDcapVerifyQuote(
  init: () => Promise<DcapQvlWithCollateral>,
): (pccsUrl: string) => QuoteVerifyFn {
  let loading: Promise<DcapQvlWithCollateral> | null = null;
  const load = () =>
    (loading ??= init().catch((err: unknown) => {
      loading = null;
      throw new VerifierLoadError(err);
    }));
  return (pccsUrl) => async (rawQuote, signal) =>
    makeCollateralVerifier(await unlessAborted(load, signal), pccsUrl)(rawQuote, signal);
}

/**
 * Fetch the collateral and hand it back in the form `js_verify` takes, surviving
 * one rejection — the observed failure is a dropped packet, which costs nothing
 * to retry. Any rejection leaves as a {@link CollateralFetchError} so the
 * verifier can tell transport from signature.
 *
 * The retry waits {@link COLLATERAL_RETRY_DELAY_MS} first, so a PCCS that is
 * refusing rather than dropping packets does not take every client's second
 * request in the same instant as its first.
 *
 * One {@link COLLATERAL_TIMEOUT_MS} budget covers the first attempt, the pause,
 * and the retry together, so a stalled connection fails the cycle rather than
 * wedging the caller's in-flight slot forever. The budget cannot cancel the work
 * — the wasm-bindgen promise takes no `AbortSignal` — it only stops the wait.
 * The caller's `signal` does the same: an abort stops the wait with its reason
 * and starts no pause and no retry; only a request already in flight runs on.
 */
async function fetchCollateralJson(
  qvl: DcapQvlWithCollateral,
  pccsUrl: string,
  rawQuote: Uint8Array,
  signal?: AbortSignal,
): Promise<string> {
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
      return await unlessAborted(
        () => Promise.race([qvl.js_get_collateral(pccsUrl, rawQuote), budget]),
        signal,
      );
    } catch (err) {
      signal?.throwIfAborted();
      throw isCollateralFetchError(err) ? err : new CollateralFetchError(host, err);
    }
  };

  // Waiting spends the same budget the fetch does, so the pause races it too and
  // a budget that runs out mid-pause fails here rather than buying an attempt
  // that has no time left to answer in.
  const pause = async (): Promise<void> => {
    let nap: ReturnType<typeof setTimeout> | undefined;
    try {
      await unlessAborted(
        () =>
          Promise.race([
            new Promise<void>((resolve) => {
              nap = setTimeout(resolve, retryDelayMs());
            }),
            budget,
          ]),
        signal,
      );
    } finally {
      clearTimeout(nap);
    }
  };

  try {
    let collateral: unknown;
    try {
      collateral = await attempt();
    } catch (err) {
      // The retry runs only if budget remains.
      if (expired) throw err;
      await pause();
      collateral = await attempt();
    }
    // Serialized here, not at the call site: a serialization failure is
    // collateral handling, and outside this tagged region it would reach the
    // verifier untagged and be read as a cryptographic verdict. It is not
    // retried — the same object fails the same way.
    return toCollateralJson(collateral, host);
  } finally {
    clearTimeout(expiry);
  }
}

/**
 * A delay drawn uniformly from `[COLLATERAL_RETRY_DELAY_MS, 2 ×
 * COLLATERAL_RETRY_DELAY_MS)`, so that clients failing off one PCCS event
 * retry across a window instead of together.
 */
function retryDelayMs(): number {
  return COLLATERAL_RETRY_DELAY_MS * (1 + Math.random());
}

/**
 * `js_get_collateral` returns a deserialized object, but `js_verify` requires the
 * collateral as a JSON string (else it throws "quote_collateral is not a valid
 * string"). Serialize at the WASM boundary.
 *
 * `JSON.stringify` is not total over what comes back: serde_wasm_bindgen maps a
 * `u64` field to a `BigInt`, which it throws on, and it answers `undefined` for a
 * value that is not JSON at all. Both leave as {@link CollateralFetchError}.
 */
function toCollateralJson(collateral: unknown, host: string): string {
  if (typeof collateral === "string") return collateral;
  try {
    const json = JSON.stringify(collateral);
    if (typeof json !== "string") {
      throw new Error(`collateral is not JSON-serializable (${typeof collateral})`);
    }
    return json;
  } catch (err) {
    throw new CollateralFetchError(host, err);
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
