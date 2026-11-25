import type { Collateral } from "@phala/dcap-qvl";
import type { DcapQvlWithCollateral } from "./dcap.js";
import { CollateralFetchError, isCollateralFetchError } from "./errors.js";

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

/**
 * Start `work` unless `signal` already aborted, then settle with it, or with the
 * signal's reason as soon as it aborts. Only the wait stops: work already started
 * runs on, which for the module load is what the next quote reuses.
 */
export function unlessAborted<T>(
  work: () => Promise<T>,
  signal?: AbortSignal,
): Promise<T> {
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
 * Fetch the collateral, surviving one rejection — the observed failure is a
 * dropped packet, which costs nothing to retry. Any rejection leaves as a
 * {@link CollateralFetchError} so the verifier can tell transport from
 * signature.
 *
 * The retry waits {@link COLLATERAL_RETRY_DELAY_MS} first, so a PCCS that is
 * refusing rather than dropping packets does not take every client's second
 * request in the same instant as its first.
 *
 * One {@link COLLATERAL_TIMEOUT_MS} budget covers the first attempt, the pause,
 * and the retry together, so a stalled connection fails the cycle rather than
 * wedging the caller's in-flight slot. The package's own deadline is off
 * (`timeoutMs: 0`): it would restart on the retry. The budget and the caller's
 * `signal` both abort the request in flight; an abort by the caller stops with
 * its reason and starts no pause and no retry.
 */
export async function fetchCollateral(
  qvl: DcapQvlWithCollateral,
  pccsUrl: string,
  rawQuote: Uint8Array,
  signal?: AbortSignal,
): Promise<Collateral> {
  const host = pccsHost(pccsUrl);
  const deadline = new AbortController();
  let expired = false;
  let expiry: ReturnType<typeof setTimeout> | undefined;
  const budget = new Promise<never>((_, reject) => {
    expiry = setTimeout(() => {
      expired = true;
      const timeout = new CollateralFetchError(
        host,
        new Error(`timed out after ${COLLATERAL_TIMEOUT_MS}ms`),
      );
      deadline.abort(timeout);
      reject(timeout);
    }, COLLATERAL_TIMEOUT_MS);
  });
  budget.catch(() => {});

  const attempt = async (): Promise<Collateral> => {
    try {
      const options = { signal: requestSignal(deadline.signal, signal), timeoutMs: 0 };
      return await unlessAborted(
        () => Promise.race([qvl.getCollateral(pccsUrl, rawQuote, options), budget]),
        signal,
      );
    } catch (err) {
      signal?.throwIfAborted();
      if (isCollateralFetchError(err)) throw err;
      throw new CollateralFetchError(host, err);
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
    try {
      return await attempt();
    } catch (err) {
      if (expired || signal?.aborted) throw err;
      await pause();
      return await attempt();
    }
  } finally {
    clearTimeout(expiry);
  }
}

/**
 * The signal that aborts a collateral request: the caller's and the budget's
 * together. A runtime without `AbortSignal.any` (Safari before 17.4, Chrome
 * before 116, Node before 20.3) gets none, since `@phala/dcap-qvl` would call
 * `AbortSignal.any` on any signal it is given: there the wait still stops at
 * the abort or the budget, but the package's serial fetches run on in the
 * background, as they did with the WebAssembly verifier.
 */
function requestSignal(deadline: AbortSignal, signal?: AbortSignal): AbortSignal | undefined {
  if (typeof AbortSignal.any !== "function") return undefined;
  if (!signal) return deadline;
  return AbortSignal.any([signal, deadline]);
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
