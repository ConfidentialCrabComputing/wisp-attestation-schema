/**
 * Production wiring of the verifier's injected {@link QuoteVerifyFn} on top of
 * `@phala/dcap-qvl` (Phala's offline Intel DCAP verifier, pure JavaScript; PRD
 * Decision E).
 *
 * `verify(quote, collateral, nowSecs)` checks Intel's signatures, the QE
 * Identity, the CRLs and the TCB status offline — but it needs *collateral*
 * (the Intel PCS certificate chains, TCB Info, QE Identity and CRLs) which is
 * fetched over the network by `getCollateral`. {@link makeQuoteVerifier} takes
 * that collateral as given and stays free of I/O; {@link makeCollateralVerifier}
 * is the wiring that fetches it.
 *
 * Both failures travel the single {@link QuoteVerifyFn} channel, so everything
 * the fetch costs, `getCollateral` reading the PCCS bodies included, is tagged
 * as a {@link CollateralFetchError} on the way out. Collateral that arrived and
 * whose signed dates cannot be read is a refusal, like a throw from `verify`
 * itself.
 */

import type { Collateral, CollateralFetchOptions } from "@phala/dcap-qvl";
import { fetchCollateral, unlessAborted } from "./collateral-fetch.js";
import { VerifierLoadError } from "./errors.js";
import type { QuoteVerifyFn, QuoteVerification } from "./verifier.js";

/** The part of a parsed quote this package reads: its PCK certificate chain. */
export interface ParsedQuote {
  rawCertChain(): Uint8Array;
}

/** Minimal surface of `@phala/dcap-qvl` we depend on. */
export interface DcapQvl {
  verify(
    rawQuote: Uint8Array,
    collateral: Collateral,
    nowSecs: number,
  ): unknown;
}

/**
 * `DcapQvl` plus the async collateral fetch, and the quote parser that reads
 * the PCK certificate chain the quote embeds.
 */
export interface DcapQvlWithCollateral extends DcapQvl {
  Quote: { parse(rawQuote: Uint8Array): ParsedQuote };
  intel: { getFmspc(quote: ParsedQuote): unknown };
  utils: { extractCerts(certChain: Uint8Array): unknown[] };
  getCollateral(
    pccsUrl: string,
    rawQuote: Uint8Array,
    options: CollateralFetchOptions,
  ): Promise<Collateral>;
}

/** Shape of `@phala/dcap-qvl`'s verification result we read. */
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
 * Build a {@link QuoteVerifyFn} bound to the loaded `@phala/dcap-qvl` module,
 * the fetched Intel collateral, and a clock. `now` defaults to wall-clock time.
 * `verify` throws on an invalid signature, a refused QE Identity, a revoked
 * certificate or a refused TCB status; the throw propagates so the verifier
 * maps it to `bad_signature`.
 */
export function makeQuoteVerifier(
  qvl: DcapQvl,
  collateral: Collateral,
  now: () => Date = () => new Date(),
): QuoteVerifyFn {
  return async (
    rawQuote: Uint8Array,
    signal?: AbortSignal,
  ): Promise<QuoteVerification> => {
    signal?.throwIfAborted();
    return toVerification(
      qvl.verify(rawQuote, collateral, Math.floor(now().getTime() / 1000)),
    );
  };
}

/**
 * Build a {@link QuoteVerifyFn} that fetches the Intel collateral for *this*
 * quote (the FMSPC-specific TCB Info and the PCK CRL of its CA are implied by
 * the quote) and then verifies offline. Per-quote because the collateral is
 * quote-specific.
 *
 * The fetch stays *inside* the verifier so the caller's cheap→expensive ordering
 * holds: a replayed nonce or an unbound signer is rejected before any PCCS
 * round-trip is paid for.
 *
 * The quote and the PCK certificate chain it embeds are read before any fetch:
 * the package reads them inside its collateral fetch too, where a failure would
 * read as an outage. A quote that does not parse, or that carries another kind
 * of certification data than the PCK chain, or a chain shorter than a leaf and
 * its issuer, is refused here.
 *
 * It verifies at the later of `now` and the newest date Intel signed into the
 * collateral (see `newestIssueDate`): a device clock a few minutes slow
 * then does not refuse collateral Intel just reissued, while a fast clock still
 * applies every expiry. Every date read is covered by a signature `verify`
 * checks, and a later time can only make its expiry checks stricter.
 */
export function makeCollateralVerifier(
  qvl: DcapQvlWithCollateral,
  pccsUrl: string,
  now: () => Date = () => new Date(),
): QuoteVerifyFn {
  return async (
    rawQuote: Uint8Array,
    signal?: AbortSignal,
  ): Promise<QuoteVerification> => {
    signal?.throwIfAborted();
    const parsed = qvl.Quote.parse(rawQuote);
    qvl.intel.getFmspc(parsed);
    if (qvl.utils.extractCerts(parsed.rawCertChain()).length < 2) {
      throw new Error("Certificate chain is too short in quote");
    }
    const collateral = await fetchCollateral(qvl, pccsUrl, rawQuote, signal);
    const { newestIssueDate } = await import("./collateral-dates.js").catch((err: unknown) => {
      throw new VerifierLoadError(err);
    });
    signal?.throwIfAborted();
    const issued = newestIssueDate(collateral);
    const at = () => new Date(Math.max(now().getTime(), issued));
    return makeQuoteVerifier(qvl, collateral, at)(rawQuote, signal);
  };
}

/**
 * The `loadDcapVerifyQuote` of the package, given how it loads the verifier.
 * `init` runs on the first quote, so nothing loads before verification is asked
 * for; its result is shared, and a failure is not — a transient one (a dropped
 * request for a lazily loaded chunk) must not fail every later verification.
 * The failure leaves as a {@link VerifierLoadError}, a setup fault rather than a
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
    makeCollateralVerifier(await unlessAborted(load, signal), pccsUrl)(
      rawQuote,
      signal,
    );
}
