/**
 * Typed failures the package raises across its own seams.
 *
 * The collateral fetch and the Intel signature check share one failure channel —
 * the `QuoteVerifyFn` the verifier awaits rejects for both — so a transport
 * failure reached the verifier indistinguishable from a cryptographic one and
 * was reported as `bad_signature`. {@link CollateralFetchError} keeps them apart.
 */

/**
 * Recognised by {@link isCollateralFetchError} via this `code`, never via
 * `instanceof`: the agent ships as a Node SEA built from an esbuild CJS bundle,
 * where class identity across dual ESM/CJS resolution is not something the
 * gate's classification can be bet on.
 */
export const COLLATERAL_FETCH_ERROR_CODE = "ERR_COLLATERAL_FETCH";

/** A rejection from the Intel collateral fetch, tagged with the PCCS host. */
export class CollateralFetchError extends Error {
  readonly code = COLLATERAL_FETCH_ERROR_CODE;
  readonly host: string;

  constructor(host: string, cause: unknown) {
    // Unbounded on purpose: this message is itself a cause, and the single length
    // bound is applied where it is interpolated (see {@link describeError}).
    super(`collateral fetch failed (${host}): ${oneLine(rawDescription(cause))}`, { cause });
    this.name = "CollateralFetchError";
    this.host = host;
  }
}

export function isCollateralFetchError(err: unknown): err is CollateralFetchError {
  return (
    typeof err === "object" &&
    err !== null &&
    "code" in err &&
    err.code === COLLATERAL_FETCH_ERROR_CODE
  );
}

/** Recognised by {@link isVerifierLoadError} via this `code`, for the same reason. */
export const VERIFIER_LOAD_ERROR_CODE = "ERR_VERIFIER_LOAD";

/**
 * The `@phala/dcap-qvl` module could not be loaded. It is awaited through the same
 * `QuoteVerifyFn` channel as the signature check, so untagged it would read as
 * `bad_signature` — a setup fault reported as a cryptographic verdict.
 */
export class VerifierLoadError extends Error {
  readonly code = VERIFIER_LOAD_ERROR_CODE;

  constructor(cause: unknown) {
    super(`dcap-qvl failed to load: ${oneLine(rawDescription(cause))}`, { cause });
    this.name = "VerifierLoadError";
  }
}

export function isVerifierLoadError(err: unknown): err is VerifierLoadError {
  return (
    typeof err === "object" &&
    err !== null &&
    "code" in err &&
    err.code === VERIFIER_LOAD_ERROR_CODE
  );
}

/** What a reason string says when the thrown value describes nothing at all. */
const NO_CAUSE = "no cause reported";

/** Enough to name a cause; short enough that a hostile body cannot bloat a log. */
export const MAX_CAUSE_LENGTH = 200;

/**
 * A cause can originate in a third-party PCCS response and is read back as one
 * line of the agent's log, so it never carries a line break of its own.
 */
function oneLine(text: string): string {
  const collapsed = text.replace(/\s+/g, " ").trim();
  return collapsed === "" ? NO_CAUSE : collapsed;
}

/**
 * Total conversion of a thrown value into a reason fragment. Every interpolation
 * of a caught value into a user- or support-facing string goes through here:
 * a verifier or a transport can reject with a value that is not an `Error`, and
 * reading `.message` off one is what produced the `bad_signature: undefined` a
 * support engineer could do nothing with. The result always names something.
 *
 * This is also the *only* place a cause is cut to {@link MAX_CAUSE_LENGTH}: a
 * cause that was already bounded when its error was built — a
 * {@link CollateralFetchError} wrapping a PCCS body — would be cut a second time
 * here, mid-cause, leaving an effective limit neither pass names.
 */
export function describeError(err: unknown): string {
  const described = oneLine(rawDescription(err));
  return described.length > MAX_CAUSE_LENGTH
    ? `${described.slice(0, MAX_CAUSE_LENGTH)}…`
    : described;
}

function rawDescription(err: unknown): string {
  if (err === null || err === undefined) return NO_CAUSE;
  if (err instanceof Error) return err.message || err.name;
  if (typeof err === "string") return err;
  if (typeof err === "object") {
    // Duck-typed errors (a JsValue carrying a message) read better than JSON.
    if ("message" in err && typeof err.message === "string" && err.message) {
      return err.message;
    }
    try {
      const json = JSON.stringify(err);
      if (json && json !== "{}") return json;
    } catch {
      // circular or non-serializable (BigInt) — fall through
    }
    return NO_CAUSE;
  }
  return String(err);
}
