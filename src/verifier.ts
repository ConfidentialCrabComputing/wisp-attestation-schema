/**
 * TEE attestation verifier (PRD §B1).
 *
 * Moved verbatim from wisp-agent's `kernel/attestation/verifier.ts` into this
 * shared package so the agent (runtime enforcement) and the proxy (pin bootstrap)
 * compute identity with the exact same code — zero drift across the boundary.
 *
 * Pure and dependency-injected: given the proxy's `/attestation` response, the
 * nonce the agent generated, and the pinned expected values, it decides whether
 * the remote `wisp-proxy` is the genuine, CI-built image running in a real Intel
 * TDX enclave. It runs in the *agent* — a different trust domain from the proxy
 * (T6) — and mitigates threats T1–T4.
 *
 * The only non-pure step (the Intel signature + TCB check via `dcap-qvl`, which
 * needs the WASM module and network-fetched collateral) is injected as
 * {@link QuoteVerifyFn}, keeping the algorithm itself unit-testable. See
 * `dcap.ts` for the production wiring.
 *
 * Verification order is cheap→expensive and fails fast, so a cheap failure
 * never pays for the expensive quote verification (see the
 * "does not call the expensive quote verifier" test).
 */

import { describeError, isCollateralFetchError, isVerifierLoadError } from "./errors.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256, sha384 } from "@noble/hashes/sha2.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import {
  concatBytes,
  equalBytes,
  fromBase64,
  hexToBytes,
  toHex as hex,
  utf8ToBytes,
} from "./bytes.js";

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

export enum AttestationStatus {
  Verified = "verified",
  Failed = "failed",
  /** no-TEE / simulator, per policy — set by the attestor layer, not here. */
  Unavailable = "unavailable",
  /** never attempted yet — surfaced by the `/api/attestation` read API (B5)
   * before the first `attest()`, so the desktop can tell "not yet checked"
   * apart from a verification failure. */
  Pending = "pending",
}

/**
 * Specific failure causes so the desktop UI can explain which check failed.
 *
 * This is the vocabulary of {@link AttestationResult.failureReason}, not of this
 * verifier's control flow: {@link AttestationFailureReason.Unreachable} is stamped
 * by the agent's own transport path and is never produced here.
 */
export enum AttestationFailureReason {
  MalformedQuote = "malformed_quote",
  NonceMismatch = "nonce_mismatch",
  SignerMismatch = "signer_mismatch",
  /** `report_data[0..32]` is not the binding the caller supplied. */
  ReportDataMismatch = "report_data_mismatch",
  BadSignature = "bad_signature",
  TcbOutdated = "tcb_outdated",
  DebugMode = "debug_mode",
  MrOwnerNonZero = "mr_owner_nonzero",
  HardwarePolicy = "hardware_policy",
  EventLogMismatch = "event_log_mismatch",
  ComposeHashMismatch = "compose_hash_mismatch",
  MeasurementMismatch = "measurement_mismatch",
  VerifierError = "verifier_error",
  /** the Intel collateral could not be fetched — transport, not cryptography. */
  CollateralUnavailable = "collateral_unavailable",
  /** the proxy's `/attestation` could not be reached; stamped by the agent. */
  Unreachable = "attestation_unreachable",
}

export interface AttestationResult {
  status: AttestationStatus;
  /** ISO timestamp; null if this attempt did not reach `Verified`. */
  verifiedAt: string | null;
  /** present when `Failed`/`Unavailable`. */
  reason?: string;
  /**
   * The typed discriminant callers branch on; {@link reason} stays the sentence
   * a human reads. A `Failed` result carrying no `failureReason` is not
   * transient — anything unclassified blocks.
   */
  failureReason?: AttestationFailureReason;
  /** identity actually observed (display + audit). */
  measurements: {
    appId?: string;
    composeHash?: string;
    imageDigest?: string;
    mrtd?: string;
    keyProvider?: string;
  };
  tcb?: { tdxVersion?: string; status?: string };
  /** what we required (UI "matches expected" rows). */
  expected: {
    appId: string;
    composeHash: string;
    imageDigest: string;
    mrtd: string;
  };
  nonceEchoed: boolean;
  /**
   * session_sig recovered to the attested address (Decision C). Always false
   * under a caller-supplied report data binding, which has no signer.
   */
  signerBound: boolean;
  /** only when Decision D (TLS-in-TD) is live. */
  tlsCertBound?: boolean;
  /** short hash of the quote, for display. */
  quoteFingerprint?: string;
}

/** A single dstack RTMR event-log entry (Decision B). */
export interface EventLogEntry {
  imr: number;
  event_type?: number;
  digest: string;
  event: string;
  event_payload?: string;
}

export interface AttestationInfo {
  app_id?: string;
  instance_id?: string;
  compose_hash: string;
  /** raw app-compose JSON; the verifier recomputes the hash + image digest. */
  app_compose: string;
  image_digest?: string;
  version?: string;
  tcb_info?: { tdx_version?: string } & Record<string, unknown>;
}

/** The proxy's `GET /attestation` response (PRD §A2). */
export interface AttestationResponse {
  /** TDX quote, hex or base64. */
  quote: string;
  /** dstack event log — JSON string, base64-of-JSON, or parsed array. */
  event_log: string | EventLogEntry[];
  /** in-TD ECDSA address, bound in report_data[0:32]. */
  signing_address: string;
  /** ECDSA over sha256("wisp-bind:v1" ‖ nonce), Decision C. */
  session_sig: string;
  info: AttestationInfo;
}

/** One pinned identity (Decision G allows a set: current + next). */
export interface ExpectedPinSet {
  appId: string;
  composeHash: string;
  imageDigest: string;
  mrtd: string;
  /** optional extra pin read from the RTMR3 event log. */
  keyProvider?: string;
}

/**
 * Optional hardware-policy pins. The DEBUG flag and zero mr_owner/mr_owner_config
 * are always enforced; full `tdAttributes`/`xfam` equality is only enforced when
 * a value is supplied here (dstack `xfam` legitimately varies, so it is not
 * pinned by default).
 */
export interface HardwarePolicy {
  allowedXfam?: string;
  allowedTdAttributes?: string;
}

/** TCB status returned by `dcap-qvl` (Decision F policy operates on these). */
export interface QuoteVerification {
  status: string;
  advisoryIds?: string[];
}

/**
 * Injected Intel signature + TCB check. MUST reject (throw) when the quote's
 * Intel/TDX signature is invalid; otherwise resolve with the TCB status. An
 * aborted `signal` ends the check with its reason and starts no later step.
 */
export type QuoteVerifyFn = (
  rawQuote: Uint8Array,
  signal?: AbortSignal,
) => Promise<QuoteVerification>;

export interface VerifyParams {
  response: AttestationResponse;
  /** hex, exactly 32 bytes (the agent-generated nonce). */
  nonce: string;
  /** active pin-sets; a quote matching any one passes (Decision G). */
  expected: ExpectedPinSet[];
  /** allowed TCB statuses (Decision F); defaults to `UpToDate` only. */
  tcbPolicy?: string[];
  hardwarePolicy?: HardwarePolicy;
  /** Never set here: its presence selects {@link BoundVerifyParams}. */
  reportDataBinding?: undefined;
}

/**
 * A response whose quote binds a value the caller computes itself (an Embed
 * handshake's key hash), so it has no signer to recover.
 */
export type UnsignedAttestationResponse = Omit<
  AttestationResponse,
  "signing_address" | "session_sig"
>;

/**
 * The caller-supplied binding mode: `report_data[0..32]` must equal
 * {@link reportDataBinding}, in place of the proxy's signer check. A verified
 * result carries `signerBound: false`.
 */
export interface BoundVerifyParams extends Omit<VerifyParams, "response" | "reportDataBinding"> {
  response: UnsignedAttestationResponse;
  /** exactly 32 bytes, compared with `report_data[0..32]`. */
  reportDataBinding: Uint8Array;
}

export interface VerifierDeps {
  verifyQuote: QuoteVerifyFn;
  now?: () => Date;
  /** loud logging for relaxed-TCB acceptances. */
  logger?: (message: string) => void;
}

export const DEFAULT_TCB_POLICY: readonly string[] = ["UpToDate"];

// ---------------------------------------------------------------------------
// TDX v4 quote layout — 48-byte header + 584-byte TD report body.
// Offsets are relative to the body (confirmed against RedPill `tinfoil.ts`).
// ---------------------------------------------------------------------------

const HEADER_LEN = 48;
const BODY_LEN = 584;
const QUOTE_VERSION_TDX_V4 = 4;
const TEE_TYPE_TDX = 0x81;

const OFF = {
  tdAttributes: [120, 128],
  xfam: [128, 136],
  mrTd: [136, 184],
  mrConfig: [184, 232],
  mrOwner: [232, 280],
  mrOwnerConfig: [280, 328],
  rtmr3: [472, 520],
  reportData: [520, 584],
} as const;

const BIND_PREFIX = "wisp-bind:v1";
const RTMR_INDEX = 3;
const RTMR_INIT = new Uint8Array(48);

// ---------------------------------------------------------------------------
// Small pure helpers
// ---------------------------------------------------------------------------

/** Strip `0x`/`sha256:` prefixes and lowercase, for measurement comparisons. */
function norm(value: string): string {
  return value
    .trim()
    .replace(/^0x/i, "")
    .replace(/^sha256:/i, "")
    .toLowerCase();
}

/**
 * Decode a quote that may be hex (optionally `0x`) or base64. Input that is
 * neither decodes to nothing, which the length check reads as malformed.
 */
function decodeQuote(quote: string): Uint8Array {
  const clean = quote.replace(/^0x/, "");
  // Any non-hex character ⇒ treat the original as base64 (RedPill heuristic).
  if (/[^0-9a-fA-F]/.test(clean) || clean.length % 2 !== 0) {
    try {
      return fromBase64(quote);
    } catch {
      return new Uint8Array(0);
    }
  }
  return hexToBytes(clean);
}

/** Hex to bytes, or no bytes when it is not hex — every caller checks the length. */
function hexOrEmpty(value: string): Uint8Array {
  try {
    return hexToBytes(value);
  } catch {
    return new Uint8Array(0);
  }
}

function isAllZero(buf: Uint8Array): boolean {
  return buf.every((b) => b === 0);
}

const MR_CONFIG_V3_DOMAIN = "dstack-mr-config-v3:";

/** The payload of the last RTMR3 event of this name, lowercase hex without `0x`. */
function eventPayload(events: EventLogEntry[], name: string): string {
  let payload = "";
  for (const e of events) {
    if (Number(e.imr) === RTMR_INDEX && e.event === name && e.event_payload) {
      payload = norm(e.event_payload);
    }
  }
  return payload;
}

/**
 * The document dstack hashes into a version 3 mr_config_id, rebuilt from the
 * app compose and the RTMR3 events (dstack-types `MrConfigV3`, in JCS form:
 * sorted keys, no whitespace, lowercase hex). Empty fields are left out, as
 * the host leaves them out. A GPU launch adds a `gpu_policy_hash` this does
 * not rebuild, so its quote is refused.
 */
function mrConfigV3Document(
  appCompose: string,
  composeHash: string,
  events: EventLogEntry[],
): string {
  const compose = JSON.parse(appCompose) as {
    manifest_version?: number | string;
    key_provider?: string | null;
    kms_enabled?: boolean;
    local_key_provider_enabled?: boolean;
    key_provider_id?: string;
    init_script?: string | string[] | null;
  };
  const fields: [string, unknown][] = [];
  const appId = eventPayload(events, "app-id");
  if (appId) fields.push(["app_id", appId]);
  fields.push(["compose_hash", composeHash]);
  if (Number(compose.manifest_version) >= 3) {
    // dstack reads a lone script as a list of one.
    const given = compose.init_script ?? [];
    const scripts = typeof given === "string" ? [given] : given;
    fields.push(["init_script_hashes", scripts.map((s) => hex(sha256(utf8ToBytes(s))))]);
  }
  const instanceId = eventPayload(events, "instance-id");
  if (instanceId) fields.push(["instance_id", instanceId]);
  // Without the field dstack falls back on the older flags (`AppCompose::key_provider`).
  const keyProvider =
    compose.key_provider ??
    (compose.kms_enabled ? "kms" : compose.local_key_provider_enabled ? "local" : "none");
  fields.push(["key_provider", keyProvider]);
  const keyProviderId = norm(compose.key_provider_id ?? "");
  if (keyProviderId) fields.push(["key_provider_id", keyProviderId]);
  fields.push(["version", 3]);
  return JSON.stringify(Object.fromEntries(fields));
}

/**
 * Whether the quote's mr_config_id binds this app compose, in either layout
 * dstack writes on TDX:
 *
 *   version 1: 0x01 ‖ sha256(app_compose)
 *   version 3: 0x03 ‖ sha256("dstack-mr-config-v3:" ‖ 0x00 ‖ document)
 *
 * dstack 0.6 writes version 3 when the compose pins a key provider id (the
 * on-chain KMS). Its document also carries the app id, the instance id and
 * the key provider, so those are bound by the hardware register as well.
 * `events` must already be replayed against RTMR3.
 */
export function mrConfigBindsCompose(
  mrConfig: Uint8Array,
  appCompose: string,
  composeHash: string,
  events: EventLogEntry[],
): boolean {
  if (mrConfig[0] !== 3) {
    return hex(mrConfig).startsWith("01" + composeHash);
  }
  let document: string;
  try {
    document = mrConfigV3Document(appCompose, composeHash, events);
  } catch {
    return false;
  }
  const digest = sha256(
    concatBytes(utf8ToBytes(MR_CONFIG_V3_DOMAIN), new Uint8Array(1), utf8ToBytes(document)),
  );
  return equalBytes(mrConfig, concatBytes(Uint8Array.of(3), digest, new Uint8Array(15)));
}

function parseEventLog(raw: string | EventLogEntry[]): EventLogEntry[] {
  if (Array.isArray(raw)) return raw;
  try {
    return JSON.parse(raw) as EventLogEntry[];
  } catch {
    // dstack may hand back the event log base64-encoded.
    return JSON.parse(new TextDecoder().decode(fromBase64(raw))) as EventLogEntry[];
  }
}

/**
 * dstack RTMR3 app-event digest (confirmed against a live CVM): the proxy serves
 * an event log whose RTMR3 entries carry the raw `event` / `event_payload` and an
 * *empty* `digest`, so we re-derive it as
 * `SHA384(event_type_LE32 ‖ ":" ‖ event ‖ ":" ‖ payload)`. Re-deriving — rather
 * than replaying a supplied digest — is what binds the `app-id` / `key-provider`
 * payloads to the Intel-signed RTMR3, closing the defense-in-depth gap noted at
 * the call site.
 */
function rtmrEventDigest(e: EventLogEntry): Uint8Array {
  const type = new Uint8Array(4);
  new DataView(type.buffer).setUint32(0, Number(e.event_type ?? 0) >>> 0, true);
  return sha384(
    concatBytes(
      type,
      utf8ToBytes(":"),
      utf8ToBytes(e.event ?? ""),
      utf8ToBytes(":"),
      // Throws on a payload that is not hex; the caller reads that as a mismatch.
      hexToBytes(e.event_payload ?? ""),
    ),
  );
}

/** Replay the RTMR by extending: mr = SHA384(mr ‖ digest) over its imr-N events. */
function replayRtmr(events: EventLogEntry[], imr: number): Uint8Array {
  let mr = RTMR_INIT;
  for (const e of events) {
    if (Number(e.imr) !== imr) continue;
    mr = sha384(concatBytes(mr, rtmrEventDigest(e)));
  }
  return mr;
}

/**
 * Recover the Ethereum-style address that produced a 65-byte ECDSA signature in
 * the standard `r(32) ‖ s(32) ‖ v(1)` layout (v is 0/1 or the 27/28 convention).
 */
function recoverAddress(sessionSig: string, messageHash: Uint8Array): string {
  const sig = hexToBytes(norm(sessionSig));
  if (sig.length !== 65) throw new Error("session_sig must be 65 bytes");
  const recovery = sig[64] >= 27 ? sig[64] - 27 : sig[64];
  if (recovery !== 0 && recovery !== 1) throw new Error("invalid recovery byte");
  const point = secp256k1.Signature.fromBytes(sig.subarray(0, 64), "compact")
    .addRecoveryBit(recovery)
    .recoverPublicKey(messageHash);
  const pub = point.toBytes(false); // uncompressed: 0x04 ‖ x ‖ y
  return hex(keccak_256(pub.subarray(1)).subarray(-20));
}

// ---------------------------------------------------------------------------
// Result helpers
// ---------------------------------------------------------------------------

export function emptyExpected(): AttestationResult["expected"] {
  return { appId: "", composeHash: "", imageDigest: "", mrtd: "" };
}

export function pinToExpected(set?: ExpectedPinSet): AttestationResult["expected"] {
  if (!set) return emptyExpected();
  return {
    appId: norm(set.appId),
    composeHash: norm(set.composeHash),
    imageDigest: norm(set.imageDigest),
    mrtd: norm(set.mrtd),
  };
}

/**
 * The result surfaced by `/api/attestation` (B5) before the first `attest()`:
 * a well-defined `Pending` state (never a 404). Callers pass the pinned
 * `expected` values when available so the desktop can render the "expected
 * identity" rows even before verification runs; it defaults to empty for
 * direct-LLM mode where no pins exist.
 */
export function pendingAttestation(
  expected: AttestationResult["expected"] = emptyExpected(),
): AttestationResult {
  return {
    status: AttestationStatus.Pending,
    verifiedAt: null,
    measurements: {},
    expected,
    nonceEchoed: false,
    signerBound: false,
  };
}

// ---------------------------------------------------------------------------
// The verifier
// ---------------------------------------------------------------------------

/**
 * Verify an attestation, cheapest checks first. The quote offsets are a TDX v4
 * quote's (`version` u16 LE at 0 is 4, `tee_type` u32 LE at 4 is 0x81). The
 * quote verifier also accepts v5 and SGX quotes, whose bodies differ, so any
 * other quote is `malformed_quote` before any check.
 */
export async function verifyAttestation(
  params: VerifyParams | BoundVerifyParams,
  deps: VerifierDeps,
): Promise<AttestationResult> {
  const { response, nonce, expected } = params;
  const tcbPolicy = params.tcbPolicy ?? DEFAULT_TCB_POLICY;
  const hwPolicy = params.hardwarePolicy ?? {};
  const measurements: AttestationResult["measurements"] = {};

  const fail = (
    reason: AttestationFailureReason,
    flags: { nonceEchoed: boolean; signerBound: boolean },
    extra: Partial<AttestationResult> = {},
  ): AttestationResult => ({
    status: AttestationStatus.Failed,
    verifiedAt: null,
    reason,
    failureReason: reason,
    measurements,
    expected: pinToExpected(expected[0]),
    nonceEchoed: flags.nonceEchoed,
    signerBound: flags.signerBound,
    ...extra,
  });

  try {
    // --- Decode + parse the quote body ------------------------------------
    const quoteBytes = decodeQuote(response.quote);
    const header = new DataView(quoteBytes.buffer, quoteBytes.byteOffset, quoteBytes.byteLength);
    if (
      quoteBytes.length < HEADER_LEN + BODY_LEN ||
      header.getUint16(0, true) !== QUOTE_VERSION_TDX_V4 ||
      header.getUint32(4, true) !== TEE_TYPE_TDX
    ) {
      return fail(AttestationFailureReason.MalformedQuote, {
        nonceEchoed: false,
        signerBound: false,
      });
    }
    const body = quoteBytes.subarray(HEADER_LEN, HEADER_LEN + BODY_LEN);
    const slice = ([a, b]: readonly [number, number]) => body.subarray(a, b);
    const reportData = slice(OFF.reportData);
    const mrTd = slice(OFF.mrTd);
    const mrConfig = slice(OFF.mrConfig);

    // --- Step 1: liveness / nonce echo (T3) -------------------------------
    const nonceBytes = hexOrEmpty(norm(nonce));
    const echoedNonce = reportData.subarray(32, 64);
    if (nonceBytes.length !== 32 || !equalBytes(echoedNonce, nonceBytes)) {
      return fail(AttestationFailureReason.NonceMismatch, {
        nonceEchoed: false,
        signerBound: false,
      });
    }

    // --- Step 2: report_data[0..32] binding (T4) --------------------------
    let signerBound = false;
    if (params.reportDataBinding !== undefined) {
      // The caller's own 32 bytes, in place of the signer check.
      const binding = params.reportDataBinding;
      if (
        !(binding instanceof Uint8Array) ||
        binding.length !== 32 ||
        !equalBytes(reportData.subarray(0, 32), binding)
      ) {
        return fail(AttestationFailureReason.ReportDataMismatch, {
          nonceEchoed: true,
          signerBound: false,
        });
      }
    } else {
      const addr = norm(params.response.signing_address);
      const addrBytes = hexOrEmpty(addr);
      // right-aligned (ABI word): 12 zero bytes ‖ 20-byte address
      const bindsAddress =
        addrBytes.length === 20 &&
        equalBytes(reportData.subarray(0, 32), concatBytes(new Uint8Array(12), addrBytes));

      if (bindsAddress) {
        try {
          const bindHash = sha256(concatBytes(utf8ToBytes(BIND_PREFIX), nonceBytes));
          const recovered = recoverAddress(params.response.session_sig, bindHash);
          signerBound = recovered === addr;
        } catch {
          signerBound = false;
        }
      }
      if (!signerBound) {
        return fail(AttestationFailureReason.SignerMismatch, {
          nonceEchoed: true,
          signerBound: false,
        });
      }
    }

    const flags = { nonceEchoed: true, signerBound };

    // --- Step 3: Intel signature + TCB (T1) -------------------------------
    let tcb: AttestationResult["tcb"];
    const tdxVersion = response.info.tcb_info?.tdx_version;
    try {
      const qv = await deps.verifyQuote(quoteBytes.slice());
      tcb = { tdxVersion, status: qv.status };
      if (!tcbPolicy.includes(qv.status)) {
        return fail(AttestationFailureReason.TcbOutdated, flags, { tcb });
      }
      if (qv.status !== "UpToDate") {
        deps.logger?.(
          `[attestation] accepting relaxed TCB status "${qv.status}" per policy` +
            (qv.advisoryIds?.length ? ` (advisories: ${qv.advisoryIds.join(", ")})` : ""),
        );
      }
    } catch (err) {
      // The module load, the collateral fetch and the signature check share this
      // one channel. The first two are tagged where they happen; anything else a
      // verifier throws — dcap-qvl's own verdict or a custom verifier's
      // failure — is reported as a bad signature.
      if (isCollateralFetchError(err)) {
        return fail(AttestationFailureReason.CollateralUnavailable, flags, {
          tcb: { tdxVersion },
          reason: `${AttestationFailureReason.Unreachable}: ${describeError(err)}`,
        });
      }
      if (isVerifierLoadError(err)) {
        return fail(AttestationFailureReason.VerifierError, flags, {
          tcb: { tdxVersion },
          reason: `${AttestationFailureReason.VerifierError}: ${describeError(err)}`,
        });
      }
      return fail(AttestationFailureReason.BadSignature, flags, {
        tcb: { tdxVersion },
        reason: `${AttestationFailureReason.BadSignature}: ${describeError(err)}`,
      });
    }

    // --- Step 4: hardware policy ------------------------------------------
    const tdAttributes = slice(OFF.tdAttributes);
    if ((tdAttributes[0] & 0x01) !== 0) {
      return fail(AttestationFailureReason.DebugMode, flags, { tcb });
    }
    if (!isAllZero(slice(OFF.mrOwner)) || !isAllZero(slice(OFF.mrOwnerConfig))) {
      return fail(AttestationFailureReason.MrOwnerNonZero, flags, { tcb });
    }
    if (
      hwPolicy.allowedTdAttributes &&
      hex(tdAttributes) !== norm(hwPolicy.allowedTdAttributes)
    ) {
      return fail(AttestationFailureReason.HardwarePolicy, flags, { tcb });
    }
    if (hwPolicy.allowedXfam && hex(slice(OFF.xfam)) !== norm(hwPolicy.allowedXfam)) {
      return fail(AttestationFailureReason.HardwarePolicy, flags, { tcb });
    }

    // --- Step 5: RTMR3 replay (Decision B) --------------------------------
    let events: EventLogEntry[];
    let replayed: Uint8Array;
    try {
      events = parseEventLog(response.event_log);
      replayed = replayRtmr(events, RTMR_INDEX);
    } catch {
      return fail(AttestationFailureReason.EventLogMismatch, flags, { tcb });
    }
    if (!equalBytes(replayed, slice(OFF.rtmr3))) {
      return fail(AttestationFailureReason.EventLogMismatch, flags, { tcb });
    }
    // We read app_id / key_provider from the event *payload*. Because the replay
    // above re-derives each RTMR3 digest from (event_type ‖ event ‖ payload) and
    // matches it to the Intel-signed RTMR3, the payload is now cryptographically
    // bound: a forged app-id / key-provider would change its digest and fail the
    // replay. (The primary identity — compose_hash, image_digest, MRTD — is also
    // bound through the hardware mr_config / mr_td registers in steps 6–7.)
    let appId: string | undefined;
    let keyProvider: string | undefined;
    for (const e of events) {
      if (Number(e.imr) !== RTMR_INDEX) continue;
      if (e.event === "app-id" && e.event_payload) appId = norm(e.event_payload);
      if (e.event === "key-provider" && e.event_payload) keyProvider = norm(e.event_payload);
    }
    measurements.appId = appId;
    measurements.keyProvider = keyProvider;
    measurements.mrtd = hex(mrTd);

    // --- Step 6: compose-hash recompute -----------------------------------
    const composeHash = hex(sha256(utf8ToBytes(response.info.app_compose)));
    measurements.composeHash = composeHash;
    if (
      composeHash !== norm(response.info.compose_hash) ||
      !mrConfigBindsCompose(mrConfig, response.info.app_compose, composeHash, events)
    ) {
      return fail(AttestationFailureReason.ComposeHashMismatch, flags, { tcb });
    }

    const imageDigests = new Set(
      [...response.info.app_compose.matchAll(/@sha256:([0-9a-f]{64})/gi)].map((m) =>
        m[1].toLowerCase(),
      ),
    );
    measurements.imageDigest = imageDigests.values().next().value;

    // --- Step 7: pinned-identity match (T2, Decision G) -------------------
    const matched = expected.find(
      (set) =>
        appId !== undefined &&
        appId === norm(set.appId) &&
        composeHash === norm(set.composeHash) &&
        imageDigests.has(norm(set.imageDigest)) &&
        hex(mrTd) === norm(set.mrtd) &&
        (set.keyProvider === undefined || keyProvider === norm(set.keyProvider)),
    );
    if (!matched) {
      return fail(AttestationFailureReason.MeasurementMismatch, flags, { tcb });
    }
    measurements.imageDigest = norm(matched.imageDigest);

    // --- Verified ---------------------------------------------------------
    const now = (deps.now ?? (() => new Date()))();
    return {
      status: AttestationStatus.Verified,
      verifiedAt: now.toISOString(),
      measurements,
      tcb,
      expected: pinToExpected(matched),
      nonceEchoed: true,
      signerBound,
      quoteFingerprint: hex(sha256(quoteBytes)).slice(0, 16),
    };
  } catch (err) {
    // Defensive: the verifier must never throw uncaught (PRD edge case).
    return {
      status: AttestationStatus.Failed,
      verifiedAt: null,
      reason: `${AttestationFailureReason.VerifierError}: ${describeError(err)}`,
      failureReason: AttestationFailureReason.VerifierError,
      measurements,
      expected: pinToExpected(expected[0]),
      nonceEchoed: false,
      signerBound: false,
    };
  }
}
