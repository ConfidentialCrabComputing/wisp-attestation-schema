import { describe, it, expect, vi } from "vitest";
// Test-local, never global: the browser project must still catch a `Buffer`
// left in src/.
import { Buffer } from "buffer";
import { quoteParser } from "./helpers/collateral.js";
import { sha256 as nobleSha256, sha384 as nobleSha384 } from "@noble/hashes/sha2.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import {
  CollateralFetchError,
  COLLATERAL_TIMEOUT_MS,
  makeCollateralVerifier,
  verifyAttestation,
  AttestationStatus,
  AttestationFailureReason,
  type AttestationResponse,
  type BoundVerifyParams,
  type ExpectedPinSet,
  type EventLogEntry,
  type DcapQvlWithCollateral,
  type QuoteVerifyFn,
  type VerifyParams,
  type VerifierDeps,
} from "../src/index.js";
import { VerifierLoadError } from "../src/errors.js";

// ---------------------------------------------------------------------------
// Fixture builder — synthesizes a self-consistent attestation response the way
// the proxy (Part A2) is specified to produce it: report_data = addr‖nonce,
// mr_config = 0x01‖sha256(app_compose), rtmr3 = replay(event_log), and a real
// secp256k1 session signature over sha256("wisp-bind:v1"‖nonce). Every check in
// the verifier passes against this fixture; tests then mutate one field at a
// time.
// ---------------------------------------------------------------------------

const QUOTE_HEADER_LEN = 48;
const QUOTE_BODY_LEN = 584;
const BIND_PREFIX = "wisp-bind:v1";

function sha256(buf: Buffer): Buffer {
  return Buffer.from(nobleSha256(buf));
}
function sha384(buf: Buffer): Buffer {
  return Buffer.from(nobleSha384(buf));
}

function ethAddress(secretKey: Uint8Array): string {
  const pub = secp256k1.getPublicKey(secretKey, false); // uncompressed 65 bytes
  return (
    "0x" + Buffer.from(keccak_256(pub.slice(1))).subarray(-20).toString("hex")
  );
}

function signBind(secretKey: Uint8Array, nonceHex: string, addV27 = false): string {
  const h = sha256(
    Buffer.concat([Buffer.from(BIND_PREFIX), Buffer.from(nonceHex, "hex")]),
  );
  const recovered = secp256k1.sign(h, secretKey, {
    prehash: false,
    format: "recovered",
  });
  const sig = secp256k1.Signature.fromBytes(
    Uint8Array.from(recovered),
    "recovered",
  );
  // Assemble standard Ethereum r(32)‖s(32)‖v(1).
  const v = sig.recovery + (addV27 ? 27 : 0);
  const bytes = Buffer.concat([
    Buffer.from(sig.toBytes("compact")),
    Buffer.from([v]),
  ]);
  return "0x" + bytes.toString("hex");
}

/** dstack RTMR3 app-event digest: SHA384(event_type_LE32 ‖ ":" ‖ event ‖ ":" ‖ payload). */
function rtmrEventDigest(e: EventLogEntry): Buffer {
  const type = Buffer.alloc(4);
  type.writeUInt32LE(Number(e.event_type ?? 0) >>> 0, 0);
  return sha384(
    Buffer.concat([
      type,
      Buffer.from(":"),
      Buffer.from(e.event ?? "", "utf8"),
      Buffer.from(":"),
      Buffer.from(e.event_payload ?? "", "hex"),
    ]),
  );
}

function replayRtmr3(events: EventLogEntry[]): Buffer {
  let mr = Buffer.alloc(48);
  for (const e of events) {
    if (Number(e.imr) !== 3) continue;
    mr = sha384(Buffer.concat([mr, rtmrEventDigest(e)]));
  }
  return mr;
}

interface Fixture {
  params: VerifyParams;
  deps: VerifierDeps;
  secretKey: Uint8Array;
  address: string;
  nonce: string;
  appId: string;
  keyProvider: string;
  composeHash: string;
  imageDigest: string;
  mrtd: Buffer;
  events: EventLogEntry[];
  appCompose: string;
}

function buildFixture(): Fixture {
  const secretKey = secp256k1.utils.randomSecretKey();
  const address = ethAddress(secretKey);
  const nonce = Buffer.from(
    Array.from({ length: 32 }, (_, i) => (i * 7 + 3) & 0xff),
  ).toString("hex");

  const appId = "00".repeat(12) + "a1b2c3d4e5f60718"; // 20-byte hex
  const keyProvider = "11".repeat(20);
  const imageDigest = "ab".repeat(32); // 32-byte hex
  const appCompose = JSON.stringify({
    manifest_version: 1,
    name: "wisp-proxy",
    runner: "docker-compose",
    docker_compose_file: `services:\n  app:\n    image: ghcr.io/wisp/proxy@sha256:${imageDigest}\n`,
  });
  const composeHash = sha256(Buffer.from(appCompose)).toString("hex");

  const mrtd = Buffer.from("cd".repeat(48), "hex");

  // Event log: a few RTMR3 events including the app-id and key-provider events
  // the verifier reads back out. RTMR3 entries carry an empty `digest` (as a live
  // dstack CVM serves); the verifier re-derives each digest from the event fields
  // and the quote's rtmr3 is the replay of exactly those.
  const events: EventLogEntry[] = [
    { imr: 0, event_type: 1, digest: "00".repeat(48), event: "rootfs-hash", event_payload: "" },
    { imr: 3, event_type: 134217729, digest: "", event: "system-preparing", event_payload: "" },
    { imr: 3, event_type: 134217729, digest: "", event: "app-id", event_payload: appId },
    { imr: 3, event_type: 134217729, digest: "", event: "compose-hash", event_payload: composeHash },
    { imr: 3, event_type: 134217729, digest: "", event: "key-provider", event_payload: keyProvider },
  ];
  const rtmr3 = replayRtmr3(events);

  // Build the 584-byte TD report body.
  const body = Buffer.alloc(QUOTE_BODY_LEN);
  // tdAttributes [120,128) — debug off
  // xfam [128,136)
  Buffer.from("e702060000000000", "hex").copy(body, 128);
  mrtd.copy(body, 136); // mrTd [136,184)
  // mrConfig [184,232) = 0x01 ‖ sha256(app_compose) ‖ zero padding
  body[184] = 0x01;
  Buffer.from(composeHash, "hex").copy(body, 185);
  // mrOwner [232,280) and mrOwnerConfig [280,328) stay zero
  rtmr3.copy(body, 472); // rtmr3 [472,520)
  // report_data [520,584) = addr(32) ‖ nonce(32); address right-aligned in its
  // 32-byte word (ABI convention): 12 zero bytes ‖ 20-byte address.
  Buffer.from(address.slice(2), "hex").copy(body, 532); // [532,552), low 20 bytes
  Buffer.from(nonce, "hex").copy(body, 552);

  const header = Buffer.alloc(QUOTE_HEADER_LEN);
  header.writeUInt16LE(4, 0);
  header.writeUInt32LE(0x81, 4);
  const quote = Buffer.concat([header, body]);

  const response: AttestationResponse = {
    quote: quote.toString("base64"),
    event_log: JSON.stringify(events),
    signing_address: address,
    session_sig: signBind(secretKey, nonce),
    info: {
      app_id: "0x" + appId,
      instance_id: "instance-xyz",
      compose_hash: "sha256:" + composeHash,
      app_compose: appCompose,
      image_digest: "sha256:" + imageDigest,
      version: "1.0.0",
      tcb_info: { tdx_version: "1.5" },
    },
  };

  const expected: ExpectedPinSet[] = [
    {
      appId,
      composeHash,
      imageDigest,
      mrtd: mrtd.toString("hex"),
      keyProvider,
    },
  ];

  const deps: VerifierDeps = {
    verifyQuote: vi.fn<QuoteVerifyFn>(async () => ({
      status: "UpToDate",
      advisoryIds: [],
    })),
    now: () => new Date("2026-06-02T12:00:00.000Z"),
  };

  return {
    params: { response, nonce, expected, tcbPolicy: ["UpToDate"] },
    deps,
    secretKey,
    address,
    nonce,
    appId,
    keyProvider,
    composeHash,
    imageDigest,
    mrtd,
    events,
    appCompose,
  };
}

// Re-encode a (possibly mutated) base64 quote so its byte content is changed.
function patchQuoteBody(
  base64Quote: string,
  mutate: (body: Buffer) => void,
): string {
  const buf = Buffer.from(base64Quote, "base64");
  const body = buf.subarray(QUOTE_HEADER_LEN, QUOTE_HEADER_LEN + QUOTE_BODY_LEN);
  mutate(body);
  return buf.toString("base64");
}

describe("verifyAttestation", () => {
  it("returns Verified for a known-good fixture and populates measurements", async () => {
    const f = buildFixture();
    const result = await verifyAttestation(f.params, f.deps);

    expect(result.status).toBe(AttestationStatus.Verified);
    expect(result.reason).toBeUndefined();
    expect(result.nonceEchoed).toBe(true);
    expect(result.signerBound).toBe(true);
    expect(result.verifiedAt).toBe("2026-06-02T12:00:00.000Z");

    expect(result.measurements.appId).toBe(f.appId);
    expect(result.measurements.keyProvider).toBe(f.keyProvider);
    expect(result.measurements.composeHash).toBe(f.composeHash);
    expect(result.measurements.imageDigest).toBe(f.imageDigest);
    expect(result.measurements.mrtd).toBe(f.mrtd.toString("hex"));

    expect(result.expected.appId).toBe(f.appId);
    expect(result.tcb?.status).toBe("UpToDate");
    expect(result.tcb?.tdxVersion).toBe("1.5");
    expect(result.quoteFingerprint).toBeTruthy();
    expect(f.deps.verifyQuote).toHaveBeenCalledOnce();
  });

  it("accepts a hex-encoded quote as well as base64", async () => {
    const f = buildFixture();
    const hex = Buffer.from(f.params.response.quote, "base64").toString("hex");
    f.params.response.quote = hex;
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Verified);
  });

  it("accepts a session_sig whose recovery byte uses the 27/28 convention", async () => {
    const f = buildFixture();
    f.params.response.session_sig = signBind(f.secretKey, f.nonce, true);
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Verified);
    expect(result.signerBound).toBe(true);
  });

  it("matches against any active pin-set (Decision G current+next)", async () => {
    const f = buildFixture();
    const decoy: ExpectedPinSet = {
      appId: "99".repeat(20),
      composeHash: "ee".repeat(32),
      imageDigest: "ff".repeat(32),
      mrtd: "dd".repeat(48),
    };
    f.params.expected = [decoy, f.params.expected[0]];
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Verified);
  });

  // --- Step 1: liveness / nonce -------------------------------------------
  it("fails with NonceMismatch when the echoed nonce differs (T3)", async () => {
    const f = buildFixture();
    f.params.nonce = "ff".repeat(32);
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.reason).toBe(AttestationFailureReason.NonceMismatch);
    expect(result.nonceEchoed).toBe(false);
  });

  // --- Step 2: signer binding ---------------------------------------------
  it("fails with SignerMismatch when session_sig is from another key (T4)", async () => {
    const f = buildFixture();
    const otherKey = secp256k1.utils.randomSecretKey();
    f.params.response.session_sig = signBind(otherKey, f.nonce);
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.reason).toBe(AttestationFailureReason.SignerMismatch);
    expect(result.signerBound).toBe(false);
    expect(result.nonceEchoed).toBe(true);
  });

  it("fails with SignerMismatch when report_data does not bind the address", async () => {
    const f = buildFixture();
    f.params.response.quote = patchQuoteBody(f.params.response.quote, (body) => {
      body[532] ^= 0xff; // corrupt first byte of the embedded address
    });
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.reason).toBe(AttestationFailureReason.SignerMismatch);
    expect(result.signerBound).toBe(false);
  });

  it("fails with SignerMismatch on a malformed session_sig (no uncaught throw)", async () => {
    const f = buildFixture();
    f.params.response.session_sig = "0xdead";
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.reason).toBe(AttestationFailureReason.SignerMismatch);
  });

  // --- Step 3: signature + TCB --------------------------------------------
  it("fails with BadSignature when dcap-qvl rejects the quote (T1)", async () => {
    const f = buildFixture();
    f.deps.verifyQuote = vi.fn<QuoteVerifyFn>(async () => {
      throw new Error("quote signature invalid");
    });
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.reason).toContain(AttestationFailureReason.BadSignature);
    expect(result.failureReason).toBe(AttestationFailureReason.BadSignature);
  });

  it("fails with CollateralUnavailable, not BadSignature, when the collateral fetch fails", async () => {
    const f = buildFixture();
    f.deps.verifyQuote = vi.fn<QuoteVerifyFn>(async () => {
      throw new CollateralFetchError("pccs.example", new Error("fetch failed"));
    });
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.failureReason).toBe(AttestationFailureReason.CollateralUnavailable);
    // The string keeps the transport prefix wisp-desktop already maps and every
    // support grep already matches; the typed field carries the precision.
    expect(result.reason).toMatch(
      /^attestation_unreachable: collateral fetch failed \(pccs\.example\): /,
    );
    expect(result.reason).toContain("fetch failed");
  });

  it("fails with VerifierError, not BadSignature, when dcap-qvl fails to load", async () => {
    const f = buildFixture();
    f.deps.verifyQuote = vi.fn<QuoteVerifyFn>(async () => {
      throw new VerifierLoadError(new Error("ENOENT: dcap-qvl-web_bg.wasm"));
    });
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.failureReason).toBe(AttestationFailureReason.VerifierError);
    expect(result.reason).toBe(
      "verifier_error: dcap-qvl failed to load: ENOENT: dcap-qvl-web_bg.wasm",
    );
  });

  it("names a cause when the quote verifier rejects with a non-Error value", async () => {
    const f = buildFixture();
    f.deps.verifyQuote = vi.fn<QuoteVerifyFn>(async () => {
      throw { code: "InvalidSignature" };
    });
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.failureReason).toBe(AttestationFailureReason.BadSignature);
    expect(result.reason).toContain("InvalidSignature");
    expect(result.reason).not.toContain("undefined");
  });

  it("fails with TcbOutdated when status is not allowed by policy", async () => {
    const f = buildFixture();
    f.deps.verifyQuote = vi.fn<QuoteVerifyFn>(async () => ({
      status: "OutOfDate",
      advisoryIds: ["INTEL-SA-00001"],
    }));
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.reason).toBe(AttestationFailureReason.TcbOutdated);
    expect(result.tcb?.status).toBe("OutOfDate");
  });

  it("rejects SWHardeningNeeded under the default policy", async () => {
    const f = buildFixture();
    f.deps.verifyQuote = vi.fn<QuoteVerifyFn>(async () => ({
      status: "SWHardeningNeeded",
    }));
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.reason).toBe(AttestationFailureReason.TcbOutdated);
  });

  it("allows SWHardeningNeeded when policy permits and logs loudly", async () => {
    const f = buildFixture();
    const logger = vi.fn();
    f.deps.logger = logger;
    f.params.tcbPolicy = ["UpToDate", "SWHardeningNeeded"];
    f.deps.verifyQuote = vi.fn<QuoteVerifyFn>(async () => ({
      status: "SWHardeningNeeded",
    }));
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Verified);
    expect(logger).toHaveBeenCalled();
  });

  // --- Step 4: hardware policy --------------------------------------------
  it("fails with DebugMode when the TD debug flag is set", async () => {
    const f = buildFixture();
    f.params.response.quote = patchQuoteBody(f.params.response.quote, (body) => {
      body[120] |= 0x01; // tdAttributes byte 0, bit 0 = DEBUG
    });
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.reason).toBe(AttestationFailureReason.DebugMode);
  });

  it("fails with MrOwnerNonZero when mr_owner is non-zero", async () => {
    const f = buildFixture();
    f.params.response.quote = patchQuoteBody(f.params.response.quote, (body) => {
      body[232] = 0x01; // first byte of mr_owner
    });
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.reason).toBe(AttestationFailureReason.MrOwnerNonZero);
  });

  it("fails with MrOwnerNonZero when mr_owner_config is non-zero", async () => {
    const f = buildFixture();
    f.params.response.quote = patchQuoteBody(f.params.response.quote, (body) => {
      body[280] = 0x01; // first byte of mr_owner_config
    });
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.reason).toBe(AttestationFailureReason.MrOwnerNonZero);
  });

  // --- Step 5: RTMR3 replay -----------------------------------------------
  it("fails with EventLogMismatch when the event log is tampered", async () => {
    const f = buildFixture();
    const tampered = f.events.map((e) => ({ ...e }));
    // Forge the app-id payload: its digest is re-derived from the payload, so the
    // RTMR3 replay no longer matches the Intel-signed register.
    tampered[2].event_payload = "00".repeat(12) + "dead00beef000000";
    f.params.response.event_log = JSON.stringify(tampered);
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.reason).toBe(AttestationFailureReason.EventLogMismatch);
  });

  it("fails with EventLogMismatch when a payload is not whole hex bytes, even if pinned", async () => {
    // A lenient decoder drops the trailing nibble, so the replay would match the
    // measured bytes while the payload string read as the app id says otherwise.
    const f = buildFixture();
    const forged = f.events.map((e) => ({ ...e }));
    forged[2].event_payload = f.appId + "f";
    f.params.response.event_log = JSON.stringify(forged);
    f.params.expected = [{ ...f.params.expected[0], appId: f.appId + "f" }];
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.reason).toBe(AttestationFailureReason.EventLogMismatch);
  });

  it("extracts app_id and key_provider from the replayed event log", async () => {
    const f = buildFixture();
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.measurements.appId).toBe(f.appId);
    expect(result.measurements.keyProvider).toBe(f.keyProvider);
  });

  // --- Step 6: compose-hash recompute -------------------------------------
  it("fails with ComposeHashMismatch when app_compose is tampered", async () => {
    const f = buildFixture();
    // Change app_compose but leave the (now stale) compose_hash in info.
    f.params.response.info.app_compose = f.appCompose.replace(
      "wisp-proxy",
      "evil-proxy",
    );
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.reason).toBe(AttestationFailureReason.ComposeHashMismatch);
  });

  // --- Step 7: pinned-identity match (T2) ---------------------------------
  it("fails with MeasurementMismatch when the pinned appId differs", async () => {
    const f = buildFixture();
    f.params.expected[0].appId = "00".repeat(20);
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.reason).toBe(AttestationFailureReason.MeasurementMismatch);
  });

  it("fails with MeasurementMismatch when the pinned composeHash differs", async () => {
    const f = buildFixture();
    f.params.expected[0].composeHash = "ab".repeat(32);
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.reason).toBe(AttestationFailureReason.MeasurementMismatch);
  });

  it("fails with MeasurementMismatch when the pinned imageDigest differs", async () => {
    const f = buildFixture();
    f.params.expected[0].imageDigest = "cd".repeat(32);
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.reason).toBe(AttestationFailureReason.MeasurementMismatch);
  });

  it("fails with MeasurementMismatch when the pinned MRTD differs", async () => {
    const f = buildFixture();
    f.params.expected[0].mrtd = "00".repeat(48);
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.reason).toBe(AttestationFailureReason.MeasurementMismatch);
  });

  it("fails with MeasurementMismatch when the pinned keyProvider differs", async () => {
    const f = buildFixture();
    f.params.expected[0].keyProvider = "22".repeat(20);
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.reason).toBe(AttestationFailureReason.MeasurementMismatch);
  });

  // --- Malformed input -----------------------------------------------------
  it("fails with MalformedQuote on a too-short quote and never throws", async () => {
    const f = buildFixture();
    f.params.response.quote = Buffer.alloc(100).toString("base64");
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.reason).toBe(AttestationFailureReason.MalformedQuote);
  });

  it.each([
    ["a TDX v5 quote", 5, 0x81],
    ["an SGX v3 quote", 3, 0x00],
    ["a TDX quote of an unknown version", 6, 0x81],
  ])("fails with MalformedQuote on %s, before any quote check", async (_, version, teeType) => {
    const f = buildFixture();
    const quote = Buffer.from(f.params.response.quote, "base64");
    quote.writeUInt16LE(version, 0);
    quote.writeUInt32LE(teeType, 4);
    f.params.response.quote = quote.toString("base64");
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.reason).toBe(AttestationFailureReason.MalformedQuote);
    expect(result.nonceEchoed).toBe(false);
    expect(f.deps.verifyQuote).not.toHaveBeenCalled();
  });

  it("classifies and names an unexpected throw as VerifierError", async () => {
    const f = buildFixture();
    f.deps.now = () => {
      throw "clock unavailable"; // a non-Error, as the defensive catch must survive
    };
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.failureReason).toBe(AttestationFailureReason.VerifierError);
    expect(result.reason).toBe(
      `${AttestationFailureReason.VerifierError}: clock unavailable`,
    );
  });

  it("fails (never throws) when the event log is not parseable", async () => {
    const f = buildFixture();
    f.params.response.event_log = "}{not json";
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
  });

  it("treats the address comparison as case-insensitive", async () => {
    const f = buildFixture();
    f.params.response.signing_address =
      f.params.response.signing_address.toUpperCase().replace("0X", "0x");
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Verified);
  });

  // --- The typed discriminant ----------------------------------------------
  // A `Failed` result carrying no `failureReason` is not transient, so a branch
  // that forgets the field silently blocks the gate for the full re-attest
  // interval. Every branch that can fail is listed here.
  const failureBranches: Array<[AttestationFailureReason, (f: Fixture) => void]> = [
    [
      AttestationFailureReason.MalformedQuote,
      (f) => {
        f.params.response.quote = Buffer.alloc(100).toString("base64");
      },
    ],
    [
      AttestationFailureReason.NonceMismatch,
      (f) => {
        f.params.nonce = "ff".repeat(32);
      },
    ],
    [
      AttestationFailureReason.SignerMismatch,
      (f) => {
        f.params.response.session_sig = signBind(secp256k1.utils.randomSecretKey(), f.nonce);
      },
    ],
    [
      AttestationFailureReason.BadSignature,
      (f) => {
        f.deps.verifyQuote = async () => {
          throw new Error("quote signature invalid");
        };
      },
    ],
    [
      AttestationFailureReason.CollateralUnavailable,
      (f) => {
        f.deps.verifyQuote = async () => {
          throw new CollateralFetchError("pccs.example", new Error("fetch failed"));
        };
      },
    ],
    [
      AttestationFailureReason.TcbOutdated,
      (f) => {
        f.deps.verifyQuote = async () => ({ status: "OutOfDate" });
      },
    ],
    [
      AttestationFailureReason.DebugMode,
      (f) => {
        f.params.response.quote = patchQuoteBody(f.params.response.quote, (body) => {
          body[120] |= 0x01;
        });
      },
    ],
    [
      AttestationFailureReason.MrOwnerNonZero,
      (f) => {
        f.params.response.quote = patchQuoteBody(f.params.response.quote, (body) => {
          body[232] = 0x01;
        });
      },
    ],
    [
      AttestationFailureReason.HardwarePolicy,
      (f) => {
        f.params.hardwarePolicy = { allowedXfam: "00".repeat(8) };
      },
    ],
    [
      AttestationFailureReason.EventLogMismatch,
      (f) => {
        f.params.response.event_log = "}{not json";
      },
    ],
    [
      AttestationFailureReason.ComposeHashMismatch,
      (f) => {
        f.params.response.info.app_compose = f.appCompose.replace("wisp-proxy", "evil-proxy");
      },
    ],
    [
      AttestationFailureReason.MeasurementMismatch,
      (f) => {
        f.params.expected[0].appId = "00".repeat(20);
      },
    ],
    [
      AttestationFailureReason.VerifierError,
      (f) => {
        f.deps.now = () => {
          throw new Error("clock unavailable");
        };
      },
    ],
  ];

  it.each(failureBranches)(
    "stamps failureReason %s on the Failed result",
    async (expectedReason, mutate) => {
      const f = buildFixture();
      mutate(f);
      const result = await verifyAttestation(f.params, f.deps);
      expect(result.status).toBe(AttestationStatus.Failed);
      expect(result.failureReason).toBe(expectedReason);
      expect(result.reason).not.toContain("undefined");
    },
  );

  it("turns a stalled collateral fetch into a result, never a throw", async () => {
    vi.useFakeTimers();
    try {
      const f = buildFixture();
      const qvl: DcapQvlWithCollateral = {
        ...quoteParser,
        getCollateral: () => new Promise<never>(() => {}),
        verify: () => ({ status: "UpToDate" }),
      };
      f.deps.verifyQuote = makeCollateralVerifier(
        qvl,
        "https://pccs.example/tdx/certification/v4",
      );

      const settled = verifyAttestation(f.params, f.deps);
      await vi.advanceTimersByTimeAsync(COLLATERAL_TIMEOUT_MS);
      const result = await settled;

      expect(result.status).toBe(AttestationStatus.Failed);
      expect(result.failureReason).toBe(AttestationFailureReason.CollateralUnavailable);
      expect(result.reason).toContain("pccs.example");
      expect(result.reason).toContain(`${COLLATERAL_TIMEOUT_MS}ms`);
    } finally {
      vi.useRealTimers();
    }
  });

  it("does not call the expensive quote verifier when a cheap check fails", async () => {
    const f = buildFixture();
    f.params.nonce = "ff".repeat(32); // step 1 fails
    await verifyAttestation(f.params, f.deps);
    expect(f.deps.verifyQuote).not.toHaveBeenCalled();
  });

  it("does not fetch collateral for a replayed nonce or an unbound signer", async () => {
    const replayed = (f: Fixture) => {
      f.params.nonce = "ff".repeat(32);
    };
    const unbound = (f: Fixture) => {
      f.params.response.session_sig = signBind(secp256k1.utils.randomSecretKey(), f.nonce);
    };
    for (const mutate of [replayed, unbound]) {
      const f = buildFixture();
      mutate(f);
      const getCollateral = vi.fn<DcapQvlWithCollateral["getCollateral"]>();
      f.deps.verifyQuote = makeCollateralVerifier(
        { ...quoteParser, getCollateral, verify: () => ({ status: "UpToDate" }) },
        "https://pccs.example/tdx/certification/v4",
      );
      const result = await verifyAttestation(f.params, f.deps);
      expect(result.status).toBe(AttestationStatus.Failed);
      expect(getCollateral).not.toHaveBeenCalled();
    }
  });
});

// ---------------------------------------------------------------------------
// Caller-supplied report data binding: the quote carries a value the caller can
// compute (an Embed handshake's key hash) in report_data[0..32], and the
// response has no signing_address or session_sig.
// ---------------------------------------------------------------------------

describe("verifyAttestation with a caller-supplied report data binding", () => {
  function buildBoundFixture() {
    const f = buildFixture();
    const binding = Uint8Array.from({ length: 32 }, (_, i) => 0xc0 + i);
    const { signing_address: _a, session_sig: _s, ...response } = f.params.response;
    response.quote = patchQuoteBody(response.quote, (body) => {
      Buffer.from(binding).copy(body, 520);
    });
    const params: BoundVerifyParams = { ...f.params, response, reportDataBinding: binding };
    return { ...f, params, binding };
  }

  it("verifies a quote whose report_data[0..32] equals it, without signing_address and session_sig", async () => {
    const f = buildBoundFixture();
    const result = await verifyAttestation(f.params, f.deps);

    expect(result.reason).toBeUndefined();
    expect(result.status).toBe(AttestationStatus.Verified);
    expect(result.nonceEchoed).toBe(true);
    expect(result.signerBound).toBe(false);
    expect(result.measurements.appId).toBe(f.appId);
    expect(f.deps.verifyQuote).toHaveBeenCalledOnce();
  });

  it("fails for the same response when the caller passes no binding", async () => {
    const f = buildBoundFixture();
    const { reportDataBinding: _b, ...unbound } = f.params;
    // The types forbid this call; a caller that drops the binding at runtime
    // must still not get an unsigned response verified.
    const result = await verifyAttestation(unbound as unknown as VerifyParams, f.deps);

    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.signerBound).toBe(false);
  });

  it("fails with ReportDataMismatch, before the quote verifier, when report_data[0..32] differs", async () => {
    const f = buildBoundFixture();
    f.params.reportDataBinding = f.binding.map((b, i) => (i === 31 ? b ^ 0x01 : b));
    const result = await verifyAttestation(f.params, f.deps);

    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.failureReason).toBe(AttestationFailureReason.ReportDataMismatch);
    expect(result.reason).toBe("report_data_mismatch");
    expect(result.nonceEchoed).toBe(true);
    expect(f.deps.verifyQuote).not.toHaveBeenCalled();
  });

  it("fails with ReportDataMismatch for a proxy quote, however validly signed", async () => {
    const f = buildFixture();
    const result = await verifyAttestation(
      { ...f.params, reportDataBinding: Uint8Array.from({ length: 32 }, (_, i) => 0xc0 + i) },
      f.deps,
    );
    expect(result.failureReason).toBe(AttestationFailureReason.ReportDataMismatch);
  });

  it.each([
    ["a prefix of the report data", (b: Uint8Array) => b.subarray(0, 31)],
    ["empty", () => new Uint8Array(0)],
    ["the whole 64-byte report data", (b: Uint8Array) => Uint8Array.from([...b, ...b])],
    ["hex text instead of bytes", (b: Uint8Array) => Buffer.from(b).toString("hex")],
    ["null", () => null],
  ])("fails with ReportDataMismatch when the binding is %s", async (_label, wrong) => {
    const f = buildBoundFixture();
    f.params.reportDataBinding = wrong(f.binding) as Uint8Array;
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.status).toBe(AttestationStatus.Failed);
    expect(result.failureReason).toBe(AttestationFailureReason.ReportDataMismatch);
  });

  it("still checks the nonce", async () => {
    const f = buildBoundFixture();
    f.params.nonce = "ff".repeat(32);
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.failureReason).toBe(AttestationFailureReason.NonceMismatch);
  });

  it("still checks the pinned identity", async () => {
    const f = buildBoundFixture();
    f.params.expected = [{ ...f.params.expected[0], appId: "00".repeat(20) }];
    const result = await verifyAttestation(f.params, f.deps);
    expect(result.failureReason).toBe(AttestationFailureReason.MeasurementMismatch);
  });
});
