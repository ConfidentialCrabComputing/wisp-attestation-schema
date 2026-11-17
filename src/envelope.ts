/**
 * The signed-envelope format + Ed25519-over-exact-bytes verification — the trust
 * core both the proxy's signer (self-verify before publishing) and the agent's
 * verifier (on fetch and on cache-replay) run.
 *
 * Signing is over the *exact payload bytes*: the envelope carries
 * `payload = base64(JSON bytes)` and `signature = base64(ed25519 over those
 * bytes)`. We verify the signature over the decoded bytes and then `JSON.parse`
 * the very same bytes — there is no JSON re-serialization between the two, so no
 * canonicalization pitfall can let a tampered doc through.
 *
 * Moved verbatim from wisp-agent's `kernel/attestation/signed-pins.ts`. The
 * agent-only fetch path (`fetchSignedExpected`, the timeout, the root-of-trust
 * constants) deliberately stays in the agent — only the format + verify live here.
 *
 * Fail-closed: every failure throws a {@link SignedPinsError}; the agent's
 * refresher maps that to "keep the current pins" and never widens the accepted set.
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { z } from "zod";
import { concatBytes, equalBytes, fromBase64, hexToBytes, toBase64 } from "./bytes.js";
import { parseExpectedDocument, type ExpectedDocument } from "./document.js";

/** The 12-byte Ed25519 SubjectPublicKeyInfo DER prefix (RFC 8410). */
const ED25519_SPKI_PREFIX = hexToBytes("302a300506032b6570032100");

export enum SignedPinsErrorKind {
  MalformedEnvelope = "malformed_envelope",
  BadSignature = "bad_signature",
  SchemaInvalid = "schema_invalid",
  Rollback = "rollback",
  Stale = "stale",
  Transport = "transport",
}

/** A loud, classifiable failure so the refresher can log the cause and hold. */
export class SignedPinsError extends Error {
  readonly kind: SignedPinsErrorKind;
  constructor(kind: SignedPinsErrorKind, message: string) {
    super(message);
    this.name = "SignedPinsError";
    this.kind = kind;
  }
}

export const SignedEnvelopeSchema = z.object({
  /** base64 of the exact JSON document bytes the signature covers. */
  payload: z.string().min(1),
  /** base64 of the Ed25519 signature over the decoded payload bytes. */
  signature: z.string().min(1),
  /** optional signing-key id, for future non-flag-day rotation. */
  keyId: z.string().optional(),
});

export type SignedEnvelope = z.infer<typeof SignedEnvelopeSchema>;

/**
 * Accept either a full SPKI PEM or a raw 32-byte base64 Ed25519 key, returning a
 * SPKI PEM. Wrapping a raw key keeps the embedded constant and test fixtures
 * compact. Throws on anything that is neither, including a PEM that is not an
 * Ed25519 SPKI public key (a private key, another algorithm), so a key the
 * verifier would refuse is refused here, at configuration time.
 */
export function toEd25519PublicKeyPem(input: string): string {
  const trimmed = input.trim();
  if (trimmed.includes("-----BEGIN")) {
    ed25519KeyFromPem(trimmed);
    return trimmed;
  }
  let raw: Uint8Array | undefined;
  try {
    raw = fromBase64(trimmed);
  } catch {
    // reported below, with the length check's message
  }
  if (raw?.length !== 32) {
    throw new Error(
      "expected an Ed25519 public key as a SPKI PEM or a raw 32-byte base64 string",
    );
  }
  const der = concatBytes(ED25519_SPKI_PREFIX, raw);
  return `-----BEGIN PUBLIC KEY-----\n${toBase64(der)}\n-----END PUBLIC KEY-----\n`;
}

/** The raw 32-byte key of an Ed25519 SPKI PEM; throws on any other key or shape. */
function ed25519KeyFromPem(pem: string): Uint8Array {
  const body = pem
    .replace(/-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----/g, "")
    .replace(/\s+/g, "");
  const der = fromBase64(body);
  const prefix = der.subarray(0, ED25519_SPKI_PREFIX.length);
  if (der.length !== ED25519_SPKI_PREFIX.length + 32 || !equalBytes(prefix, ED25519_SPKI_PREFIX)) {
    throw new Error("not an Ed25519 SPKI public key");
  }
  return der.subarray(ED25519_SPKI_PREFIX.length);
}

/**
 * Verify an envelope's signature and return the parsed expected document.
 *
 * Order: parse the envelope shape → verify Ed25519 over the decoded payload
 * bytes → JSON.parse those same bytes → schema-validate. Each failure maps to a
 * distinct {@link SignedPinsErrorKind}. Used both by the agent's live fetch and by
 * the proxy's signer self-verify.
 */
export function verifySignedExpectedDocument(
  envelope: unknown,
  publicKeyPem: string,
): ExpectedDocument {
  const parsed = SignedEnvelopeSchema.safeParse(envelope);
  if (!parsed.success) {
    throw new SignedPinsError(
      SignedPinsErrorKind.MalformedEnvelope,
      "signed-pins envelope is missing payload/signature",
    );
  }

  let payloadBytes: Uint8Array;
  let signatureOk = false;
  try {
    payloadBytes = fromBase64(parsed.data.payload);
    const signature = fromBase64(parsed.data.signature);
    // zip215: false is RFC 8032's strict verification, the rule OpenSSL — the
    // proxy's signer and this package's former verifier — applies.
    signatureOk = ed25519.verify(signature, payloadBytes, ed25519KeyFromPem(publicKeyPem), {
      zip215: false,
    });
  } catch (err) {
    throw new SignedPinsError(
      SignedPinsErrorKind.BadSignature,
      `signed-pins signature could not be verified: ${(err as Error).message}`,
    );
  }
  if (!signatureOk) {
    throw new SignedPinsError(
      SignedPinsErrorKind.BadSignature,
      "signed-pins signature does not match the payload",
    );
  }

  let raw: unknown;
  try {
    raw = JSON.parse(new TextDecoder().decode(payloadBytes));
  } catch {
    throw new SignedPinsError(
      SignedPinsErrorKind.SchemaInvalid,
      "signed-pins payload is not valid JSON",
    );
  }

  try {
    return parseExpectedDocument(raw);
  } catch (err) {
    throw new SignedPinsError(
      SignedPinsErrorKind.SchemaInvalid,
      `signed-pins payload failed schema validation: ${(err as Error).message}`,
    );
  }
}
