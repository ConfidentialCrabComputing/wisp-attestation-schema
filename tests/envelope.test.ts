import { describe, it, expect } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  SignedEnvelopeSchema,
  SignedPinsError,
  SignedPinsErrorKind,
  verifySignedExpectedDocument,
  toEd25519PublicKeyPem,
  type SignedEnvelope,
} from "../src/index.js";

// A minimal, schema-valid expected document with a version + issuedAt.
function makeDoc(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schemaVersion: 1,
    version: 3,
    issuedAt: "2026-06-02T12:00:00.000Z",
    pinSets: [
      {
        label: "current",
        active: true,
        appId: "00".repeat(12) + "a1b2c3d4e5f60718",
        composeHash: "ab".repeat(32),
        imageDigest: "cd".repeat(32),
        mrtd: "ef".repeat(48),
        keyProvider: "11".repeat(20),
      },
    ],
    ...overrides,
  };
}

const toBase64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const utf8 = (text: string) => new TextEncoder().encode(text);

/** The 12-byte Ed25519 SubjectPublicKeyInfo DER prefix (RFC 8410). */
const SPKI_PREFIX = Uint8Array.from([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

interface Keys {
  privateKey: Uint8Array;
  publicPem: string;
  publicRawBase64: string;
}

function makeKeys(): Keys {
  const privateKey = ed25519.utils.randomSecretKey();
  const raw = ed25519.getPublicKey(privateKey);
  const der = new Uint8Array([...SPKI_PREFIX, ...raw]);
  const publicPem = `-----BEGIN PUBLIC KEY-----\n${toBase64(der)}\n-----END PUBLIC KEY-----\n`;
  return { privateKey, publicPem, publicRawBase64: toBase64(raw) };
}

/**
 * Sign over the exact JSON bytes — the same convention the proxy's `sign-pins.ts`
 * uses. This local helper lets the package round-trip sign → verify standalone,
 * replacing the agent's `tests/scripts/sign-pins.test.ts` round-trip.
 */
function signEnvelope(
  doc: unknown,
  privateKey: Uint8Array,
  keyId?: string,
): SignedEnvelope {
  const bytes = utf8(JSON.stringify(doc));
  const envelope: SignedEnvelope = {
    payload: toBase64(bytes),
    signature: toBase64(ed25519.sign(bytes, privateKey)),
  };
  if (keyId) envelope.keyId = keyId;
  return envelope;
}

describe("SignedEnvelopeSchema", () => {
  it("accepts a well-formed envelope (keyId optional)", () => {
    expect(
      SignedEnvelopeSchema.safeParse({ payload: "AA==", signature: "BB==" }).success,
    ).toBe(true);
    expect(
      SignedEnvelopeSchema.safeParse({ payload: "AA==", signature: "BB==", keyId: "v1" })
        .success,
    ).toBe(true);
  });

  it("rejects an envelope missing payload or signature", () => {
    expect(SignedEnvelopeSchema.safeParse({ signature: "BB==" }).success).toBe(false);
    expect(SignedEnvelopeSchema.safeParse({ payload: "AA==" }).success).toBe(false);
  });
});

describe("toEd25519PublicKeyPem", () => {
  it("passes a PEM through unchanged (trimmed)", () => {
    const { publicPem } = makeKeys();
    expect(toEd25519PublicKeyPem("  " + publicPem + "  ")).toBe(publicPem.trim());
  });

  it("wraps a raw 32-byte base64 key into an equivalent SPKI PEM", () => {
    const { privateKey, publicPem, publicRawBase64 } = makeKeys();
    const wrapped = toEd25519PublicKeyPem(publicRawBase64);
    // The wrapped PEM must verify a signature the same as the original PEM.
    const doc = makeDoc();
    const envelope = signEnvelope(doc, privateKey);
    expect(() => verifySignedExpectedDocument(envelope, wrapped)).not.toThrow();
    expect(() => verifySignedExpectedDocument(envelope, publicPem)).not.toThrow();
  });

  it("throws on input that is neither a PEM nor a 32-byte base64 key", () => {
    expect(() => toEd25519PublicKeyPem("not-a-key")).toThrow();
    expect(() => toEd25519PublicKeyPem(toBase64(new Uint8Array(31)))).toThrow();
  });

  it("throws on a PEM that is not an Ed25519 SPKI public key", () => {
    const { privateKey } = makeKeys();
    // PKCS#8 Ed25519 private key (RFC 8410): prefix + the 32-byte seed.
    const pkcs8 = new Uint8Array([
      0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
      0x04, 0x20, ...privateKey,
    ]);
    const privatePem = `-----BEGIN PRIVATE KEY-----\n${toBase64(pkcs8)}\n-----END PRIVATE KEY-----\n`;
    expect(() => toEd25519PublicKeyPem(privatePem)).toThrow(/not an Ed25519 SPKI public key/);
    const wrongLength = `-----BEGIN PUBLIC KEY-----\n${toBase64(new Uint8Array(44))}\n-----END PUBLIC KEY-----`;
    expect(() => toEd25519PublicKeyPem(wrongLength)).toThrow();
  });
});

describe("verifySignedExpectedDocument", () => {
  it("round-trips a signed document (sign over exact bytes → verify)", () => {
    const { privateKey, publicPem } = makeKeys();
    const envelope = signEnvelope(makeDoc(), privateKey, "v1");
    expect(envelope.keyId).toBe("v1");
    const doc = verifySignedExpectedDocument(envelope, publicPem);
    expect(doc.version).toBe(3);
    expect(doc.pinSets).toHaveLength(1);
  });

  it("throws MalformedEnvelope when the envelope shape is wrong", () => {
    const { publicPem } = makeKeys();
    try {
      verifySignedExpectedDocument({ nope: true }, publicPem);
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(SignedPinsError);
      expect((err as SignedPinsError).kind).toBe(SignedPinsErrorKind.MalformedEnvelope);
    }
  });

  it("throws BadSignature when the payload is tampered after signing", () => {
    const { privateKey, publicPem } = makeKeys();
    const envelope = signEnvelope(makeDoc(), privateKey);
    const tampered: SignedEnvelope = {
      ...envelope,
      payload: toBase64(utf8(JSON.stringify(makeDoc({ version: 99 })))),
    };
    try {
      verifySignedExpectedDocument(tampered, publicPem);
      expect.unreachable();
    } catch (err) {
      expect((err as SignedPinsError).kind).toBe(SignedPinsErrorKind.BadSignature);
    }
  });

  it("throws BadSignature when verified against the wrong public key", () => {
    const a = makeKeys();
    const b = makeKeys();
    const envelope = signEnvelope(makeDoc(), a.privateKey);
    expect(() => verifySignedExpectedDocument(envelope, b.publicPem)).toThrowError(
      SignedPinsError,
    );
  });

  it("throws SchemaInvalid when a validly-signed payload is not JSON", () => {
    const { privateKey, publicPem } = makeKeys();
    const bytes = utf8("this is not json");
    const envelope: SignedEnvelope = {
      payload: toBase64(bytes),
      signature: toBase64(ed25519.sign(bytes, privateKey)),
    };
    try {
      verifySignedExpectedDocument(envelope, publicPem);
      expect.unreachable();
    } catch (err) {
      expect((err as SignedPinsError).kind).toBe(SignedPinsErrorKind.SchemaInvalid);
    }
  });

  it("throws SchemaInvalid when a validly-signed payload violates the schema", () => {
    const { privateKey, publicPem } = makeKeys();
    const bad = makeDoc({ pinSets: [{ active: true, appId: "x", composeHash: "y", imageDigest: "z", mrtd: "00" }] });
    const envelope = signEnvelope(bad, privateKey);
    try {
      verifySignedExpectedDocument(envelope, publicPem);
      expect.unreachable();
    } catch (err) {
      expect((err as SignedPinsError).kind).toBe(SignedPinsErrorKind.SchemaInvalid);
    }
  });
});
