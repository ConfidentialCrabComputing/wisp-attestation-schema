import { describe, it, expect } from "vitest";
import {
  generateKeyPairSync,
  sign as cryptoSign,
  type KeyObject,
} from "node:crypto";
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

interface Keys {
  privateKey: KeyObject;
  publicPem: string;
  publicRawBase64: string;
}

function makeKeys(): Keys {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const der = publicKey.export({ type: "spki", format: "der" });
  const publicRawBase64 = der.subarray(12).toString("base64");
  return { privateKey, publicPem, publicRawBase64 };
}

/**
 * Sign over the exact JSON bytes — the same convention the proxy's `sign-pins.ts`
 * uses. This local helper lets the package round-trip sign → verify standalone,
 * replacing the agent's `tests/scripts/sign-pins.test.ts` round-trip.
 */
function signEnvelope(
  doc: unknown,
  privateKey: KeyObject,
  keyId?: string,
): SignedEnvelope {
  const bytes = Buffer.from(JSON.stringify(doc), "utf8");
  const sig = cryptoSign(null, bytes, privateKey);
  const envelope: SignedEnvelope = {
    payload: bytes.toString("base64"),
    signature: sig.toString("base64"),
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
    expect(() => toEd25519PublicKeyPem(Buffer.alloc(31).toString("base64"))).toThrow();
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
      payload: Buffer.from(JSON.stringify(makeDoc({ version: 99 }))).toString("base64"),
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
    const bytes = Buffer.from("this is not json", "utf8");
    const envelope: SignedEnvelope = {
      payload: bytes.toString("base64"),
      signature: cryptoSign(null, bytes, privateKey).toString("base64"),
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
