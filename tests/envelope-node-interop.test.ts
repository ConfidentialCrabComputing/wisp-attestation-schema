/**
 * The proxy signs pins with `node:crypto` from an OpenSSL key; the verifier must
 * accept exactly what that signer produces. Node-only: it needs the signer.
 */
import { describe, it, expect } from "vitest";
import { generateKeyPairSync, sign } from "node:crypto";
import { verifySignedExpectedDocument, toEd25519PublicKeyPem } from "../src/index.js";

const doc = {
  schemaVersion: 1,
  version: 7,
  pinSets: [
    {
      active: true,
      appId: "a1b2c3d4e5f60718",
      composeHash: "ab".repeat(32),
      imageDigest: "cd".repeat(32),
      mrtd: "ef".repeat(48),
    },
  ],
};

describe("an envelope signed by node:crypto", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const bytes = Buffer.from(JSON.stringify(doc));
  const envelope = {
    payload: bytes.toString("base64"),
    signature: sign(null, bytes, privateKey).toString("base64"),
  };

  it("verifies against its OpenSSL-exported SPKI PEM", () => {
    const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
    expect(verifySignedExpectedDocument(envelope, pem).version).toBe(7);
  });

  it("verifies against its raw 32-byte key, wrapped", () => {
    const raw = publicKey.export({ type: "spki", format: "der" }).subarray(12);
    const pem = toEd25519PublicKeyPem(raw.toString("base64"));
    expect(verifySignedExpectedDocument(envelope, pem).version).toBe(7);
  });

  it("produces a PEM node:crypto itself accepts from a raw key", () => {
    const raw = publicKey.export({ type: "spki", format: "der" }).subarray(12);
    const pem = toEd25519PublicKeyPem(raw.toString("base64"));
    expect(pem.trim()).toBe(publicKey.export({ type: "spki", format: "pem" }).toString().trim());
  });
});
