/**
 * The few byte conversions the package needs, on `Uint8Array` so that one source
 * runs in Node and in a browser (no `Buffer`). Unlike `Buffer.from`, every
 * decoder here is strict: input that is not what it claims to be throws instead
 * of decoding to some other bytes.
 */

export { bytesToHex as toHex, hexToBytes, concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";

/** Decode standard or URL-safe base64, padded or not. Throws on anything else. */
export function fromBase64(text: string): Uint8Array {
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

export function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}
