/**
 * The expected-pins **document schema** — the contract the proxy's signer writes
 * and the agent's verifier reads. This is the one definition both repos share, so
 * it can never drift between them.
 *
 * Moved verbatim from wisp-agent's `kernel/attestation/expected.ts` (no behavioral
 * change). The agent-only runtime helpers (`activePinSets`, `loadExpectedPins`,
 * `TeeMode`, …) deliberately stay in the agent — only the schema half lives here.
 */

import { z } from "zod";

// ---------------------------------------------------------------------------
// Zod schema for the bundled / override / signed document
// ---------------------------------------------------------------------------

/** A measurement of exactly `bytes` bytes, hex-encoded (allows 0x / sha256:). */
function hexBytes(bytes: number, field: string) {
  const re = new RegExp(`^[0-9a-f]{${bytes * 2}}$`, "i");
  return z
    .string()
    .trim()
    .refine((v) => re.test(v.replace(/^0x/i, "").replace(/^sha256:/i, "")), {
      message: `${field} must be ${bytes} hex-encoded bytes`,
    });
}

/** A non-empty hex identifier of unconstrained length (allows a 0x prefix). */
function hexId(field: string) {
  return z
    .string()
    .trim()
    .min(1)
    .refine((v) => /^(0x)?[0-9a-f]+$/i.test(v), {
      message: `${field} must be hex-encoded`,
    });
}

const PinSetSchema = z.object({
  /** human label for logs (e.g. "current" / "next"); not used in matching. */
  label: z.string().optional(),
  /** only active sets are handed to the verifier (Decision G). */
  active: z.boolean(),
  appId: hexId("appId"),
  composeHash: hexBytes(32, "composeHash"),
  imageDigest: hexBytes(32, "imageDigest"),
  mrtd: hexBytes(48, "mrtd"),
  keyProvider: hexId("keyProvider").optional(),
});

export const ExpectedDocumentSchema = z.object({
  schemaVersion: z.literal(1),
  /** monotonic rollback counter for the signed-pins fetch (Decision B-signed);
   * unversioned docs (legacy hard-pin overrides) default to 0. */
  version: z.number().int().nonnegative().default(0),
  /** ISO-8601 issue time; used by the signed fetch's max-age staleness check.
   * Optional so a hand-written hard-pin override need not carry one. */
  issuedAt: z.string().datetime().optional(),
  pinSets: z.array(PinSetSchema),
});

export type ExpectedPinSetEntry = z.infer<typeof PinSetSchema>;
export type ExpectedDocument = z.infer<typeof ExpectedDocumentSchema>;

/**
 * Validate an already-parsed value against the expected-values schema. Throws a
 * {@link z.ZodError} on any structural / format violation — callers rely on this
 * to fail closed at startup.
 */
export function parseExpectedDocument(raw: unknown): ExpectedDocument {
  return ExpectedDocumentSchema.parse(raw);
}
