import { describe, it, expect } from "vitest";
import {
  parseExpectedDocument,
  type ExpectedDocument,
} from "../src/index.js";

// Valid pin-set field values (sha256 = 64 hex, mrtd sha384 = 96 hex, appId hex).
const VALID_SET = {
  label: "current",
  active: true,
  appId: "00".repeat(12) + "a1b2c3d4e5f60718",
  composeHash: "ab".repeat(32),
  imageDigest: "cd".repeat(32),
  mrtd: "ef".repeat(48),
  keyProvider: "11".repeat(20),
};

function doc(overrides: Partial<ExpectedDocument> = {}): ExpectedDocument {
  return { schemaVersion: 1, version: 0, pinSets: [VALID_SET], ...overrides };
}

describe("parseExpectedDocument", () => {
  it("parses a valid document", () => {
    const parsed = parseExpectedDocument(doc());
    expect(parsed.pinSets).toHaveLength(1);
    expect(parsed.pinSets[0].appId).toBe(VALID_SET.appId);
  });

  it("defaults version to 0 when absent (legacy/hand-written override)", () => {
    const parsed = parseExpectedDocument({ schemaVersion: 1, pinSets: [] });
    expect(parsed.version).toBe(0);
  });

  it("parses an explicit version + issuedAt (signed-pins doc)", () => {
    const parsed = parseExpectedDocument(
      doc({ version: 7, issuedAt: "2026-06-02T12:00:00.000Z" }),
    );
    expect(parsed.version).toBe(7);
    expect(parsed.issuedAt).toBe("2026-06-02T12:00:00.000Z");
  });

  it("rejects a negative version", () => {
    expect(() => parseExpectedDocument(doc({ version: -1 }))).toThrow();
  });

  it("rejects a non-ISO issuedAt", () => {
    expect(() => parseExpectedDocument(doc({ issuedAt: "yesterday" }))).toThrow();
  });

  it("accepts an empty pin-set list (a fresh/dev build)", () => {
    expect(() => parseExpectedDocument({ schemaVersion: 1, pinSets: [] })).not.toThrow();
  });

  it("accepts 0x / sha256: prefixed measurements", () => {
    expect(() =>
      parseExpectedDocument(
        doc({
          pinSets: [
            { ...VALID_SET, composeHash: "sha256:" + "ab".repeat(32), appId: "0x" + VALID_SET.appId },
          ],
        }),
      ),
    ).not.toThrow();
  });

  it("rejects an unknown schema version", () => {
    expect(() => parseExpectedDocument(doc({ schemaVersion: 2 } as never))).toThrow();
  });

  it("rejects a pin-set with a wrong-length MRTD", () => {
    expect(() =>
      parseExpectedDocument(doc({ pinSets: [{ ...VALID_SET, mrtd: "ef".repeat(32) }] })),
    ).toThrow();
  });

  it("rejects a pin-set with a non-hex compose hash", () => {
    expect(() =>
      parseExpectedDocument(doc({ pinSets: [{ ...VALID_SET, composeHash: "zz".repeat(32) }] })),
    ).toThrow();
  });

  it("rejects a pin-set missing the active flag", () => {
    const { active: _omit, ...noActive } = VALID_SET;
    expect(() => parseExpectedDocument(doc({ pinSets: [noActive as never] }))).toThrow();
  });
});
