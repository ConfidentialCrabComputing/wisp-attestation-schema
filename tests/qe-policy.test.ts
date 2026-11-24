import { describe, it, expect } from "vitest";
import { QuoteVerifier } from "@phala/dcap-qvl";
import { makeCollateralVerifier, type DcapQvlWithCollateral } from "../src/dcap.js";
import recorded from "./fixtures/recorded-quote.json";
import { testPki } from "./helpers/testPki.js";

const quote = Uint8Array.from(recorded.quoteHex.match(/../g)!.map((byte) => parseInt(byte, 16)));
const body = (part: string) => recorded.responses.find((r) => r.url.includes(part))!.body!;
const now = Date.parse("2026-11-24T12:00:00Z") / 1000;

describe("a validly signed QE Identity the quote's QE does not meet", () => {
  const pki = testPki(quote, body("/tcb?"), body("/qe/identity"));
  const verifier = QuoteVerifier.newWithRootCa(Buffer.from(pki.rootDer));
  const identity = pki.qeIdentity;

  it("verifies with the QE Identity unchanged, so each refusal below is the policy's", () => {
    expect(verifier.verify(pki.quote, pki.collateral(), now).status).toBe("UpToDate");
  });

  it.each([
    ["another MRSIGNER", { ...identity, mrsigner: "00".repeat(32) }, /QE MRSIGNER mismatch/],
    ["another ISVPRODID", { ...identity, isvprodid: identity.isvprodid + 1 }, /QE ISVPRODID mismatch/],
    [
      "a minimum ISVSVN above the QE's",
      { ...identity, tcbLevels: identity.tcbLevels.map((level) => ({ ...level, tcb: { isvsvn: 255 } })) },
      /QE ISVSVN \d+ is below minimum/,
    ],
  ])("refuses %s", (_, qeIdentity, reason) => {
    expect(() => verifier.verify(pki.quote, pki.collateral({ qeIdentity }), now)).toThrow(reason);
  });

  it("refuses a PCK certificate that a validly signed PCK CRL revokes", () => {
    expect(() => verifier.verify(pki.quote, pki.collateral({ revokePck: true }), now)).toThrow(/revoked/i);
  });
});

describe("the raised verification time", () => {
  const device = new Date("2026-11-24T12:00:00Z");
  const crlThisUpdate = new Date(device.getTime() + 10 * 60_000);

  async function checkAtDeviceTime(pckNotAfter?: Date) {
    const pki = testPki(quote, body("/tcb?"), body("/qe/identity"), pckNotAfter);
    const verifier = QuoteVerifier.newWithRootCa(Buffer.from(pki.rootDer));
    const module = await import("@phala/dcap-qvl");
    const real = (module as { default?: typeof module }).default ?? module;
    const qvl: DcapQvlWithCollateral = {
      Quote: real.Quote,
      intel: real.intel,
      utils: real.utils,
      getCollateral: async () => pki.collateral({ crlThisUpdate }),
      verify: (raw, collateral, nowSecs) => verifier.verify(raw, collateral, nowSecs),
    };
    return makeCollateralVerifier(qvl, "https://pccs.example", () => device)(pki.quote);
  }

  it("verifies on a device clock ten minutes behind the CRLs", async () => {
    expect((await checkAtDeviceTime()).status).toBe("UpToDate");
  });

  it("applies to certificate expiry: a PCK certificate valid at the device time but expired at the raised time is refused", async () => {
    await expect(checkAtDeviceTime(new Date(device.getTime() + 5 * 60_000))).rejects.toThrow("Certificate is expired or not yet valid");
  });
});
