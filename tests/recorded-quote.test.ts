/**
 * The real `@phala/dcap-qvl` verifier against a real TDX quote and the PCCS
 * responses recorded for it (`fixtures/recorded-quote.json`). Runs in both the
 * Node and the browser project, each against its own build of the package.
 * The replay is hermetic: a request for anything that was not recorded fails.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { isCollateralFetchError, loadDcapVerifyQuote } from "../src/index.js";
import recorded from "./fixtures/recorded-quote.json";

interface Recorded {
  url: string;
  status: number;
  headers: Record<string, string>;
  body?: string;
  bodyBase64?: string;
}

const responses: Recorded[] = recorded.responses;
const quote = Uint8Array.from(
  recorded.quoteHex.match(/../g)!.map((byte) => parseInt(byte, 16)),
);
const find = (part: string) => responses.find((r) => r.url.includes(part))!;
const tcbInfo = JSON.parse(find("/tcb?").body!).tcbInfo as {
  issueDate: string;
  nextUpdate: string;
};
const qeIdentity = JSON.parse(find("/qe/identity").body!).enclaveIdentity as {
  issueDate: string;
  mrsigner: string;
  isvprodid: number;
};
const pckCrlUrl = find("/pckcrl").url;
const rootCaCrlUrl = find("/rootcacrl").url;
const tcbUrl = find("/tcb?").url;
const qeUrl = find("/qe/identity").url;

/** Newest date Intel signed into the recorded collateral: the PCK CRL's thisUpdate. */
const newestIssue = "2026-11-24T00:33:47Z";

/** Replacements for a recorded response, by URL. Cleared after each test. */
const tampered = new Map<string, Partial<Recorded>>();
const requested: string[] = [];

function bytesOf(entry: Recorded): Uint8Array<ArrayBuffer> | string {
  if (entry.bodyBase64 === undefined) return entry.body ?? "";
  return Uint8Array.from(atob(entry.bodyBase64), (c) => c.charCodeAt(0));
}

/** Serve the recorded PCCS responses; any other request fails. */
function replayPccs() {
  return vi
    .spyOn(globalThis, "fetch")
    .mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input instanceof Request && input.url || input);
      requested.push(url);
      const hit = responses.find((r) => r.url === url);
      if (!hit) throw new TypeError(`unrecorded request: ${url}`);
      const entry = { ...hit, ...tampered.get(url) };
      return new Response(bytesOf(entry), {
        status: entry.status,
        headers: entry.headers,
      });
    });
}

function at(iso: string, offsetSeconds = 0) {
  vi.setSystemTime(new Date(Date.parse(iso) + offsetSeconds * 1000));
}

function check() {
  return loadDcapVerifyQuote(recorded.pccsUrl)(quote);
}

describe("the recorded quote", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    replayPccs();
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    tampered.clear();
    requested.length = 0;
  });

  it("verifies against its recorded collateral, fetching exactly the recorded requests", async () => {
    at(newestIssue, 3600);
    const verification = await check();
    expect(verification.status).toBe("UpToDate");
    expect(requested).toEqual([pckCrlUrl, tcbUrl, qeUrl, rootCaCrlUrl]);
  });

  it("verifies on a device clock ten minutes behind the newest collateral", async () => {
    at(newestIssue, -600);
    expect((await check()).status).toBe("UpToDate");
  });

  it("still verifies at the TCB Info's signed nextUpdate", async () => {
    at(tcbInfo.nextUpdate);
    expect((await check()).status).toBe("UpToDate");
  });

  it("refuses a TCB Info one second past its signed nextUpdate", async () => {
    at(tcbInfo.nextUpdate, 1);
    await expect(check()).rejects.toThrow(/tcb ?info.*expired/i);
  });

  it("refuses the quote with one byte of its TD report flipped", async () => {
    at(newestIssue, 3600);
    const forged = quote.slice();
    forged[48 + 520] ^= 1;
    await expect(loadDcapVerifyQuote(recorded.pccsUrl)(forged)).rejects.toThrow(
      /signature/i,
    );
  });

  it("refuses a TCB Info whose signed nextUpdate was pushed forward", async () => {
    const body = find("/tcb?").body!;
    const extended = body.replace(
      `"nextUpdate":"${tcbInfo.nextUpdate}"`,
      `"nextUpdate":"2099-01-01T00:00:00Z"`,
    );
    expect(extended).not.toBe(body);
    tampered.set(tcbUrl, { body: extended });
    at(tcbInfo.nextUpdate, 1);
    await expect(check()).rejects.toThrow(/signature/i);
  });

  it.each([
    [
      "its MRSIGNER zeroed",
      (body: string) => body.replace(qeIdentity.mrsigner, "0".repeat(64)),
    ],
    [
      "another ISVPRODID",
      (body: string) =>
        body.replace(
          `"isvprodid":${qeIdentity.isvprodid}`,
          `"isvprodid":${qeIdentity.isvprodid + 1}`,
        ),
    ],
    [
      "its TCB levels rewritten",
      (body: string) => body.replace(/"isvsvn":\d+/g, '"isvsvn":0'),
    ],
  ])(
    "refuses a QE Identity with %s under its original signature",
    async (_, edit) => {
      const body = find("/qe/identity").body!;
      const forged = edit(body);
      expect(forged).not.toBe(body);
      tampered.set(qeUrl, { body: forged });
      at(newestIssue, 3600);
      await expect(check()).rejects.toThrow(
        /signature is invalid for qe_identity/i,
      );
    },
  );

  it("refuses a PCK CRL with one byte flipped", async () => {
    const der = bytesOf(find("/pckcrl")) as Uint8Array;
    der[der.length - 10] ^= 1;
    tampered.set(pckCrlUrl, { bodyBase64: btoa(String.fromCharCode(...der)) });
    at(newestIssue, 3600);
    await expect(check()).rejects.toThrow(/CRL signature is invalid/);
  });

  it("refuses a PCK CRL whose issuer chain header was swapped for the TCB Info's", async () => {
    tampered.set(pckCrlUrl, {
      headers: {
        ...find("/pckcrl").headers,
        "sgx-pck-crl-issuer-chain":
          find("/tcb?").headers["tcb-info-issuer-chain"],
      },
    });
    at(newestIssue, 3600);
    await expect(check()).rejects.toThrow(/CRL issuer certificate is not a CA/);
  });

  it("refuses a root CA CRL with one byte flipped", async () => {
    const hex = find("/rootcacrl").body!;
    const flipped = (parseInt(hex.slice(80, 82), 16) ^ 1).toString(16).padStart(2, "0");
    tampered.set(rootCaCrlUrl, {
      body: hex.slice(0, 80) + flipped + hex.slice(82),
    });
    at(newestIssue, 3600);
    await expect(check()).rejects.toThrow(/CRL issuer does not match/);
  });

  it.each([
    ["the TCB Info", "/tcb?", /signature is invalid for tcb_info/i],
    ["the QE Identity", "/qe/identity", /signature is invalid for qe_identity/i],
  ])("refuses %s with one byte of its detached signature flipped", async (_, part, reason) => {
    const entry = find(part);
    const signature = (JSON.parse(entry.body!) as { signature: string }).signature;
    const flipped = (parseInt(signature.slice(0, 2), 16) ^ 1).toString(16).padStart(2, "0") + signature.slice(2);
    tampered.set(entry.url, { body: entry.body!.replace(signature, flipped) });
    at(newestIssue, 3600);
    await expect(check()).rejects.toThrow(reason);
  });

  it.each([
    ["TCB Info", "/tcb?", "tcb-info-issuer-chain"],
    ["QE Identity", "/qe/identity", "sgx-enclave-identity-issuer-chain"],
  ])("refuses a %s whose issuer chain was swapped for the PCK CRL's", async (_, part, header) => {
    const entry = find(part);
    tampered.set(entry.url, { headers: { ...entry.headers, [header]: find("/pckcrl").headers["sgx-pck-crl-issuer-chain"] } });
    at(newestIssue, 3600);
    const err = await check().catch((e: unknown) => e);
    expect(String(err)).toContain("CaUsedAsEndEntity");
    expect(isCollateralFetchError(err)).toBe(false);
  });

  it("reports a TCB Info served without its issuer chain as unavailable collateral", async () => {
    const entry = find("/tcb?");
    tampered.set(entry.url, { headers: { "content-type": "application/json" } });
    at(newestIssue, 3600);
    await expect(check()).rejects.toSatisfy(isCollateralFetchError);
  });

  it("refuses a quote whose embedded PCK certificate was altered, untagged", async () => {
    const text = new TextDecoder("latin1").decode(quote);
    const leafEnd = text.indexOf("-----END CERTIFICATE-----");
    const index = leafEnd - 40;
    const forged = quote.slice();
    forged[index] = (text.charCodeAt(index) === 0x41 && 0x42) || 0x41;
    at(newestIssue, 3600);
    const err = await loadDcapVerifyQuote(recorded.pccsUrl)(forged).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
    expect(isCollateralFetchError(err)).toBe(false);
  });

  it("refuses a quote whose certification data does not parse before any PCCS request", async () => {
    const text = new TextDecoder("latin1").decode(quote);
    const truncated = quote.slice(0, text.indexOf("-----BEGIN CERTIFICATE-----") + 40);
    at(newestIssue, 3600);
    const err = await loadDcapVerifyQuote(recorded.pccsUrl)(truncated).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
    expect(isCollateralFetchError(err)).toBe(false);
    expect(requested).toEqual([]);
  });

  it("refuses, before any PCCS request, a quote that embeds only its PCK leaf certificate", async () => {
    const text = new TextDecoder("latin1").decode(quote);
    const leafEnd = text.indexOf("-----END CERTIFICATE-----") + "-----END CERTIFICATE-----\n".length;
    const chainStart = text.indexOf("-----BEGIN CERTIFICATE-----");
    const leafOnly = quote.slice(0, leafEnd);
    const sizes = new DataView(leafOnly.buffer);
    const outer = 48 + 584 + 4 + 128;
    sizes.setUint32(chainStart - 4, leafEnd - chainStart, true);
    sizes.setUint32(outer + 2, leafEnd - outer - 6, true);
    sizes.setUint32(48 + 584, leafEnd - 48 - 584 - 4, true);
    at(newestIssue, 3600);
    await expect(loadDcapVerifyQuote(recorded.pccsUrl)(leafOnly)).rejects.toThrow("Certificate chain is too short in quote");
    expect(requested).toEqual([]);
  });

  it("reports a missing PCK CRL as unavailable collateral", async () => {
    tampered.set(pckCrlUrl, {
      status: 404,
      body: "not found",
      bodyBase64: undefined,
    });
    at(newestIssue, 3600);
    await expect(check()).rejects.toSatisfy(isCollateralFetchError);
  });

  it("falls back to Intel's own CRL URL when the PCCS has no root CA CRL", async () => {
    tampered.set(rootCaCrlUrl, { status: 404, body: "not found" });
    at(newestIssue, 3600);
    await expect(check()).rejects.toSatisfy(isCollateralFetchError);
    expect(
      requested.some((url) =>
        url.startsWith("https://certificates.trustedservices.intel.com/"),
      ),
    ).toBe(true);
  });
});
