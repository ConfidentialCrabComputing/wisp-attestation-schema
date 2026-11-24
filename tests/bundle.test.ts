import { describe, it, expect, vi, afterEach } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build, type Rollup } from "vite";
import recorded from "./fixtures/recorded-quote.json";

const entry = fileURLToPath(new URL("../src/browser.ts", import.meta.url));

async function bundle(outDir: string): Promise<Rollup.OutputChunk[]> {
  const result = (await build({
    configFile: false,
    logLevel: "silent",
    build: { outDir, emptyOutDir: true, minify: false, lib: { entry, formats: ["es"], fileName: "browser" } },
  })) as Rollup.RollupOutput | Rollup.RollupOutput[];
  return [result]
    .flat()
    .flatMap((output) => output.output)
    .filter((item): item is Rollup.OutputChunk => item.type === "chunk");
}

function replayPccs() {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL) => {
    const hit = recorded.responses.find((r) => r.url === String(input));
    if (!hit) throw new TypeError(`unrecorded request: ${String(input)}`);
    let body: Uint8Array<ArrayBuffer> | string = hit.body ?? "";
    if (hit.bodyBase64 !== undefined) body = Uint8Array.from(atob(hit.bodyBase64), (c) => c.charCodeAt(0));
    return new Response(body, { status: hit.status, headers: hit.headers });
  });
}

describe("the browser bundle", () => {
  const outDir = mkdtempSync(join(tmpdir(), "attestation-schema-bundle-"));

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("puts the verifier in a chunk the entry only imports dynamically, with no Node crypto, and verifies with it", async () => {
    try {
      const chunks = await bundle(outDir);
      const main = chunks.find((chunk) => chunk.isEntry)!;
      const verifier = chunks.find((chunk) => chunk.code.includes("Signature is invalid for qe_identity"))!;

      expect(verifier).toBeDefined();
      expect(verifier).not.toBe(main);
      expect(main.code).not.toContain("Signature is invalid for qe_identity");
      expect(main.dynamicImports).toContain(verifier.fileName);
      expect(main.imports).not.toContain(verifier.fileName);
      const loadedWithPage = new Set([main.fileName]);
      for (const name of loadedWithPage) {
        const chunk = chunks.find((candidate) => candidate.fileName === name);
        chunk?.imports.forEach((imported) => loadedWithPage.add(imported));
        expect(chunk?.code).not.toMatch(/CertificateList|asn1js/);
      }
      for (const chunk of chunks) {
        expect(chunk.code).not.toMatch(/require\(\s*["'](?:node:)?crypto["']\s*\)|from\s*["'](?:node:)?crypto["']/);
      }

      const built = (await import(pathToFileURL(join(outDir, main.fileName)).href)) as typeof import("../src/browser.js");
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(new Date("2026-11-24T12:00:00Z"));
      replayPccs();
      const quote = Uint8Array.from(recorded.quoteHex.match(/../g)!.map((byte) => parseInt(byte, 16)));
      expect((await built.loadDcapVerifyQuote(recorded.pccsUrl)(quote)).status).toBe("UpToDate");
    } finally {
      rmSync(outDir, { recursive: true, force: true });
    }
  }, 60_000);
});
