/**
 * Production wiring of the dcap-qvl WASM verifier into a {@link QuoteVerifyFn}
 * (PRD §B3 — "the attestor holds the verifier").
 *
 * This is I/O glue, tested only for its load-failure path: it lazily instantiates the `dcap-qvl` WASM
 * module on first use (reading the bundled `.wasm` and calling `initSync`, the
 * Node-correct path vs. the web build's default URL fetch) and binds it to
 * {@link makeCollateralVerifier}, which fetches the per-quote Intel collateral.
 * Robust WASM-in-Node hardening (bundling, fallback, retry on PCCS hiccups) is
 * tracked as a follow-up; the testable verification logic lives in `dcap.ts`
 * and `verifier.ts`.
 */

import { createRequire } from "node:module";
import { readFile } from "node:fs/promises";
import {
  makeCollateralVerifier,
  type DcapQvlWithCollateral,
} from "./dcap.js";
import { VerifierLoadError } from "./errors.js";
import type { QuoteVerifyFn } from "./verifier.js";

let modulePromise: Promise<DcapQvlWithCollateral> | null = null;

async function loadQvl(): Promise<DcapQvlWithCollateral> {
  if (!modulePromise) {
    modulePromise = (async () => {
      const require = createRequire(import.meta.url);
      const wasmPath = require.resolve("dcap-qvl/dcap-qvl-web_bg.wasm");
      const wasmBytes = await readFile(wasmPath);
      const mod = await import("dcap-qvl");
      mod.initSync({ module: wasmBytes });
      // The WASM `.d.ts` types every export as `any`; assert our minimal,
      // checked surface ({@link DcapQvlWithCollateral}) over it.
      return mod as unknown as DcapQvlWithCollateral;
    })().catch((err: unknown) => {
      // Not cached: a transient failure (EMFILE) must not fail every later
      // attestation until the process restarts.
      modulePromise = null;
      throw new VerifierLoadError(err);
    });
  }
  return modulePromise;
}

/**
 * A {@link QuoteVerifyFn} backed by dcap-qvl. The WASM module is initialised
 * lazily on the first quote so boot never pays for it in direct-LLM mode.
 */
export function loadDcapVerifyQuote(pccsUrl: string): QuoteVerifyFn {
  return async (rawQuote) => {
    const qvl = await loadQvl();
    return makeCollateralVerifier(qvl, pccsUrl)(rawQuote);
  };
}
