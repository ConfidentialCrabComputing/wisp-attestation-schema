/**
 * The caller's signal on the quote check: once it aborts, the check ends with
 * its reason and no later stage starts (WASM load, collateral request, retry
 * pause, retry, `js_verify`). Only a collateral request already in flight runs
 * on, since the wasm-bindgen promise cannot be cancelled.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import {
  COLLATERAL_RETRY_DELAY_MS,
  lazyDcapVerifyQuote,
  makeCollateralVerifier,
  makeQuoteVerifier,
  type DcapQvlWithCollateral,
} from "../src/dcap.js";
import { isCollateralFetchError } from "../src/errors.js";

const quote = Uint8Array.from([7, 7, 7]);
const PCCS = "https://pccs.example/tdx/certification/v4";
const stopped = new DOMException("deadline", "AbortError");

function aborted(): AbortSignal {
  const controller = new AbortController();
  controller.abort(stopped);
  return controller.signal;
}

function deferred<T>() {
  let resolve: (value: T) => void = () => undefined;
  const promise = new Promise<T>((yes) => {
    resolve = yes;
  });
  return { promise, resolve };
}

function qvl(getCollateral: () => Promise<unknown>) {
  const js_get_collateral = vi.fn(getCollateral);
  const js_verify = vi.fn(() => ({ status: "UpToDate" }));
  const module: DcapQvlWithCollateral = { js_get_collateral, js_verify };
  return { module, js_get_collateral, js_verify };
}

function outcomeOf(checking: Promise<unknown>) {
  const outcome = { value: undefined as unknown, settled: false };
  checking.then(
    (value) => Object.assign(outcome, { value, settled: true }),
    (reason: unknown) => Object.assign(outcome, { value: reason, settled: true }),
  );
  return outcome;
}

/** Counts the abort listeners added to and removed from the signal. */
function listenersOf(signal: AbortSignal) {
  const count = { added: 0, removed: 0 };
  const add = signal.addEventListener.bind(signal);
  const remove = signal.removeEventListener.bind(signal);
  vi.spyOn(signal, "addEventListener").mockImplementation(
    (...args: Parameters<AbortSignal["addEventListener"]>) => {
      count.added += 1;
      add(...args);
    },
  );
  vi.spyOn(signal, "removeEventListener").mockImplementation(
    (...args: Parameters<AbortSignal["removeEventListener"]>) => {
      count.removed += 1;
      remove(...args);
    },
  );
  return count;
}

beforeEach(() => {
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("the caller's signal on the quote check", () => {
  it("starts no WASM load once it aborted", async () => {
    const init = vi.fn(async () => qvl(async () => ({})).module);
    const check = lazyDcapVerifyQuote(init)(PCCS);
    await expect(check(quote, aborted())).rejects.toBe(stopped);
    expect(init).not.toHaveBeenCalled();
  });

  it("stops waiting for the WASM load at the abort", async () => {
    const loading = deferred<DcapQvlWithCollateral>();
    const fake = qvl(async () => ({}));
    const controller = new AbortController();
    const check = lazyDcapVerifyQuote(() => loading.promise)(PCCS);
    const checking = check(quote, controller.signal);
    controller.abort(stopped);
    await expect(checking).rejects.toBe(stopped);
    loading.resolve(fake.module);
    await vi.advanceTimersByTimeAsync(0);
    expect(fake.js_get_collateral).not.toHaveBeenCalled();
  });

  it("starts no collateral request once it aborted", async () => {
    const fake = qvl(async () => ({}));
    const check = makeCollateralVerifier(fake.module, PCCS);
    await expect(check(quote, aborted())).rejects.toBe(stopped);
    expect(fake.js_get_collateral).not.toHaveBeenCalled();
  });

  it("stops waiting for a collateral request in flight and runs no js_verify after it", async () => {
    const collateral = deferred<unknown>();
    const fake = qvl(() => collateral.promise);
    const controller = new AbortController();
    const check = lazyDcapVerifyQuote(async () => fake.module)(PCCS);
    const outcome = outcomeOf(check(quote, controller.signal));
    await vi.advanceTimersByTimeAsync(0);
    expect(fake.js_get_collateral).toHaveBeenCalledTimes(1);
    controller.abort(stopped);
    await vi.advanceTimersByTimeAsync(0);
    expect(outcome).toEqual({ value: stopped, settled: true });
    collateral.resolve({ fmspc: "00906ed50000" });
    await vi.advanceTimersByTimeAsync(0);
    expect(fake.js_verify).not.toHaveBeenCalled();
  });

  it("arms no retry pause and leaves no listener when it aborts during a refused first request", async () => {
    const controller = new AbortController();
    const listeners = listenersOf(controller.signal);
    const timers = vi.spyOn(globalThis, "setTimeout");
    const fake = qvl(async () => {
      controller.abort(stopped);
      throw new Error("pccs 503");
    });
    const check = lazyDcapVerifyQuote(async () => fake.module)(PCCS);
    const outcome = outcomeOf(check(quote, controller.signal));
    await vi.advanceTimersByTimeAsync(0);
    expect(outcome).toEqual({ value: stopped, settled: true });
    expect(timers).toHaveBeenCalledTimes(1);
    expect(listeners.added).toBe(listeners.removed);
  });

  it("stops waiting at an abort during the retry pause and starts no retry", async () => {
    const controller = new AbortController();
    const fake = qvl(async () => {
      throw new Error("pccs 503");
    });
    const check = lazyDcapVerifyQuote(async () => fake.module)(PCCS);
    const outcome = outcomeOf(check(quote, controller.signal));
    await vi.advanceTimersByTimeAsync(0);
    expect(vi.getTimerCount()).toBe(2);
    controller.abort(stopped);
    await vi.advanceTimersByTimeAsync(0);
    expect(outcome).toEqual({ value: stopped, settled: true });
    await vi.advanceTimersByTimeAsync(2 * COLLATERAL_RETRY_DELAY_MS);
    expect(fake.js_get_collateral).toHaveBeenCalledTimes(1);
  });

  it("ends with the signal's reason, not a collateral error, when it aborts during the retry", async () => {
    const controller = new AbortController();
    const retry = deferred<unknown>();
    let requests = 0;
    const fake = qvl(async () => {
      requests += 1;
      if (requests === 1) throw new Error("pccs 503");
      return retry.promise;
    });
    const check = lazyDcapVerifyQuote(async () => fake.module)(PCCS);
    const outcome = outcomeOf(check(quote, controller.signal));
    await vi.advanceTimersByTimeAsync(2 * COLLATERAL_RETRY_DELAY_MS);
    expect(requests).toBe(2);
    controller.abort(stopped);
    await vi.advanceTimersByTimeAsync(0);
    expect(outcome).toEqual({ value: stopped, settled: true });
  });

  it("removes its abort listener when a collateral request throws at once", async () => {
    const controller = new AbortController();
    const listeners = listenersOf(controller.signal);
    const fake = qvl(() => {
      throw new Error("bad argument");
    });
    const check = lazyDcapVerifyQuote(async () => fake.module)(PCCS);
    const outcome = outcomeOf(check(quote, controller.signal));
    await vi.advanceTimersByTimeAsync(2 * COLLATERAL_RETRY_DELAY_MS);
    expect([outcome.settled, isCollateralFetchError(outcome.value)]).toEqual([true, true]);
    expect(listeners.added).toBe(listeners.removed);
  });

  it("runs no js_verify when it aborts once the collateral arrived", async () => {
    const controller = new AbortController();
    const collateral = {
      toJSON: () => {
        controller.abort(stopped);
        return { fmspc: "00906ed50000" };
      },
    };
    const fake = qvl(async () => collateral);
    const check = makeCollateralVerifier(fake.module, PCCS);
    await expect(check(quote, controller.signal)).rejects.toBe(stopped);
    expect(fake.js_verify).not.toHaveBeenCalled();
  });

  it("runs no js_verify in makeQuoteVerifier once it aborted", async () => {
    const js_verify = vi.fn(() => ({ status: "UpToDate" }));
    const check = makeQuoteVerifier({ js_verify }, "{}");
    await expect(check(quote, aborted())).rejects.toBe(stopped);
    expect(js_verify).not.toHaveBeenCalled();
  });

  it("changes nothing without a signal", async () => {
    const fake = qvl(async () => ({ fmspc: "00906ed50000" }));
    const check = lazyDcapVerifyQuote(async () => fake.module)(PCCS);
    expect(await check(quote)).toEqual({ status: "UpToDate", advisoryIds: [] });
  });
});
