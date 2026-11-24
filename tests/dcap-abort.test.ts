/**
 * The caller's signal on the quote check: once it aborts, the check ends with
 * its reason and no later stage starts (verifier load, collateral request, retry
 * pause, retry, `verify`). A collateral request already in flight is aborted
 * with the same reason.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { COLLATERAL_RETRY_DELAY_MS } from "../src/collateral-fetch.js";
import {
  lazyDcapVerifyQuote,
  makeCollateralVerifier,
  makeQuoteVerifier,
  type DcapQvlWithCollateral,
} from "../src/dcap.js";
import { isCollateralFetchError } from "../src/errors.js";
import { collateral as fakeCollateral, quoteParser } from "./helpers/collateral.js";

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

function qvl(fetchCollateral: DcapQvlWithCollateral["getCollateral"]) {
  const getCollateral = vi.fn(fetchCollateral);
  const verify = vi.fn(() => ({ status: "UpToDate" }));
  const module: DcapQvlWithCollateral = { ...quoteParser, getCollateral, verify };
  return { module, getCollateral, verify };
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
  it("starts no verifier load once it aborted", async () => {
    const init = vi.fn(async () => qvl(async () => fakeCollateral()).module);
    const check = lazyDcapVerifyQuote(init)(PCCS);
    await expect(check(quote, aborted())).rejects.toBe(stopped);
    expect(init).not.toHaveBeenCalled();
  });

  it("stops waiting for the verifier load at the abort", async () => {
    const loading = deferred<DcapQvlWithCollateral>();
    const fake = qvl(async () => fakeCollateral());
    const controller = new AbortController();
    const check = lazyDcapVerifyQuote(() => loading.promise)(PCCS);
    const checking = check(quote, controller.signal);
    controller.abort(stopped);
    await expect(checking).rejects.toBe(stopped);
    loading.resolve(fake.module);
    await vi.advanceTimersByTimeAsync(0);
    expect(fake.getCollateral).not.toHaveBeenCalled();
  });

  it("ends with its reason, not a parse error, when it aborted before an unreadable quote", async () => {
    const fake = qvl(async () => fakeCollateral());
    const module = {
      ...fake.module,
      Quote: {
        parse: () => {
          throw new Error("Unsupported cert type");
        },
      },
    };
    await expect(makeCollateralVerifier(module, PCCS)(quote, aborted())).rejects.toBe(stopped);
  });

  it("starts no collateral request once it aborted", async () => {
    const fake = qvl(async () => fakeCollateral());
    const check = makeCollateralVerifier(fake.module, PCCS);
    await expect(check(quote, aborted())).rejects.toBe(stopped);
    expect(fake.getCollateral).not.toHaveBeenCalled();
  });

  it("stops waiting for a collateral request in flight and runs no verify after it", async () => {
    const collateral = deferred<ReturnType<typeof fakeCollateral>>();
    const fake = qvl(() => collateral.promise);
    const controller = new AbortController();
    const check = lazyDcapVerifyQuote(async () => fake.module)(PCCS);
    const outcome = outcomeOf(check(quote, controller.signal));
    await vi.advanceTimersByTimeAsync(0);
    expect(fake.getCollateral).toHaveBeenCalledTimes(1);
    controller.abort(stopped);
    await vi.advanceTimersByTimeAsync(0);
    expect(outcome).toEqual({ value: stopped, settled: true });
    collateral.resolve(fakeCollateral());
    await vi.advanceTimersByTimeAsync(0);
    expect(fake.verify).not.toHaveBeenCalled();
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
    expect(fake.getCollateral).toHaveBeenCalledTimes(1);
  });

  it("ends with the signal's reason, not a collateral error, when it aborts during the retry", async () => {
    const controller = new AbortController();
    const retry = deferred<ReturnType<typeof fakeCollateral>>();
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

  it("runs no verify when it aborts as the collateral arrives", async () => {
    const controller = new AbortController();
    const fake = qvl(async () => {
      controller.abort(stopped);
      return fakeCollateral();
    });
    const check = makeCollateralVerifier(fake.module, PCCS);
    await expect(check(quote, controller.signal)).rejects.toBe(stopped);
    expect(fake.verify).not.toHaveBeenCalled();
  });

  it("aborts the collateral request in flight with its reason", async () => {
    const controller = new AbortController();
    const fake = qvl(() => new Promise(() => {}));
    const check = makeCollateralVerifier(fake.module, PCCS);
    const outcome = outcomeOf(check(quote, controller.signal));
    await vi.advanceTimersByTimeAsync(0);
    const { signal, timeoutMs } = fake.getCollateral.mock.calls[0][2];
    expect(timeoutMs).toBe(0);
    expect(signal?.aborted).toBe(false);
    controller.abort(stopped);
    await vi.advanceTimersByTimeAsync(0);
    expect(signal?.aborted).toBe(true);
    expect(signal?.reason).toBe(stopped);
    expect(outcome).toEqual({ value: stopped, settled: true });
  });

  it("hands no signal to the package where AbortSignal.any is missing, and still stops waiting at the abort", async () => {
    const any = Object.getOwnPropertyDescriptor(AbortSignal, "any")!;
    Object.defineProperty(AbortSignal, "any", { value: undefined, configurable: true });
    try {
      const controller = new AbortController();
      const fake = qvl(() => new Promise(() => {}));
      const outcome = outcomeOf(makeCollateralVerifier(fake.module, PCCS)(quote, controller.signal));
      await vi.advanceTimersByTimeAsync(0);
      expect(fake.getCollateral.mock.calls[0][2]).toEqual({ signal: undefined, timeoutMs: 0 });
      controller.abort(stopped);
      await vi.advanceTimersByTimeAsync(0);
      expect(outcome).toEqual({ value: stopped, settled: true });
    } finally {
      Object.defineProperty(AbortSignal, "any", any);
    }
  });

  it("runs no verify in makeQuoteVerifier once it aborted", async () => {
    const verify = vi.fn(() => ({ status: "UpToDate" }));
    const check = makeQuoteVerifier({ verify }, fakeCollateral());
    await expect(check(quote, aborted())).rejects.toBe(stopped);
    expect(verify).not.toHaveBeenCalled();
  });

  it("changes nothing without a signal", async () => {
    const fake = qvl(async () => fakeCollateral());
    const check = lazyDcapVerifyQuote(async () => fake.module)(PCCS);
    expect(await check(quote)).toEqual({ status: "UpToDate", advisoryIds: [] });
  });
});
