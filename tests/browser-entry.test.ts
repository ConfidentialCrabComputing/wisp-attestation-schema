/**
 * A browser has no `node:*`; a bundler would fail on one, or worse, polyfill it.
 * Walks the source import graph statically, so a path no test executes is
 * covered too.
 */
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { builtinModules } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const src = resolve(dirname(fileURLToPath(import.meta.url)), "../src");
const SPECIFIER = /(?:import|export)\s[^"']*?from\s*["']([^"']+)["']|import\(\s*["']([^"']+)["']\s*\)/g;

/** Every non-relative specifier reachable from `entry` through relative imports. */
function externalImports(entry: string): Set<string> {
  const seen = new Set<string>();
  const external = new Set<string>();
  const visit = (file: string) => {
    if (seen.has(file)) return;
    seen.add(file);
    for (const match of readFileSync(file, "utf8").matchAll(SPECIFIER)) {
      const spec = match[1] ?? match[2];
      if (spec.startsWith(".")) visit(resolve(dirname(file), spec.replace(/\.js$/, ".ts")));
      else external.add(spec);
    }
  };
  visit(resolve(src, entry));
  return external;
}

const isNodeBuiltin = (spec: string) =>
  spec.startsWith("node:") || builtinModules.includes(spec.split("/")[0]);

describe("the browser entry", () => {
  it("reaches no Node built-in module", () => {
    expect([...externalImports("browser.ts")].filter(isNodeBuiltin)).toEqual([]);
  });

  it("is checked by a walk that does find a Node built-in", () => {
    expect([...externalImports(fileURLToPath(import.meta.url))].filter(isNodeBuiltin)).toEqual(
      expect.arrayContaining(["node:fs", "node:module"]),
    );
  });

  it("reaches no Node built-in from the Node entry either, since the verifier is pure JavaScript", () => {
    expect([...externalImports("index.ts")].filter(isNodeBuiltin)).toEqual([]);
  });
});
