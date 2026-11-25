import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";
import { playwright } from "@vitest/browser-playwright";

/** Tests that hold for both builds; the browser project runs them against `src/browser.ts`. */
const SHARED = [
  "tests/recorded-quote.test.ts",
  "tests/verifier.test.ts",
  "tests/envelope.test.ts",
  "tests/document.test.ts",
  "tests/errors.test.ts",
  "tests/dcap.test.ts",
  "tests/dcap-abort.test.ts",
];

export default defineConfig({
  test: {
    globals: true,
    passWithNoTests: true,
    coverage: {
      provider: "v8",
      include: ["src/**"],
      thresholds: { statements: 80, branches: 80, functions: 80, lines: 80 },
    },
    projects: [
      {
        extends: true,
        test: { name: "node", include: ["tests/**/*.test.ts"], exclude: ["tests/browser/**"] },
      },
      {
        extends: true,
        resolve: {
          alias: [
            {
              find: /^\.\.\/src\/index\.js$/,
              replacement: fileURLToPath(new URL("src/browser.ts", import.meta.url)),
            },
          ],
        },
        test: {
          name: "browser",
          include: [...SHARED, "tests/browser/**/*.test.ts"],
          browser: {
            enabled: true,
            headless: true,
            provider: playwright(),
            instances: [{ browser: "chromium" }],
          },
        },
      },
    ],
  },
});
