# Attestation-schema

The shared **trust core** for Wisp attestation: the expected-pins **document
schema** and the Ed25519 **signed-envelope** verification. Published once and
consumed by both repos so the format can never drift between them:

- **wisp-proxy** (signer) imports `parseExpectedDocument` +
  `verifySignedExpectedDocument` to sign a document and self-verify it before
  publishing.
- **wisp-agent** (verifier) imports the same symbols to verify a fetched / cached
  signed document at runtime.

This package is a pure refactor of *where the code lives* — same schema, same
Ed25519-over-exact-bytes convention, same fail-closed behavior as the original
in-agent code.

## Public surface

```ts
import {
  ExpectedDocumentSchema,
  parseExpectedDocument,
  type ExpectedDocument,
  type ExpectedPinSetEntry,
  SignedEnvelopeSchema,
  type SignedEnvelope,
  SignedPinsError,
  SignedPinsErrorKind,
  verifySignedExpectedDocument,
  toEd25519PublicKeyPem,
} from "@confidentialcrabcomputing/attestation-schema";
```

The agent-only fetch path (`fetchSignedExpected`, the root-of-trust constants) and
the agent runtime helpers (`activePinSets`, `loadExpectedPins`, `TeeMode`) stay in
wisp-agent — they are **not** part of this package.

## Browser build

The same import resolves, under the `browser` export condition (Vite, webpack,
esbuild with `platform: "browser"`), to `dist/browser.js`: the same surface, with
nothing from `node:*`. Only `loadDcapVerifyQuote` differs. It fetches the
dcap-qvl glue and its ~750 KB `.wasm` on the first verification, never with the
page, from the URL the bundler emits the asset at. A bundler that does not
handle `new URL("…", import.meta.url)` assets is not supported.

In a page, dcap-qvl fetches the collateral (`/tcb`, `/qe/identity`) from the
`pccsUrl` with the browser's `fetch` and reads its issuer chain from response
headers. Those headers are not CORS-safelisted, so a cross-origin PCCS must send,
besides `Access-Control-Allow-Origin`:

```
Access-Control-Expose-Headers: TCB-Info-Issuer-Chain, SGX-TCB-Info-Issuer-Chain, SGX-Enclave-Identity-Issuer-Chain
```

Without it the headers read as null and every verification fails to fetch
collateral. The page's CSP also needs `'wasm-unsafe-eval'` in `script-src` and the
PCCS origin in `connect-src`.

Both builds are tested on the same suites: `pnpm test` runs them under Node and
in headless Chromium (Playwright; `pnpm exec playwright install chromium` once).
`tests/fixtures/recorded-quote.json` is a real TDX quote with the PCCS responses
recorded for it on 2026-11-17, replayed offline; the tests pin their clock to it.

## The signing convention (byte-exact)

The signature covers the **exact file bytes**: `payload = base64(bytes)` and
`signature = base64(ed25519 over bytes)`. A verifier checks the signature over the
decoded bytes and then `JSON.parse`s **those same bytes** — there is no JSON
re-serialization between the two, so no canonicalization gap can let a tampered
document through. A signer must `JSON.parse` only to schema-validate (and to refuse
an unversioned document), never to re-serialize before signing.

## The `schemaVersion` wire-gate discipline

`schemaVersion` (`z.literal(1)`) is the in-band wire contract — the one field a
verifier gates on before trusting a document's shape. Two version numbers move
independently here, and the discipline is about when they move *together*:

- the **package version** tracks the *code* (this repo);
- **`schemaVersion`** tracks the *on-the-wire document*.

They bump **together only on a backward-incompatible document change**:

- such a change bumps the literal (`z.literal(1) → 2`) **and** this package's
  **major** in the same release;
- both consumer repos — the **wisp-proxy** signer and the **wisp-agent** verifier
  — upgrade to that major **in lockstep**, held by the pinned package version plus
  the CI lockstep check (not by shared source);
- an agent still on the old major that receives a document carrying a new
  `schemaVersion` fails `parseExpectedDocument` → **fail-closed**: the document is
  rejected, so the mismatch degrades safely to *"no new pins adopted,"* never
  *"wrong pins adopted."*

A purely additive, backward-compatible change (e.g. a new **optional** field) does
**not** touch `schemaVersion`; it rides a normal minor/patch of the package. Only
incompatible changes bump both.

## Keygen (one-time)

```sh
openssl genpkey -algorithm ed25519 -out wisp-pins-private.pem
openssl pkey -in wisp-pins-private.pem -pubout -out wisp-pins-public.pem
```

Put the public PEM (or its raw 32-byte base64) into the agent's
`WISP_ATTESTATION_PINS_PUBKEY` (or the embedded default constant); keep the private
PEM as a CI secret (`WISP_PINS_PRIVATE_KEY`) in **wisp-proxy**, where signing runs.

## Install (GitHub Packages, private registry)

This package is published to GitHub Packages under the `confidentialcrabcomputing`
org. Consumers add to their `.npmrc`:

```
@confidentialcrabcomputing:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${NODE_AUTH_TOKEN}
```

`NODE_AUTH_TOKEN` must hold a token with `read:packages` (a classic PAT, or — for a
same-org Actions job granted read access to this package — the repo's
`GITHUB_TOKEN`). See `wisp-agent/docs/attestation-schema-registry-setup.md` for the
full registry/auth runbook.

## Scripts

```sh
pnpm build   # tsc → dist/ (.js + .d.ts)
pnpm test    # vitest run
```

`prepublishOnly` runs `build` + `test`, so a broken schema can never be published.
Only `dist/` ships (`"files": ["dist"]`) — consumers get compiled `.js` + `.d.ts`,
not TypeScript source.
