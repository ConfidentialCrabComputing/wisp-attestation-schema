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

## Quote verifier

`loadDcapVerifyQuote(pccsUrl)` verifies a quote with `@phala/dcap-qvl` (pinned
exactly), Phala's pure-JavaScript port of Intel's DCAP verifier. It checks the
quote and QE report signatures, the QE Identity (its signature, MRSIGNER,
ISVPRODID and ISVSVN), the PCK certificate chain against the PCK CRL and the root
CA CRL, and the TCB status. A revoked certificate or a `Revoked` TCB throws, so
it reads as `bad_signature`. The verifier refuses debug TDs itself.

- **Collateral.** For a PCCS URL `<base>/tdx/certification/v4`, it requests
  `<base>/sgx/certification/v4/pckcrl?ca=<processor|platform>&encoding=der`,
  `<base>/tdx/certification/v4/tcb?fmspc=…`,
  `<base>/tdx/certification/v4/qe/identity?update=standard` and
  `<base>/sgx/certification/v4/rootcacrl` (hex text). When the root CA CRL path
  fails, the package fetches Intel's CRL URL from the root certificate instead,
  which a browser page usually cannot reach. One 12-second budget covers the
  fetch and its single retry; the caller's `AbortSignal` and the budget both
  abort the request in flight.
- **Time.** It verifies at the later of the device clock and the newest date
  Intel signed into the collateral (TCB Info and QE Identity `issueDate`, CRL
  `thisUpdate`). Intel reissues these every day, so a device clock a few minutes
  slow would otherwise refuse fresh collateral. Each of these dates is covered by
  a signature the verifier checks, and a later time only makes the expiry checks
  stricter. Collateral whose dates cannot be read is refused, never checked at
  device time.
- **Quotes.** The verifier reads TDX v4 offsets, so any other quote (TDX v5,
  SGX) is `malformed_quote` before any check.

### Migrating to 0.4.0

- Use `loadDcapVerifyQuote(pccsUrl)`. A consumer that builds its own verifier
  module for `makeCollateralVerifier` must now give `@phala/dcap-qvl` itself
  (`verify`, `getCollateral`, `Quote`, `intel`), not the `dcap-qvl` WASM module
  (`js_verify`, `js_get_collateral`). There is no `.wasm` asset to ship, so a
  single-executable build no longer embeds one.
- A synthetic quote in a test must carry a TDX v4 header: `version` 4 as a u16
  LE at byte 0 and `tee_type` 0x81 as a u32 LE at byte 4. Anything else is
  `malformed_quote`.
- The PCCS must serve the PCK CRL and root CA CRL paths (pins-worker does).

## Browser build

The same import resolves, under the `browser` export condition (Vite, webpack,
esbuild with `platform: "browser"`), to `dist/browser.js`: the same surface,
with nothing from `node:*`. The verifier is imported on the first verification,
so a bundler emits it as its own chunk that the page does not load until then.
It is CommonJS; its `"browser": {"crypto": false}` field makes a bundler leave
Node's `crypto` out, and it then verifies with `elliptic` and `asn1.js`. There is
no WebAssembly, so the page's CSP needs no `'wasm-unsafe-eval'`, only the PCCS
origin in `connect-src`.

The verifier reads issuer chains from response headers. Those headers are not
CORS-safelisted, so a cross-origin PCCS must send, besides
`Access-Control-Allow-Origin`:

```
Access-Control-Expose-Headers: TCB-Info-Issuer-Chain, SGX-TCB-Info-Issuer-Chain, SGX-Enclave-Identity-Issuer-Chain, SGX-PCK-CRL-Issuer-Chain
```

Without it the headers read as null and every verification fails to fetch
collateral.

Both builds are tested on the same suites: `pnpm test` runs them under Node and
in headless Chromium (Playwright; `pnpm exec playwright install chromium` once),
and builds the browser entry for production to check the verifier's chunk.
`tests/fixtures/recorded-quote.json` is a real TDX quote with the PCCS responses
recorded for it on 2026-11-24 (the PCK CRL as base64 DER), replayed offline:
any request that was not recorded fails. The tests pin their clock to it.
`pnpm test:coverage` checks at least 80% coverage.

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
