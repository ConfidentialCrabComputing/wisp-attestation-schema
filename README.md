# @confidentialcrabcomputing/attestation-schema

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

## The signing convention (byte-exact)

The signature covers the **exact file bytes**: `payload = base64(bytes)` and
`signature = base64(ed25519 over bytes)`. A verifier checks the signature over the
decoded bytes and then `JSON.parse`s **those same bytes** — there is no JSON
re-serialization between the two, so no canonicalization gap can let a tampered
document through. A signer must `JSON.parse` only to schema-validate (and to refuse
an unversioned document), never to re-serialize before signing.

`schemaVersion` (`z.literal(1)`) is the in-band wire contract. A
backward-incompatible document change bumps this literal **and** this package's
major version together; both consumer repos upgrade in lockstep. An agent on the
old major rejects a document carrying a new `schemaVersion` (it fails
`parseExpectedDocument` → fail-closed), so a mismatch degrades safely to "no new
pins adopted," never "wrong pins adopted."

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
