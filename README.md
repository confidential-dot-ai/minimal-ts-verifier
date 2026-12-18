# minimal-ts-verifier

Two TypeScript files that verify a [Confidential Kubernetes](https://github.com/confidential-dot-ai/confidential-kubernetes) router runs in an Intel TDX TEE and then send requests through its over-encrypted tunnel. [`router-key.ts`](router-key.ts) runs the attest-pq handshake, verifies the router key and seals requests; it is the module you import. [`attestation.ts`](attestation.ts) verifies the Intel TDX quote with Intel's collateral. Together they are a small alternative to the full c8s-verify-js library for a client with fixed pins.

The files have two dependencies: `@noble/post-quantum` for the X-Wing key exchange and `cborg` for the tunnel's CBOR envelopes. Hashing, HKDF, AES-GCM and ECDSA use WebCrypto. There is no WASM and no native code.

## Install

Copy `router-key.ts` and `attestation.ts` into your project and install the dependencies. The `--before` date keeps npm from resolving a release newer than the ones these files were tested with:

```sh
npm install --save-exact @noble/post-quantum@0.8.0 cborg@7.0.0 --before=2026-12-11
```

`package.json` in this repository also pins the transitive `@noble/curves` and `@noble/hashes` with `overrides`.

## Use

`attest` runs one attested handshake and returns the router's public key as a key record. `send` seals one request to that key:

```ts
import { attest, send } from "./router-key.ts"

const record = await attest("https://ROUTER_HOST", {
  meshCaPem: MESH_CA_PEM,
  images: [{ mrtd: MRTD, rtmr1: RTMR1, rtmr2: RTMR2 }],
  routeDigest: ROUTE_DIGEST,
})

const response = await send("https://ROUTER_HOST", record, "/v1/models", { headers: { authorization: "Bearer TOKEN" } })
console.log(response.status, await response.text())
```

The placeholders:

- `ROUTER_HOST`: the public host of the cluster's router. The router must run Confidential Kubernetes v0.143.0 or later.
- `MESH_CA_PEM`: the cluster's mesh CA certificate.
- `MRTD`, `RTMR1`, `RTMR2`: the node image's measurements from its build manifest, 96 lowercase hex characters each.
- `ROUTE_DIGEST`: the SHA-256 of the route manifest, as `c8s routes digest` prints it.

Only `meshCaPem` is required. It is the cluster's identity: without it, any genuine Confidential Kubernetes router would pass. The other pins are optional:

- Without `images`, the quote is still fully verified (Intel chain, CRLs, collateral, TCB status, non-debug TD), but the node image is not pinned.
- Without `routeDigest`, the record carries the route digest the router attests. The quote binds it, so the router cannot swap it, but the route manifest's content is not checked.
- With `allowlistDigest`, the router's mesh leaf must be stamped with that allowlist.

Each pin accepts a list, and any one of its values passes. This covers a blue/green rollout: `meshCaPem` takes several CAs (as a list or as one PEM string), `images` takes several `{ mrtd, rtmr1, rtmr2 }` images, and `routeDigest` and `allowlistDigest` take several digests. An image matches only as a whole: MRTD, RTMR[1] and RTMR[2] must all come from the same entry.

## Bring your own quote verifier

`attest` verifies the TDX quote with the built-in `verifyTdxQuote`. To use another verifier, such as a service or a library you already trust, pass `verifyQuote`:

```ts
const record = await attest(baseUrl, pins, {
  verifyQuote: async (quote) => {
    const td = await myVerifier(quote)
    return { reportData: td.reportData, mrtd: td.mrtd, rtmr: td.rtmr }
  },
})
```

The function gets the raw quote bytes and returns the report data, MRTD and the four RTMRs as lowercase hex. It must throw unless it checks as much as `verifyTdxQuote` does: the PCK chain up to the Intel SGX root, the root and PCK CRLs, current collateral, TCB status `UpToDate`, and a TD without the debug attribute. `attest` still checks that the report data is the handshake transcript and, with `images` set, that the measurements match a pinned image.

`send(baseUrl, record, path, { method, headers, body })` returns a standard `Response` whose body streams as the router sends it. The router routes by the sealed `host` header, which defaults to the host of the base URL.

## Store the key record

The key record is plain JSON in the format c8s-verify-js reads: the key ID, the X-Wing public key, the route and router digests it was verified under, and an expiry one hour after the handshake. Every `send` encapsulates a fresh secret to the public key, so the client holds no shared secret and many clients or Worker isolates can use one record.

The record needs integrity, not secrecy. Whoever can replace the record can read and answer the requests sealed with it, so store it where only your verifier writes.

Call `attest` again when:

- `send` throws `key record expired`.
- `send` throws `tunnel: unsealed HTTP 401`: the router no longer holds the key. This answer is not sealed, so it does not prove the request did not run. Send a non-idempotent request again only if the new record has a different `keyId`.
- `send` throws a `TunnelRefusal` of code `route_digest_changed` or `router_digest_changed`.

Do not attest again for the other sealed refusals. `request_replayed` means the same sealed bytes reached the router twice. `request_expired` and `clock_skew` mean the client's clock is outside the router's window: on v0.143.0, requests stamped between 90 s behind and 60 s ahead of the router were accepted. Fix the clock instead; a `clock_skew` refusal carries the router's `time`.

## What `attest` checks

`attest` throws unless all of these hold:

- The bundle echoes the fresh nonce and X-Wing key, and names a pinned route digest when `routeDigest` is set.
- The router's mesh leaf is signed by a pinned mesh CA and is valid now.
- The leaf's key signs the handshake transcript.
- The leaf's key signs the router key statement, which binds the key ID and the public key to the transcript.
- The TDX quote is signed by an Intel-certified quoting enclave: PCK chain up to the Intel SGX root, QE report signature, QE identity, and the PCK and root CRLs.
- The platform, TDX module and QE each have TCB status `UpToDate` in Intel's current TCB info.
- The TD does not run with the debug attribute.
- The quote's report data is the transcript hash, which binds the handshake to this TD.
- With `images` set, MRTD, RTMR[1] and RTMR[2] are those of one pinned image.
- With `allowlistDigest` set, the leaf's matched-workload stamp names a pinned allowlist.

Every sealed request names the record's route and router digests. The router refuses the request when its own digests differ.

## Run in a Cloudflare Worker

Both files run unchanged in a Worker. [`examples/cloudflare-worker`](examples/cloudflare-worker) is a complete Worker that keeps a key record in KV and forwards requests through the tunnel. Two things differ from Node:

- The router must serve a certificate from a public CA (front-door mode `acme` or `webpki`). A Worker's `fetch()` answers 526 for a certificate the Trust Authority issues (mode `ta`).
- Isolates share no memory, so store the key record in Workers KV or a Durable Object and run `attest` only when the stored record is missing or expired.

## Collateral

The verifier fetches Intel's collateral from Intel PCS on every `attest`. Intel PCS sends no CORS headers, so in a browser pass `{ fetch }` as the third argument to serve those four URLs from your own cache.

## What it leaves out

Compared with `c8s verify` and c8s-verify-js, these files do not check:

- RTMR[3], the operator key seed and the measured policy history.
- The content of the allowlist the mesh leaf is stamped with: it can pin the allowlist digest only.
- Init data (MRCONFIGID) and the CC event log.
- Operator-signed route manifests: it pins route digests or takes the attested one, and does not read the manifest.

It does not support SEV-SNP, v5 quotes, a TCB status other than `UpToDate`, sessions, following sessions or shared sessions.

## Test

The tests reproduce the Confidential Kubernetes golden vectors for the handshake, the router key, the sealed requests and the sealed responses byte for byte, and verify recorded TDX quotes against recorded Intel collateral:

```sh
npm ci --ignore-scripts
npm test
npm run typecheck
npm run lint
```

`test/worker.test.ts` runs the same checks inside `workerd`, the Cloudflare Workers runtime, through `wrangler dev` and without `nodejs_compat`.

Set `LIVE_PCS=1` to also run the checks that fetch collateral from Intel PCS. The tests need Node 24 or later and `openssl`.

`npm run lint` checks lint rules and formatting with Biome, and `npm run format` applies the fixes. CI runs the same commands on Node 24 and 26.
