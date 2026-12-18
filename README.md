# minimal-ts-verifier

One TypeScript file, [`c8s.ts`](c8s.ts), that verifies a C8s router runs in an Intel TDX TEE and then sends requests through its over-encrypted tunnel. It is a small alternative to the full c8s-verify-js library for a client with fixed pins.

The file has two dependencies: `@noble/post-quantum` for the X-Wing key exchange and `cborg` for the tunnel's CBOR envelopes. Hashing, HKDF, AES-GCM and ECDSA use WebCrypto. There is no WASM and no native code.

## Install

Copy `c8s.ts` into your project and install the dependencies. The `--before` date keeps npm from resolving a release newer than the ones this file was tested with:

```sh
npm install --save-exact @noble/post-quantum@0.8.0 cborg@7.0.0 --before=2026-12-11
```

`package.json` in this repository also pins the transitive `@noble/curves` and `@noble/hashes` with `overrides`.

## Use

`connect` runs one attested handshake and returns a `fetch` for the tunnel:

```ts
import { connect } from "./c8s.ts"

const tunnelFetch = await connect("https://ROUTER_HOST", {
  meshCaPem: MESH_CA_PEM,
  mrtd: MRTD,
  rtmr1: RTMR1,
  rtmr2: RTMR2,
  routeDigest: ROUTE_DIGEST,
})

const response = await tunnelFetch("/v1/models", { headers: { authorization: "Bearer TOKEN" } })
console.log(response.status, await response.text())
```

The placeholders:

- `ROUTER_HOST`: the public host of the cluster's router.
- `MESH_CA_PEM`: the cluster's mesh CA certificate.
- `MRTD`, `RTMR1`, `RTMR2`: the node image's measurements from its build manifest, 96 lowercase hex characters each.
- `ROUTE_DIGEST`: the SHA-256 of the route manifest, as `c8s routes digest` prints it.

`tunnelFetch(path, { method, headers, body })` returns a standard `Response` whose body streams as the router sends it. The router routes by the sealed `host` header, which defaults to the host of the base URL.

Call `connect` again when a request fails with HTTP 401, with a `TunnelRefusal` of code `route_digest_changed` or `router_digest_changed`, or when the session reaches the age the router allows.

## What `connect` checks

`connect` throws before any request leaves unless all of these hold:

- The bundle echoes the fresh nonce and X-Wing key, and names the pinned route digest.
- The router's mesh leaf is signed by the pinned mesh CA and is valid now.
- The leaf's key signs the handshake transcript.
- The TDX quote is signed by an Intel-certified quoting enclave: PCK chain up to the Intel SGX root, QE report signature, QE identity, and the PCK and root CRLs.
- The platform, TDX module and QE each have TCB status `UpToDate` in Intel's current TCB info.
- The TD does not run with the debug attribute.
- The quote's report data is the transcript hash, which binds the key exchange to this TD.
- MRTD, RTMR[1] and RTMR[2] are the pinned ones.

## Run in a Cloudflare Worker

`c8s.ts` runs unchanged in a Worker. Two things differ from Node:

- The router must serve a certificate from a public CA (front-door mode `acme` or `webpki`). A Worker's `fetch()` answers 526 for a certificate the Trust Authority issues (mode `ta`).
- A handshake costs CPU time for the X-Wing key exchange in JavaScript, so keep the function `connect` returns in module scope and reuse it across requests.

## Collateral

The verifier fetches Intel's collateral from Intel PCS on every `connect`. Intel PCS sends no CORS headers, so in a browser pass `{ fetch }` as the third argument to serve those four URLs from your own cache.

## What it leaves out

Compared with `c8s verify` and c8s-verify-js, this file does not check:

- RTMR[3], the operator key seed and the measured policy history.
- The matched-workload stamp on the mesh leaf and the allowlist it names.
- Init data (MRCONFIGID) and the CC event log.
- Operator-signed route manifests: it pins one digest, so a route change needs a new pin.

It does not support SEV-SNP, v5 quotes, a TCB status other than `UpToDate`, following sessions, the router key or shared sessions.

## Test

The tests reproduce the c8s golden vectors for the handshake, the sealed requests and the sealed responses byte for byte, and verify recorded TDX quotes against recorded Intel collateral:

```sh
npm ci
npm test
npm run typecheck
```

`test/worker.test.ts` runs the same checks inside `workerd`, the Cloudflare Workers runtime, through `wrangler dev` and without `nodejs_compat`.

Set `LIVE_PCS=1` to also run the checks that fetch collateral from Intel PCS. The tests need Node 24 or later and `openssl`.
