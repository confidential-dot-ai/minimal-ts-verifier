# Cloudflare Worker example

[`worker.ts`](worker.ts) forwards every request it receives, such as `POST /v1/chat/completions`, to a [Confidential Kubernetes](https://github.com/confidential-dot-ai/confidential-kubernetes) router through the attested tunnel. Responses stream back as the router sends them.

- A Cron Trigger runs `attest` every 10 minutes when the key record in KV is missing or expires within 20 minutes, and writes the new record to KV.
- The fetch handler reads the record from KV and seals each request to it with `send`. When no record is stored, it attests on demand.
- When the record has expired or the router answers a sealed `route_digest_changed` or `router_digest_changed` refusal, the router has not run the request. The handler re-reads the record from KV, attests only if KV still holds the record that failed, and sends the request once more. When the router answers HTTP 401, the handler replaces the record the same way but sends the request again only if the new record has a different key ID. The 401 is not sealed, so whoever answers the Worker's HTTPS request could send it after passing the request on; a new key ID shows the router really lost the old key. KV has no compare-and-swap, so isolates that fail at the same moment may each attest. Each attestation costs about 10-50 ms of CPU, one handshake and a few Intel PCS requests. In our tests 240 concurrent requests on a failed record caused 1 to 26 attestations, and all succeeded. A KV lease that made isolates wait for each other did not reduce that and added seconds of latency: KV reads lag the writes by seconds, and KV allows about one write per second to a key. If you need exactly one attestation at a time, hold the record in a Durable Object.
- Any other failure may have reached the backend. The handler answers 502 and does not retry.
- The handler drops the incoming `host`, hop-by-hop, `cf-*`, `x-forwarded-*`, `x-real-ip`, `true-client-ip` and `forwarded` headers, so the end user's address does not reach the backend. It forwards every other header, including `authorization`.

The Worker does not authenticate its callers. Anyone who can reach it can send requests to the router with their own credentials. Put it behind Cloudflare Access or your own check if the backend needs no credentials.

## Requirements

- Workers Paid. An `attest` took 7-53 ms of CPU and a streamed chat completion 15-47 ms in our tests, more than the Free plan's 10 ms.
- A router on the first Confidential Kubernetes release after v0.143.0 (with [confidential-kubernetes#2335](https://github.com/confidential-dot-ai/confidential-kubernetes/pull/2335)) or later, with a front door that serves a certificate from a public CA (mode `acme` or `webpki`). A Worker's `fetch()` answers 526 for a `ta`-mode front door.

## Configure

| name                | kind          | value                                                                               |
| ------------------- | ------------- | ----------------------------------------------------------------------------------- |
| `RECORDS`           | KV binding    | holds the key record                                                                |
| `ROUTER_URL`        | var           | where the Worker reaches the router, such as `https://api.example.com`              |
| `ROUTER_HOST`       | var, optional | the host the router routes sealed requests by; defaults to the host of `ROUTER_URL` |
| `MESH_CA_PEM`       | secret        | the cluster's mesh CA certificates, PEM; concatenate several during a CA rotation   |
| `IMAGE_PINS`        | var, optional | JSON list of `{"mrtd", "rtmr1", "rtmr2"}`; measurements are not pinned when unset   |
| `ROUTE_DIGESTS`     | var, optional | route manifest digests, separated by commas; the attested digest is used when unset |
| `ALLOWLIST_DIGESTS` | var, optional | allowlist digests, separated by commas; not checked when unset                      |

`MESH_CA_PEM` is a secret only because a multi-line value is easier to set that way. It is not confidential, but whoever can change it or the KV record can read the requests, so restrict who can edit the Worker.

## Deploy

From the repository root:

```sh
npm ci --ignore-scripts
cd examples/cloudflare-worker
npx wrangler kv namespace create c8s-attestation-records
```

Put the printed namespace ID in `wrangler.jsonc` as the `RECORDS` ID and set `ROUTER_URL` and the optional vars. Then:

```sh
npx wrangler secret put MESH_CA_PEM < mesh-ca.pem
npx wrangler deploy
```

Test it:

```sh
curl https://c8s-attestation-check.YOUR_SUBDOMAIN.workers.dev/v1/chat/completions \
  -H "authorization: Bearer $API_KEY" -H "content-type: application/json" \
  -d '{"model": "MODEL", "stream": true, "messages": [{"role": "user", "content": "Hello"}]}'
```

The first request attests, so it takes a second or two longer. `npx wrangler tail` shows attestation failures with their reason.
