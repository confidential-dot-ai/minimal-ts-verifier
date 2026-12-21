# Cloudflare Worker example

[`worker.ts`](worker.ts) forwards every request it receives, such as `POST /v1/chat/completions`, to a [Confidential Kubernetes](https://github.com/confidential-dot-ai/confidential-kubernetes) router through the attested tunnel. Responses stream back as the router sends them.

- A Cron Trigger runs `attest` every 10 minutes when the key record in KV is missing or expires within 20 minutes, and writes the new record to KV.
- The fetch handler reads the record from KV and seals each request to it with `send`. When no record is stored, it attests on demand.
- When the record has expired or the router answers a sealed `route_digest_changed` or `router_digest_changed` refusal, the router has not run the request. The handler re-reads the record from KV, attests only if KV still holds the record that failed, and sends the request once more. When the router answers HTTP 401, the handler replaces the record the same way but sends the request again only if the new record has a different key ID. The 401 is not sealed, so whoever answers the Worker's HTTPS request could send it after passing the request on; a new key ID shows the router really lost the old key. KV has no compare-and-swap, so isolates that fail at the same moment may each attest. Each attestation costs about 10-50 ms of CPU, one handshake and a few Intel PCS requests. In our tests 240 concurrent requests on a failed record caused 1 to 26 attestations, and all succeeded. A KV lease that made isolates wait for each other did not reduce that and added seconds of latency: KV reads lag the writes by seconds, and KV allows about one write per second to a key. If you need exactly one attestation at a time, hold the record in a Durable Object.
- Any other failure may have reached the backend. The handler answers 502 and does not retry.
- The handler drops the incoming `host`, hop-by-hop, `cf-*`, `x-forwarded-*`, `x-real-ip`, `true-client-ip` and `forwarded` headers, so the end user's address does not reach the backend. It forwards every other header, including `authorization`.

The Worker does not authenticate its callers. Anyone who can reach it can send requests to the router: with their own credentials, or with yours when `API_KEY` is set. Put it behind Cloudflare Access or your own check.

## Quick start: the candidate endpoint

[`wrangler.jsonc`](wrangler.jsonc) is filled in for the candidate endpoint at `https://api.candidate.confidential.ai` (Confidential Kubernetes v0.144.0) and pins only its mesh CA, which is required: the router's mesh leaf must chain to it. The other pins are left out because they change on upgrades: node image measurements on every Confidential Kubernetes release, the route and allowlist digests on every route or policy update. The quote is still fully verified and binds the route digest the router attests, but this example does not read the operator-signed Trust Authority log, so it does not check the node image, the route manifest or the allowlist. To pin them, set `IMAGE_PINS`, `ROUTE_DIGESTS` and `ALLOWLIST_DIGESTS` (see [Configure](#configure)). You supply only your API key and a KV namespace. You need Node 24 or later, a Cloudflare account, and `npx wrangler login` done once.

The steps assume this repository's layout: `worker.ts` imports `../../router-key.ts`, and `wrangler` comes from the repository's `package.json`. If you copied only `router-key.ts` and `attestation.ts` into your own project, fix that import path and install `wrangler` there.

1. Install the dependencies, from the repository root:

   ```sh
   npm ci --ignore-scripts
   cd examples/cloudflare-worker
   ```

2. Choose a Worker name and set it as `"name"` in `wrangler.jsonc`. A deploy replaces any Worker of that name in your account, so do not keep `c8s-attestation-check` if you already have one.

3. Create the KV namespace. This writes its ID into `wrangler.jsonc` as the `RECORDS` binding the Worker reads:

   ```sh
   npx wrangler kv namespace create c8s-attestation-records --binding RECORDS --update-config
   ```

4. Deploy. Wrangler prints the Worker's URL, `https://YOUR_WORKER_NAME.YOUR_SUBDOMAIN.workers.dev`:

   ```sh
   npx wrangler deploy
   ```

5. Store your API key. Paste it at the prompt. This deploys it to the Worker at once:

   ```sh
   npx wrangler secret put API_KEY
   ```

6. List the models:

   ```sh
   curl https://YOUR_WORKER_NAME.YOUR_SUBDOMAIN.workers.dev/v1/models
   ```

7. Stream a chat completion:

   ```sh
   curl -N https://YOUR_WORKER_NAME.YOUR_SUBDOMAIN.workers.dev/v1/chat/completions \
     -H "content-type: application/json" \
     -d '{"model": "deepseek-ai/DeepSeek-V4.1-Flash-1017", "stream": true, "messages": [{"role": "user", "content": "Count from 1 to 10."}]}'
   ```

The first request attests, so it takes a second or two longer. `npx wrangler tail` shows attestation failures with their reason.

With `API_KEY` set, the Worker spends your key for anyone who can reach its URL, so it must authenticate its callers: put it behind Cloudflare Access, or check a shared token before forwarding. For a quick test, delete the Worker when you are done (`npx wrangler delete`).

## Requirements

- A router on the first Confidential Kubernetes release after v0.143.0 (with [confidential-kubernetes#2335](https://github.com/confidential-dot-ai/confidential-kubernetes/pull/2335)) or later, with a front door that serves a certificate from a public CA (mode `acme` or `webpki`). A Worker's `fetch()` answers 526 for a `ta`-mode front door.
- CPU time, measured against the integration router: an `attest` takes 10-90 ms, sealing a request about 2.6 ms, and a streamed response about 0.25 ms per event, so a 4000-token stream takes about 1 s. For long outputs, raise `limits.cpu_ms` in `wrangler.jsonc`.

## Operating it

- Pins apply only when the Worker attests. After you change them, delete the stored record and redeploy, so that isolates drop the record they hold in memory. Otherwise the old record serves for up to an hour:

  ```sh
  npx wrangler kv key delete --binding RECORDS --remote c8s:record
  npx wrangler deploy
  ```

- After an attestation fails, for example on a wrong pin or an unreachable router, each isolate answers with the same error for 30 seconds instead of attesting again on every request.
- During a router restart, callers get 502 `tunnel_failed` with `unsealed HTTP 521` or `526` for up to about 75 seconds: first the router is down, then it serves a certificate Workers do not accept until its ACME certificate is issued. These are not retried, since an unsealed answer says nothing about whether the request ran. The first request after that gets 401, and the Worker re-attests under the new key and sends it again.
- Statuses from the backend, such as 401 `invalid_api_key` or 429 `rate_limit_exceeded`, arrive sealed and pass through unchanged.

## Configure

| name                | kind             | value                                                                               |
| ------------------- | ---------------- | ----------------------------------------------------------------------------------- |
| `RECORDS`           | KV binding       | holds the key record                                                                |
| `ROUTER_URL`        | var              | where the Worker reaches the router, such as `https://api.example.com`              |
| `ROUTER_HOST`       | var, optional    | the host the router routes sealed requests by; defaults to the host of `ROUTER_URL` |
| `MESH_CA_PEM`       | var or secret    | the cluster's mesh CA certificates, PEM; concatenate several during a CA rotation   |
| `IMAGE_PINS`        | var, optional    | JSON list of `{"mrtd", "rtmr1", "rtmr2"}`; measurements are not pinned when unset   |
| `ROUTE_DIGESTS`     | var, optional    | route manifest digests, separated by commas; the attested digest is used when unset |
| `ALLOWLIST_DIGESTS` | var, optional    | allowlist digests, separated by commas; not checked when unset                      |
| `API_KEY`           | secret, optional | sent as the `authorization` bearer token in place of the caller's                   |

`MESH_CA_PEM` is not confidential, but whoever can change it or the KV record can read the requests, so restrict who can edit the Worker.

## Deploy for another router

Follow the quick start, but first set `ROUTER_URL` and the pins in `wrangler.jsonc` for your router. Leave `API_KEY` unset to forward each caller's own `authorization` header.
