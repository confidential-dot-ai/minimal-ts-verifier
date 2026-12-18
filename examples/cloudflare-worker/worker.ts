// A Cloudflare Worker that forwards requests to a C8s router through the
// attested tunnel. A Cron Trigger keeps a verified key record in KV; the fetch
// handler seals each request to it and re-attests once when the router no
// longer accepts the record.
import { attest, type Image, type KeyRecord, type Pins, send, TunnelRefusal } from "../../attestation.ts"

interface Kv {
  get(key: string, type: "json"): Promise<unknown>
  put(key: string, value: string, options?: { expiration?: number; expirationTtl?: number }): Promise<void>
}

interface Env {
  RECORDS: Kv
  /** Where the Worker reaches the router, such as `https://api.example.com`. */
  ROUTER_URL: string
  /** The host the router routes sealed requests by. Defaults to the host of ROUTER_URL. */
  ROUTER_HOST?: string
  /** The cluster's mesh CA certificates, PEM. */
  MESH_CA_PEM: string
  /** JSON list of `{ "mrtd", "rtmr1", "rtmr2" }`. Measurements are not pinned when unset. */
  IMAGE_PINS?: string
  /** Route manifest digests, separated by commas or spaces. The attested digest is used when unset. */
  ROUTE_DIGESTS?: string
  /** Allowlist digests, separated by commas or spaces. Not checked when unset. */
  ALLOWLIST_DIGESTS?: string
}

const RECORD = "c8s:record"
const LEASE = "c8s:lease"
/** Refresh a record that expires within this many seconds. The cron runs every 10 minutes. */
const REFRESH_BEFORE = 20 * 60
/** How long one Worker may attest before another may try again. */
const LEASE_SECONDS = 60

const list = (s?: string) => (s?.trim() ? s.split(/[\s,]+/).filter(Boolean) : undefined)
const pins = (env: Env): Pins => ({
  meshCaPem: env.MESH_CA_PEM,
  images: env.IMAGE_PINS ? (JSON.parse(env.IMAGE_PINS) as Image[]) : undefined,
  routeDigest: list(env.ROUTE_DIGESTS),
  allowlistDigest: list(env.ALLOWLIST_DIGESTS),
})
const seconds = () => Math.floor(Date.now() / 1000)
// The router key outlives a record, so a new record may carry the same key ID.
const same = (a?: KeyRecord, b?: KeyRecord) => JSON.stringify(a) === JSON.stringify(b)
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

async function stored(env: Env): Promise<KeyRecord | undefined> {
  const record = (await env.RECORDS.get(RECORD, "json")) as KeyRecord | null
  return record && record.expiresAt > seconds() + 60 ? record : undefined
}

async function refresh(env: Env): Promise<KeyRecord> {
  const record = await attest(env.ROUTER_URL, pins(env))
  await env.RECORDS.put(RECORD, JSON.stringify(record), { expiration: record.expiresAt })
  console.log(`attested: key ${record.keyId}, route ${record.routeDigests[0]}, router ${record.routerDigests[0] || "unstamped"}`)
  return record
}

/**
 * A record other than `stale`: one another Worker stored, or a fresh one.
 * A Worker that sees a lease waits up to 5 s for the record its holder
 * writes, then attests itself. KV has no compare-and-swap and reads can be
 * stale, so this narrows concurrent attestation but does not prevent it.
 */
async function replace(env: Env, stale?: KeyRecord): Promise<KeyRecord> {
  for (let attempt = 0; ; attempt++) {
    const record = await stored(env)
    if (record && !same(record, stale)) return record
    const lease = (await env.RECORDS.get(LEASE, "json")) as { until: number } | null
    if (!lease || lease.until < seconds() || attempt === 5) break
    await sleep(1000)
  }
  await env.RECORDS.put(LEASE, JSON.stringify({ until: seconds() + LEASE_SECONDS }), { expirationTtl: LEASE_SECONDS })
  return refresh(env)
}

// One lookup per isolate at a time; the record is shared by every request it serves.
let current: Promise<KeyRecord> | undefined
async function record(env: Env, stale?: KeyRecord): Promise<KeyRecord> {
  current ??= stored(env).then((r) => r ?? replace(env))
  const pending = current
  const found = await pending.catch(() => undefined)
  if (found && !same(found, stale)) return found
  if (current === pending) current = replace(env, stale)
  return current
}

/** The router has not run a request it answers this way, so it is safe to send again under a new record. */
const notRun = (error: unknown) =>
  /unsealed HTTP 401|key record expired/.test(String(error)) ||
  (error instanceof TunnelRefusal && ["route_digest_changed", "router_digest_changed"].includes(error.code))

// Headers that describe the hop to this Worker or the end user, not the request.
const DROP = /^(host|connection|keep-alive|transfer-encoding|upgrade|te|trailer|cf-.*|x-forwarded-.*|x-real-ip|true-client-ip|forwarded)$/

export default {
  async scheduled(_controller: unknown, env: Env) {
    const record = await stored(env)
    if (!record || record.expiresAt - seconds() < REFRESH_BEFORE) await refresh(env)
  },

  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url)
    const headers: Record<string, string> = { host: env.ROUTER_HOST ?? new URL(env.ROUTER_URL).host }
    request.headers.forEach((value, name) => {
      if (!DROP.test(name)) headers[name] = value
    })
    const body = request.body ? new Uint8Array(await request.arrayBuffer()) : undefined
    const forward = (r: KeyRecord) => send(env.ROUTER_URL, r, url.pathname + url.search, { method: request.method, headers, body })

    let used: KeyRecord | undefined
    try {
      used = await record(env)
      return await forward(used)
    } catch (first) {
      if (!used || !notRun(first)) return failed(first)
      console.log(`replacing key ${used.keyId}: ${first}`)
      try {
        return await forward(await record(env, used))
      } catch (second) {
        return failed(second)
      }
    }
  },
}

function failed(error: unknown): Response {
  if (error instanceof TunnelRefusal) return Response.json({ error: error.code }, { status: error.status })
  // Anything else may have reached the backend: it is not retried.
  console.error(error)
  return Response.json({ error: "tunnel_failed", detail: String(error) }, { status: 502 })
}
