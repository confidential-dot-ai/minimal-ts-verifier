// A Cloudflare Worker that forwards requests to a Confidential Kubernetes router through the
// attested tunnel. A Cron Trigger keeps a verified key record in KV; the fetch
// handler seals each request to it and re-attests once when the router no
// longer accepts the record.
import { attest, type Image, type KeyRecord, type Pins, send, TunnelRefusal } from "../../router-key.ts"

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
  /** When set, sent as `authorization: Bearer …` in place of the caller's. Anyone who can reach the Worker then uses this key. */
  API_KEY?: string
}

const RECORD = "c8s:record"
/** Refresh a record that expires within this many seconds. The cron runs every 10 minutes. */
const REFRESH_BEFORE = 20 * 60

const splitList = (value?: string) => (value?.trim() ? value.split(/[\s,]+/).filter(Boolean) : undefined)
const pins = (env: Env): Pins => ({
  meshCaPem: env.MESH_CA_PEM,
  images: env.IMAGE_PINS ? (JSON.parse(env.IMAGE_PINS) as Image[]) : undefined,
  routeDigest: splitList(env.ROUTE_DIGESTS),
  allowlistDigest: splitList(env.ALLOWLIST_DIGESTS),
})
const seconds = () => Math.floor(Date.now() / 1000)
// The router key outlives a record, so a new record may carry the same key ID.
const sameRecord = (a?: KeyRecord, b?: KeyRecord) => JSON.stringify(a) === JSON.stringify(b)

async function storedRecord(env: Env): Promise<KeyRecord | undefined> {
  const record = (await env.RECORDS.get(RECORD, "json")) as KeyRecord | null
  return record && record.expiresAt > seconds() + 60 ? record : undefined
}

// After a failed attest, fail fast for a while: each attest costs a handshake and several Intel PCS requests.
const ATTEST_BACKOFF_MS = 30_000
let lastFailure: { at: number; error: unknown } | undefined

async function attestAndStore(env: Env): Promise<KeyRecord> {
  if (lastFailure && Date.now() - lastFailure.at < ATTEST_BACKOFF_MS) throw lastFailure.error
  const record = await attest(env.ROUTER_URL, pins(env)).catch((error) => {
    lastFailure = { at: Date.now(), error }
    throw error
  })
  lastFailure = undefined
  console.log(`attested: key ${record.keyId}, route ${record.routeDigests[0]}, router ${record.routerDigests[0] || "unstamped"}`)
  // KV allows about one write per second to a key; a record that is not stored still serves this isolate.
  await env.RECORDS.put(RECORD, JSON.stringify(record), { expiration: record.expiresAt }).catch((e) => console.error(`storing the record: ${e}`))
  return record
}

/**
 * A record other than `stale`: one another isolate stored meanwhile, or a
 * fresh one. KV has no compare-and-swap, so isolates that fail at the same
 * moment may each attest. A KV lease that made them wait did not help (see README).
 */
async function replaceRecord(env: Env, stale?: KeyRecord): Promise<KeyRecord> {
  const record = await storedRecord(env)
  return record && !sameRecord(record, stale) ? record : attestAndStore(env)
}

// One lookup per isolate at a time; the record is shared by every request it serves.
let current: Promise<KeyRecord> | undefined
async function currentRecord(env: Env, stale?: KeyRecord): Promise<KeyRecord> {
  current ??= storedRecord(env).then((found) => found ?? replaceRecord(env))
  const pending = current
  const found = await pending.catch(() => undefined)
  if (found && !sameRecord(found, stale)) return found
  if (current === pending) current = replaceRecord(env, stale)
  return current
}

/** A request that failed this way never ran: the refusal is sealed by the router, or the record expired before sending. */
const notRun = (error: unknown) =>
  /key record expired/.test(String(error)) || (error instanceof TunnelRefusal && ["route_digest_changed", "router_digest_changed"].includes(error.code))

/**
 * The router answers 401 when it no longer holds the key. The answer is not
 * sealed, though: whoever answers the HTTPS request could pass the request on
 * and then answer 401. Only a new router key shows the router lost the old one.
 */
const keyRejected = (error: unknown) => /unsealed HTTP 401/.test(String(error))

// Headers that describe the hop to this Worker or the end user, not the request.
const DROP = /^(host|connection|keep-alive|transfer-encoding|upgrade|te|trailer|cf-.*|x-forwarded-.*|x-real-ip|true-client-ip|forwarded)$/

export default {
  async scheduled(_controller: unknown, env: Env) {
    const record = await storedRecord(env)
    if (!record || record.expiresAt - seconds() < REFRESH_BEFORE) await attestAndStore(env)
  },

  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url)
    const headers: Record<string, string> = { host: env.ROUTER_HOST ?? new URL(env.ROUTER_URL).host }
    request.headers.forEach((value, name) => {
      if (!DROP.test(name)) headers[name] = value
    })
    if (env.API_KEY) headers.authorization = `Bearer ${env.API_KEY}`
    const body = request.body ? new Uint8Array(await request.arrayBuffer()) : undefined
    const forward = (keyRecord: KeyRecord) => send(env.ROUTER_URL, keyRecord, url.pathname + url.search, { method: request.method, headers, body })

    let used: KeyRecord | undefined
    try {
      used = await currentRecord(env)
      return await forward(used)
    } catch (first) {
      if (!used || !(notRun(first) || keyRejected(first))) return failed(first)
      console.log(`replacing key ${used.keyId}: ${first}`)
      try {
        const replacement = await currentRecord(env, used)
        if (keyRejected(first) && replacement.keyId === used.keyId) return failed(first)
        return await forward(replacement)
      } catch (second) {
        return failed(second)
      }
    }
  },
}

function failed(error: unknown): Response {
  if (error instanceof TunnelRefusal) {
    const status = error.status >= 200 && error.status <= 599 ? error.status : 502
    return Response.json({ error: error.code }, { status })
  }
  // Anything else may have reached the backend: it is not retried.
  console.error(error)
  return Response.json({ error: "tunnel_failed", detail: String(error) }, { status: 502 })
}
