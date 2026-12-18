// Runs c8s.ts inside the Workers runtime. The Node driver (../worker.test.ts)
// posts the fixtures and reads back one verdict per check.
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js"
import * as c8s from "../../c8s.ts"

type Bytes = Uint8Array<ArrayBuffer>
const utf8 = (s: string): Bytes => new TextEncoder().encode(s)
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("")
const unhex = (s: string): Bytes => Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16))
const b64 = (s: string): Bytes => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0))
const b64url = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
const der = (pem: string) => b64(pem.replace(/-----[^-]+-----|\s/g, ""))
const sha256 = async (b: Bytes): Promise<Bytes> => new Uint8Array(await crypto.subtle.digest("SHA-256", b))

function equal(got: unknown, want: unknown, what: string) {
  if (got !== want) throw new Error(`${what} = ${got}, want ${want}`)
}

async function rejects(run: () => Promise<unknown>, want: RegExp) {
  try {
    await run()
  } catch (e) {
    if (want.test(String(e))) return
    throw new Error(`rejected with ${e}, want ${want}`)
  }
  throw new Error(`did not reject, want ${want}`)
}

/** Intel PCS answers recorded with a quote, served in place of the network. */
const replay = (pcs: any): typeof fetch => async (input) => {
  const entry = pcs[String(input)]
  if (!entry) return new Response("not recorded", { status: 404 })
  const headers = Object.entries(entry.header ?? {}).map(([k, v]) => [k, (v as string[])[0].replaceAll("+", "%20")] as [string, string])
  return new Response(b64(entry.body), { headers })
}

async function checks(input: any): Promise<Record<string, () => Promise<void>>> {
  const { handshake: h, tunnel: v, mesh, origin } = input
  const sid = unhex(v.session_id_hex)
  const secrets = await c8s.sessionSecrets(unhex(v.shared_secret_hex), unhex(v.transcript_hash_hex))
  const secret = await c8s.hkdfKey(secrets.requestSecret)
  const open = (body: ReadableStream<Uint8Array>) => c8s.openResponse(secret, sid, unhex(v.request_id_hex), v.timestamp, body)
  const stream = (body: string) => new Response(unhex(body)).body!
  const transcript = async (mode: string, caDer: Bytes, leafDer: Bytes, ...rest: Bytes[]) =>
    c8s.transcriptHash(utf8("c8s-verify/v1"), utf8(mode), await sha256(caDer), await sha256(leafDer), ...rest)

  // A router with a genuine mesh identity that answers with another handshake's quote.
  const route = "55".repeat(32)
  const leafKey = await crypto.subtle.importKey("pkcs8", der(mesh.leafKeyPem), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"])
  const router: typeof fetch = async (target, init) => {
    if (!String(target).endsWith("/.well-known/c8s/attest-pq")) return fetch(target, init)
    const request = JSON.parse(init!.body as string)
    const ek = b64(request.xwing_ek)
    const { cipherText } = xwing.encapsulate(ek)
    const sessionId = crypto.getRandomValues(new Uint8Array(16))
    const hash = await transcript("acme", der(mesh.caPem), der(mesh.leafPem), ek, cipherText as Bytes, sessionId, b64(request.nonce), unhex(route))
    const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-384" }, leafKey, hash))
    const int = (b: Uint8Array) => (b[0] & 0x80 ? [2, b.length + 1, 0, ...b] : [2, b.length, ...b])
    const body = [...int(raw.slice(0, 32)), ...int(raw.slice(32))]
    return Response.json({
      version: "c8s/attest-pq/v1", platform: "tdx", nonce: request.nonce, evidence: { quote: input.quote },
      ta_cert_pem: mesh.leafPem + mesh.caPem, front_door_mode: "acme", xwing_ek: request.xwing_ek, xwing_ct: b64url(cipherText),
      session_id: b64url(sessionId), route_digest: route,
      identity_proof: { algorithm: "ecdsa-sha384", leaf_sha256: b64url(await sha256(der(mesh.leafPem))), mesh_ca_sha256: b64url(await sha256(der(mesh.caPem))), signature: b64url(Uint8Array.from([0x30, body.length, ...body])) },
    })
  }
  const pins = { meshCaPem: mesh.caPem, mrtd: "00".repeat(48), rtmr1: "00".repeat(48), rtmr2: "00".repeat(48), routeDigest: route }

  return {
    "X-Wing and key schedule reproduce the handshake vector": async () => {
      const keys = xwing.keygen(unhex(h.xwing_seed_hex))
      equal(hex(keys.publicKey), h.xwing_ek_hex, "encapsulation key")
      const shared = xwing.decapsulate(unhex(h.xwing_ct_hex), keys.secretKey) as Bytes
      equal(hex(shared), h.shared_secret_hex, "shared secret")
      const hash = await transcript(h.front_door_mode, unhex(h.ca_der_hex), unhex(h.leaf_der_hex), unhex(h.xwing_ek_hex), unhex(h.xwing_ct_hex), unhex(h.session_id_hex), unhex(h.nonce_hex), unhex(h.route_digest_hex))
      equal(hex(hash), h.transcript_hash_hex, "transcript hash")
      const derived = await c8s.sessionSecrets(shared, hash)
      equal(hex(derived.requestSecret), h.request_secret_hex, "request secret")
      equal(hex(derived.exporter), h.exporter_hex, "exporter")
    },
    "sealed request reproduces the tunnel vector": async () => {
      const body = await c8s.sealRequest(secret, sid, unhex(v.request_plaintext_hex), unhex(v.request_id_hex), v.timestamp)
      equal(hex(body), v.request_body_hex, "request body")
    },
    "sealed request crosses fetch() unchanged": async () => {
      const body = await c8s.sealRequest(secret, sid, unhex(v.request_plaintext_hex), unhex(v.request_id_hex), v.timestamp)
      const echoed = await fetch(`${origin}/echo`, { method: "POST", headers: { "content-type": "application/octet-stream" }, body })
      equal(await echoed.text(), v.request_body_hex, "echoed body")
    },
    "streamed response opens from a fetch() body": async () => {
      const sealed = await fetch(`${origin}/sealed`)
      const response = await open(sealed.body!)
      equal(response.status, 200, "status")
      equal(response.headers.get("content-type"), "text/event-stream", "content-type")
      equal(hex(new Uint8Array(await response.arrayBuffer())), v.response_body_plaintext_hex, "body")
    },
    "response cases open or refuse as the vectors say": async () => {
      for (const c of v.response_cases) {
        if (c.refusal) {
          await rejects(() => open(stream(c.response_body_hex)), new RegExp(`refused: ${c.status} ${c.refusal.error}`))
          continue
        }
        const response = await open(stream(c.response_body_hex))
        equal(response.status, c.status, `${c.name} status`)
        equal(hex(new Uint8Array(await response.arrayBuffer())), c.body_plaintext_hex, `${c.name} body`)
      }
    },
    "invalid responses are rejected": async () => {
      for (const c of v.invalid_cases.filter((c: any) => c.response_body_hex)) {
        await rejects(async () => (await open(stream(c.response_body_hex))).arrayBuffer(), /authentication|malformed|after the final|CBOR/i)
      }
      await rejects(async () => (await open(stream(v.response_body_hex.slice(0, -2)))).arrayBuffer(), /truncated/)
    },
    "UpToDate quote verifies with recorded collateral": async () => {
      const td = await c8s.verifyTdxQuote(b64(input.quote), { fetch: replay(input.pcs), now: Date.parse("2026-10-16T12:00:00Z") })
      equal(td.mrtd, input.mrtd, "MRTD")
    },
    "OutOfDate quote is rejected": () =>
      rejects(() => c8s.verifyTdxQuote(b64(input.outOfDate.quote), { fetch: replay(input.outOfDate.pcs), now: Date.parse("2026-11-17T22:30:00Z") }), /platform TCB status is OutOfDate/),
    "tampered quote is rejected": async () => {
      const quote = b64(input.quote)
      quote[48 + 136] ^= 1
      await rejects(() => c8s.verifyTdxQuote(quote, { fetch: replay(input.pcs), now: Date.parse("2026-10-16T12:00:00Z") }), /quote signature/)
    },
    "quote verifies with collateral fetched from Intel PCS": async () => {
      const td = await c8s.verifyTdxQuote(b64(input.quote))
      equal(td.mrtd, input.mrtd, "MRTD")
    },
    "connect() runs the handshake up to the quote binding": () =>
      rejects(() => c8s.connect("https://router.example", pins, { fetch: router }), /quote does not bind this handshake/),
    "connect() rejects another mesh CA": () =>
      rejects(() => c8s.connect("https://router.example", { ...pins, meshCaPem: mesh.leafPem }, { fetch: router }), /issuer|signature/),
  }
}

export default {
  async fetch(request: Request): Promise<Response> {
    const results: Record<string, string> = {}
    for (const [name, run] of Object.entries(await checks(await request.json()))) {
      results[name] = await run().then(() => "ok", (e) => String(e?.stack ?? e))
    }
    return Response.json(results)
  },
}
