// Runs attestation.ts inside the Workers runtime. The Node driver (../worker.test.ts)
// posts the fixtures and reads back one verdict per check.
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js"
import * as c8s from "../../attestation.ts"

import { b64, hex, mockRouter, ROUTE_DIGEST, unhex } from "../mock-router.ts"

type Bytes = Uint8Array<ArrayBuffer>
const utf8 = (s: string): Bytes => new TextEncoder().encode(s)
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
const replay =
  (pcs: any): typeof fetch =>
  async (input) => {
    const entry = pcs[String(input)]
    if (!entry) return new Response("not recorded", { status: 404 })
    const headers = Object.entries(entry.header ?? {}).map(([k, v]) => [k, (v as string[])[0].replaceAll("+", "%20")] as [string, string])
    return new Response(b64(entry.body), { headers })
  }

async function checks(input: any): Promise<Record<string, () => Promise<void>>> {
  const { handshake: h, tunnel: v, routerKey: k, mesh, origin } = input
  const sid = unhex(v.session_id_hex)
  const secret = await c8s.hkdfKey(unhex(v.request_secret_hex))
  const open = (body: ReadableStream<Uint8Array>) => c8s.openResponse(secret, sid, unhex(v.request_id_hex), v.timestamp, body)
  const stream = (body: string) => new Response(unhex(body)).body!
  const router = await mockRouter(mesh, input.quote, fetch)
  const pins = { meshCaPem: mesh.caPem, mrtd: "00".repeat(48), rtmr1: "00".repeat(48), rtmr2: "00".repeat(48), routeDigest: ROUTE_DIGEST }
  const base = "https://router.example"

  return {
    "X-Wing and the transcript reproduce the handshake vector": async () => {
      const keys = xwing.keygen(unhex(h.xwing_seed_hex))
      equal(hex(keys.publicKey), h.xwing_ek_hex, "encapsulation key")
      const shared = xwing.decapsulate(unhex(h.xwing_ct_hex), keys.secretKey) as Bytes
      equal(hex(shared), h.shared_secret_hex, "shared secret")
      const hash = await c8s.transcriptHash(
        utf8("c8s-verify/v1"),
        utf8(h.front_door_mode),
        await sha256(unhex(h.ca_der_hex)),
        await sha256(unhex(h.leaf_der_hex)),
        unhex(h.xwing_ek_hex),
        unhex(h.xwing_ct_hex),
        unhex(h.session_id_hex),
        unhex(h.nonce_hex),
        unhex(h.route_digest_hex),
      )
      equal(hex(hash), h.transcript_hash_hex, "transcript hash")
    },
    "key request reproduces the router key vector": async () => {
      const keyId = unhex(k.key_id_hex)
      const key = xwing.keygen(unhex(k.seed_hex))
      equal(hex(key.publicKey), k.xwing_ek_hex, "encapsulation key")
      equal(hex(xwing.decapsulate(unhex(k.xwing_ct_hex), key.secretKey)), k.shared_secret_hex, "shared secret")
      equal(
        hex(await c8s.transcriptHash(utf8("c8s/router-key/v1"), keyId, unhex(k.xwing_ek_hex), unhex(k.transcript_hash_hex))),
        k.key_statement_hex,
        "key statement",
      )
      const raw = await c8s.keyRequestSecret(unhex(k.shared_secret_hex), keyId, unhex(k.xwing_ct_hex))
      equal(hex(raw), k.request_secret_hex, "request secret")
      const keySecret = await c8s.hkdfKey(raw)
      equal(
        k.xwing_ct_hex + hex(await c8s.sealRequest(keySecret, keyId, unhex(k.request_plaintext_hex), unhex(k.request_id_hex), k.timestamp)),
        k.request_body_hex,
        "request body",
      )
      const response = await c8s.openResponse(keySecret, keyId, unhex(k.request_id_hex), k.timestamp, stream(k.response_body_hex))
      equal(hex(new Uint8Array(await response.arrayBuffer())), k.body_plaintext_hex, "response body")
    },
    "send() seals a request the router opens, and opens its answer": async () => {
      const response = await c8s.send(base, router.record, "/v1/chat", { method: "POST", body: "hello" }, { fetch: router.fetch })
      const echo: any = await response.json()
      equal(`${response.status} ${echo.method} ${echo.path} ${echo.body} ${echo.expect_route[0]}`, `200 POST /v1/chat hello ${ROUTE_DIGEST}`, "echo")
    },
    "send() raises a sealed refusal": () =>
      rejects(() => c8s.send(base, router.record, "/refused", {}, { fetch: router.fetch }), /refused: 503 route_digest_changed/),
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
      rejects(
        () => c8s.verifyTdxQuote(b64(input.outOfDate.quote), { fetch: replay(input.outOfDate.pcs), now: Date.parse("2026-11-17T22:30:00Z") }),
        /platform TCB status is OutOfDate/,
      ),
    "tampered quote is rejected": async () => {
      const quote = b64(input.quote)
      quote[48 + 136] ^= 1
      await rejects(() => c8s.verifyTdxQuote(quote, { fetch: replay(input.pcs), now: Date.parse("2026-10-16T12:00:00Z") }), /quote signature/)
    },
    "quote verifies with collateral fetched from Intel PCS": async () => {
      const td = await c8s.verifyTdxQuote(b64(input.quote))
      equal(td.mrtd, input.mrtd, "MRTD")
    },
    "attest() runs the handshake up to the quote binding": () =>
      rejects(() => c8s.attest(base, pins, { fetch: router.fetch }), /quote does not bind this handshake/),
    "attest() rejects another mesh CA": () =>
      rejects(() => c8s.attest(base, { ...pins, meshCaPem: mesh.leafPem }, { fetch: router.fetch }), /issuer|signature/),
  }
}

export default {
  async fetch(request: Request): Promise<Response> {
    const results: Record<string, string> = {}
    for (const [name, run] of Object.entries(await checks(await request.json()))) {
      results[name] = await run().then(
        () => "ok",
        (e) => String(e?.stack ?? e),
      )
    }
    return Response.json(results)
  },
}
