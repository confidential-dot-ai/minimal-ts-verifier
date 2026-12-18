import { test } from "node:test"
import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import { mkdtempSync, readFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js"
import * as c8s from "../c8s.ts"

const data = (name: string) => readFileSync(new URL(`./data/${name}`, import.meta.url))
const json = (name: string) => JSON.parse(data(name).toString())
const unhex = (s: string) => new Uint8Array(Buffer.from(s, "hex"))
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex")
const stream = (b: Uint8Array, chunk = 7) =>
  new ReadableStream<Uint8Array>({
    start(c) {
      for (let i = 0; i < b.length; i += chunk) c.enqueue(b.slice(i, i + chunk))
      c.close()
    },
  })
const plain = (v: unknown): unknown =>
  v instanceof Map ? Object.fromEntries([...v].map(([k, x]) => [k, plain(x)])) : Array.isArray(v) ? v.map(plain) : v

test("handshake vector", async () => {
  const v = json("attest_pq_handshake_vectors.json")
  const keys = xwing.keygen(unhex(v.xwing_seed_hex))
  assert.equal(hex(keys.publicKey), v.xwing_ek_hex)
  const shared = xwing.decapsulate(unhex(v.xwing_ct_hex), keys.secretKey)
  assert.equal(hex(shared), v.shared_secret_hex)
  const sha256 = async (b: Uint8Array<ArrayBuffer>) => new Uint8Array(await crypto.subtle.digest("SHA-256", b))
  const transcript = await c8s.transcriptHash(
    new TextEncoder().encode("c8s-verify/v1"), new TextEncoder().encode(v.front_door_mode),
    await sha256(unhex(v.ca_der_hex)), await sha256(unhex(v.leaf_der_hex)),
    unhex(v.xwing_ek_hex), unhex(v.xwing_ct_hex), unhex(v.session_id_hex), unhex(v.nonce_hex), unhex(v.route_digest_hex))
  assert.equal(hex(transcript), v.transcript_hash_hex)
  const secrets = await c8s.sessionSecrets(shared as any, transcript)
  assert.equal(hex(secrets.requestSecret), v.request_secret_hex)
  assert.equal(hex(secrets.exporter), v.exporter_hex)
})

test("tunnel vectors", async (t) => {
  const v = json("tunnel_v2_vectors.json")
  const sid = unhex(v.session_id_hex)
  const secrets = await c8s.sessionSecrets(unhex(v.shared_secret_hex), unhex(v.transcript_hash_hex))
  assert.equal(hex(secrets.requestSecret), v.request_secret_hex)
  assert.equal(hex(secrets.exporter), v.exporter_hex)
  const secret = await c8s.hkdfKey(secrets.requestSecret)
  const open = (body: string) => c8s.openResponse(secret, sid, unhex(v.request_id_hex), v.timestamp, stream(unhex(body)))

  await t.test("request", async () => {
    const decoded = plain(c8s.cborDecode(unhex(v.request_plaintext_hex)))
    assert.equal(hex(c8s.cborEncode(decoded)), v.request_plaintext_hex)
    const body = await c8s.sealRequest(secret, sid, unhex(v.request_plaintext_hex), unhex(v.request_id_hex), v.timestamp)
    assert.equal(hex(body), v.request_body_hex)
    for (const c of v.request_cases) {
      assert.equal(hex(c8s.cborEncode(plain(c8s.cborDecode(unhex(c.request_plaintext_hex))))), c.request_plaintext_hex, c.name)
      assert.equal(hex(await c8s.sealRequest(secret, sid, unhex(c.request_plaintext_hex), unhex(c.request_id_hex), c.timestamp)), c.request_body_hex, c.name)
    }
  })

  await t.test("streamed response", async () => {
    const response = await open(v.response_body_hex)
    assert.equal(response.status, 200)
    assert.equal(response.headers.get("content-type"), "text/event-stream")
    assert.equal(hex(new Uint8Array(await response.arrayBuffer())), v.response_body_plaintext_hex)
  })

  for (const c of v.response_cases) {
    await t.test(c.name, async () => {
      if (c.refusal) {
        await assert.rejects(open(c.response_body_hex), (e: any) => {
          assert.ok(e instanceof c8s.TunnelRefusal)
          assert.equal(e.status, c.status)
          assert.equal(e.code, c.refusal.error)
          if (c.refusal.time) assert.equal(e.members.get("time"), c.refusal.time)
          if (c.refusal.route_digest_hex) assert.equal(hex(e.members.get("route_digest") as Uint8Array), c.refusal.route_digest_hex)
          if (c.refusal.ta_cert_pem) assert.equal(e.members.get("ta_cert_pem"), c.refusal.ta_cert_pem)
          return true
        })
        return
      }
      const response = await open(c.response_body_hex)
      assert.equal(response.status, c.status)
      assert.equal(hex(new Uint8Array(await response.arrayBuffer())), c.body_plaintext_hex)
    })
  }

  for (const c of v.invalid_cases.filter((c: any) => c.response_body_hex)) {
    await t.test(c.name, async () => {
      const want = { authentication_failed: /failed authentication/, malformed: /malformed|after the final/, malformed_envelope: /CBOR|malformed tunnel/ }[c.want as string]!
      await assert.rejects(async () => (await open(c.response_body_hex)).arrayBuffer(), want)
    })
  }

  await t.test("truncated", async () => {
    const whole = unhex(v.response_body_hex)
    for (const cut of [5, 16, 20, 60, whole.length - 1]) {
      await assert.rejects(async () => (await c8s.openResponse(secret, sid, unhex(v.request_id_hex), v.timestamp, stream(whole.slice(0, cut)))).arrayBuffer(), /truncated/, `cut at ${cut}`)
    }
  })
})

// Intel PCS answers recorded with the quote, served in place of the network.
const replay = (name: string): typeof fetch => async (input) => {
  const entry = json(name)[String(input)]
  if (!entry) return new Response("not recorded", { status: 404 })
  const headers = Object.entries(entry.header ?? {}).map(([k, v]) => [k, (v as string[])[0].replaceAll("+", "%20")] as [string, string])
  return new Response(Buffer.from(entry.body, "base64"), { headers })
}
const recorded = replay("pcs.json")
const then = Date.parse("2026-10-16T12:00:00Z")
const quote = () => new Uint8Array(data("quote.bin"))

test("TDX quote", async (t) => {
  await t.test("verifies", async () => {
    const td = await c8s.verifyTdxQuote(quote(), { fetch: recorded, now: then })
    console.log(td)
    assert.match(td.mrtd, /^[0-9a-f]{96}$/)
  })
  const flips: [string, number, RegExp][] = [
    ["TEE_TCB_SVN", 48, /quote signature/], ["MRTD", 48 + 136, /quote signature/], ["RTMR1", 48 + 376, /quote signature/],
    ["report_data", 48 + 520, /quote signature/], ["quote signature", 636, /quote signature/], ["attestation key", 636 + 64, /bind the attestation key/],
    ["QE report", 636 + 134 + 130, /QE report signature/], ["QE signature", 636 + 134 + 384, /QE report signature/], ["QE auth data", 636 + 134 + 450, /bind the attestation key/],
    ["PCK chain", 636 + 134 + 600, /./], ["version", 0, /v4 quote/],
  ]
  for (const [name, at, want] of flips) {
    await t.test(`rejects a flipped ${name}`, async () => {
      const q = quote()
      q[at] ^= 1
      await assert.rejects(c8s.verifyTdxQuote(q, { fetch: recorded, now: then }), want)
    })
  }
  await t.test("rejects an OutOfDate platform, as c8s verify does", async () => {
    const evidence = json("tdx-evidence.json").evidence
    const outOfDate = new Uint8Array(Buffer.from(evidence.quote, "base64"))
    await assert.rejects(c8s.verifyTdxQuote(outOfDate, { fetch: replay("tdx-pcs-collateral.json"), now: Date.parse("2026-11-17T22:30:00Z") }), /platform TCB status is OutOfDate/)
  })
  await t.test("rejects stale collateral", () => assert.rejects(c8s.verifyTdxQuote(quote(), { fetch: recorded, now: Date.now() }), /not current|not valid now/))
  await t.test("rejects a truncated quote", () => assert.rejects(c8s.verifyTdxQuote(quote().slice(0, 4000), { fetch: recorded, now: then }), /truncated/))
  await t.test("rejects tampered TCB info", async () => {
    const tampered: typeof fetch = async (input) => {
      const r = await recorded(input)
      if (!String(input).includes("/tcb?")) return r
      return new Response((await r.text()).replace("OutOfDate", "UpToDate"), { headers: r.headers })
    }
    await assert.rejects(c8s.verifyTdxQuote(quote(), { fetch: tampered, now: then }), /tcbInfo signature/)
  })
})

// A router with a genuine mesh identity but another handshake's quote.
test("connect", async (t) => {
  // A throwaway mesh CA and router leaf, minted by openssl.
  const dir = mkdtempSync(join(tmpdir(), "mesh-"))
  const at = (name: string) => join(dir, name)
  const openssl = (...args: string[]) => execFileSync("openssl", args, { stdio: ["ignore", "pipe", "ignore"] }).toString()
  openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", at("ca.key"))
  openssl("req", "-x509", "-new", "-key", at("ca.key"), "-sha256", "-days", "30", "-subj", "/CN=test mesh CA", "-out", at("ca.pem"))
  openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", at("leaf.key"))
  openssl("req", "-new", "-key", at("leaf.key"), "-subj", "/CN=router", "-out", at("leaf.csr"))
  openssl("x509", "-req", "-in", at("leaf.csr"), "-CA", at("ca.pem"), "-CAkey", at("ca.key"), "-CAcreateserial", "-days", "7", "-sha256", "-out", at("leaf.pem"))
  const caPem = readFileSync(at("ca.pem"), "utf8")
  const leafPem = readFileSync(at("leaf.pem"), "utf8")
  const der = (pem: string) => new Uint8Array(Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ""), "base64"))
  const leafKey = await crypto.subtle.importKey("pkcs8", der(readFileSync(at("leaf.key"), "utf8")), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"])
  const route = "55".repeat(32)
  const b64url = (b: Uint8Array) => Buffer.from(b).toString("base64url")
  const sha256 = async (b: Uint8Array<ArrayBuffer>) => new Uint8Array(await crypto.subtle.digest("SHA-256", b))
  const router = (change: (bundle: any) => void = () => {}): typeof fetch => async (input, init) => {
    if (!String(input).endsWith("/.well-known/c8s/attest-pq")) return (process.env.LIVE_PCS ? fetch : recorded)(input)
    const request = JSON.parse(init!.body as string)
    const ek = Buffer.from(request.xwing_ek, "base64url")
    const { cipherText } = xwing.encapsulate(ek)
    const sessionId = crypto.getRandomValues(new Uint8Array(16))
    const transcript = await c8s.transcriptHash(
      new TextEncoder().encode("c8s-verify/v1"), new TextEncoder().encode("acme"), await sha256(der(caPem)), await sha256(der(leafPem)),
      ek, cipherText as any, sessionId, Buffer.from(request.nonce, "base64url"), unhex(route))
    const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-384" }, leafKey, transcript))
    const int = (b: Uint8Array) => { const n = b[0] & 0x80 ? [0, ...b] : [...b]; return [2, n.length, ...n] }
    const body = [...int(raw.slice(0, 32)), ...int(raw.slice(32))]
    const bundle = {
      version: "c8s/attest-pq/v1", platform: "tdx", generation: "", nonce: request.nonce,
      evidence: { quote: Buffer.from(quote()).toString("base64") },
      ta_cert_pem: leafPem + caPem, front_door_mode: "acme", xwing_ek: request.xwing_ek, xwing_ct: b64url(cipherText),
      session_id: b64url(sessionId), route_digest: route,
      identity_proof: { algorithm: "ecdsa-sha384", leaf_sha256: b64url(await sha256(der(leafPem))), mesh_ca_sha256: b64url(await sha256(der(caPem))), signature: b64url(new Uint8Array([0x30, body.length, ...body])) },
    }
    change(bundle)
    return Response.json(bundle)
  }
  const pins = { meshCaPem: caPem, mrtd: "00".repeat(48), rtmr1: "00".repeat(48), rtmr2: "00".repeat(48), routeDigest: route }
  const connect = (change?: (bundle: any) => void, p = pins, now = Date.now()) => c8s.connect("https://router.example", p, { fetch: router(change), now })

  // Everything up to the quote passes; the recorded PCS answers are stale today.
  await t.test("reaches the quote", () => assert.rejects(connect(), process.env.LIVE_PCS ? /quote does not bind this handshake/ : /CRL is not current/))
  await t.test("rejects another nonce", () => assert.rejects(connect((b) => (b.nonce = b64url(new Uint8Array(32)))), /echo/))
  await t.test("rejects another route digest", () => assert.rejects(connect((b) => (b.route_digest = "66".repeat(32))), /route digest/))
  await t.test("rejects another mesh CA", () => assert.rejects(connect(undefined, { ...pins, meshCaPem: leafPem }), /issuer|signature/))
  await t.test("rejects a swapped ciphertext", () => assert.rejects(connect((b) => (b.xwing_ct = b64url(xwing.encapsulate(xwing.keygen().publicKey).cipherText))), /identity proof signature/))
  await t.test("rejects another front-door mode", () => assert.rejects(connect((b) => (b.front_door_mode = "ta")), /identity proof signature/))
  await t.test("rejects an expired leaf", () => assert.rejects(connect(undefined, pins, Date.now() + 8 * 86400_000), /not valid now/))
})
