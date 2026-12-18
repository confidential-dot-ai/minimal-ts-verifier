import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import { mkdtempSync, readFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js"
import * as c8s from "../router-key.ts"
import { mockRouter, ROUTE_DIGEST } from "./mock-router.ts"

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
test("handshake vector", async () => {
  const v = json("attest_pq_handshake_vectors.json")
  const keys = xwing.keygen(unhex(v.xwing_seed_hex))
  assert.equal(hex(keys.publicKey), v.xwing_ek_hex)
  const shared = xwing.decapsulate(unhex(v.xwing_ct_hex), keys.secretKey)
  assert.equal(hex(shared), v.shared_secret_hex)
  const sha256 = async (b: Uint8Array<ArrayBuffer>) => new Uint8Array(await crypto.subtle.digest("SHA-256", b))
  const transcript = await c8s.transcriptHash(
    new TextEncoder().encode("c8s-verify/v1"),
    new TextEncoder().encode(v.front_door_mode),
    await sha256(unhex(v.ca_der_hex)),
    await sha256(unhex(v.leaf_der_hex)),
    unhex(v.xwing_ek_hex),
    unhex(v.xwing_ct_hex),
    unhex(v.session_id_hex),
    unhex(v.nonce_hex),
    unhex(v.route_digest_hex),
  )
  assert.equal(hex(transcript), v.transcript_hash_hex)
})

test("router key commit vector", async () => {
  const h = json("attest_pq_handshake_vectors.json")
  const sha256 = async (b: Uint8Array<ArrayBuffer>) => new Uint8Array(await crypto.subtle.digest("SHA-256", b))
  const utf8 = (s: string) => new TextEncoder().encode(s)
  const reportData = await c8s.transcriptHash(
    utf8("c8s-verify/v1"),
    utf8(h.front_door_mode),
    await sha256(unhex(h.ca_der_hex)),
    await sha256(unhex(h.leaf_der_hex)),
    unhex(h.xwing_ek_hex),
    unhex(h.xwing_ct_hex),
    unhex(h.session_id_hex),
    unhex(h.nonce_hex),
    unhex(h.route_digest_hex),
    utf8("c8s/router-key-commit/v1"),
    Uint8Array.from({ length: 16 }, (_, i) => i),
    Uint8Array.from({ length: 1216 }, (_, i) => (i * 7 + 3) % 256),
  )
  assert.equal(hex(reportData), json("router_key_vectors.json").router_key_commit)
})

test("tunnel vectors", async (t) => {
  const v = json("tunnel_v2_vectors.json")
  const sid = unhex(v.session_id_hex)
  const secret = await c8s.hkdfKey(unhex(v.request_secret_hex))
  const open = (body: string) => c8s.openResponse(secret, sid, unhex(v.request_id_hex), v.timestamp, stream(unhex(body)))

  await t.test("request", async () => {
    const body = await c8s.sealRequest(secret, sid, unhex(v.request_plaintext_hex), unhex(v.request_id_hex), v.timestamp)
    assert.equal(hex(body), v.request_body_hex)
    for (const c of v.request_cases) {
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
      const want = { authentication_failed: /failed authentication/, malformed: /malformed|after the final/, malformed_envelope: /CBOR|malformed tunnel/i }[
        c.want as string
      ]!
      await assert.rejects(async () => (await open(c.response_body_hex)).arrayBuffer(), want)
    })
  }

  await t.test("truncated", async () => {
    const whole = unhex(v.response_body_hex)
    for (const cut of [5, 16, 20, 60, whole.length - 1]) {
      await assert.rejects(
        async () => (await c8s.openResponse(secret, sid, unhex(v.request_id_hex), v.timestamp, stream(whole.slice(0, cut)))).arrayBuffer(),
        /truncated/,
        `cut at ${cut}`,
      )
    }
  })
})

// Intel PCS answers recorded with the quote, served in place of the network.
const replay =
  (name: string): typeof fetch =>
  async (input) => {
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
    ["TEE_TCB_SVN", 48, /quote signature/],
    ["MRTD", 48 + 136, /quote signature/],
    ["RTMR1", 48 + 376, /quote signature/],
    ["report_data", 48 + 520, /quote signature/],
    ["quote signature", 636, /quote signature/],
    ["attestation key", 636 + 64, /bind the attestation key/],
    ["QE report", 636 + 134 + 130, /QE report signature/],
    ["QE signature", 636 + 134 + 384, /QE report signature/],
    ["QE auth data", 636 + 134 + 450, /bind the attestation key/],
    ["PCK chain", 636 + 134 + 600, /./],
    ["version", 0, /v4 quote/],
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
    await assert.rejects(
      c8s.verifyTdxQuote(outOfDate, { fetch: replay("tdx-pcs-collateral.json"), now: Date.parse("2026-11-17T22:30:00Z") }),
      /platform TCB status is OutOfDate/,
    )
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

test("router key vectors", async () => {
  const v = json("router_key_vectors.json")
  const keyId = unhex(v.key_id_hex)
  const ciphertext = unhex(v.xwing_ct_hex)
  const key = xwing.keygen(unhex(v.seed_hex))
  assert.equal(hex(key.publicKey), v.xwing_ek_hex)
  assert.equal(hex(xwing.decapsulate(ciphertext, key.secretKey)), v.shared_secret_hex)
  const statement = await c8s.transcriptHash(new TextEncoder().encode("c8s/router-key/v1"), keyId, unhex(v.xwing_ek_hex), unhex(v.transcript_hash_hex))
  assert.equal(hex(statement), v.key_statement_hex)

  const raw = await c8s.keyRequestSecret(unhex(v.shared_secret_hex), keyId, ciphertext)
  assert.equal(hex(raw), v.request_secret_hex)
  const secret = await c8s.hkdfKey(raw)
  const sealed = await c8s.sealRequest(secret, keyId, unhex(v.request_plaintext_hex), unhex(v.request_id_hex), v.timestamp)
  assert.equal(v.xwing_ct_hex + hex(sealed), v.request_body_hex)
  const response = await c8s.openResponse(secret, keyId, unhex(v.request_id_hex), v.timestamp, stream(unhex(v.response_body_hex)))
  assert.equal(response.status, 200)
  assert.equal(hex(new Uint8Array(await response.arrayBuffer())), v.body_plaintext_hex)
})

function mintMesh() {
  const dir = mkdtempSync(join(tmpdir(), "mesh-"))
  const at = (name: string) => join(dir, name)
  const openssl = (...args: string[]) => execFileSync("openssl", args, { stdio: ["ignore", "pipe", "ignore"] })
  openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", at("ca.key"))
  openssl("req", "-x509", "-new", "-key", at("ca.key"), "-sha256", "-days", "30", "-subj", "/CN=test mesh CA", "-out", at("ca.pem"))
  openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", at("leaf.key"))
  openssl("req", "-new", "-key", at("leaf.key"), "-subj", "/CN=router", "-out", at("leaf.csr"))
  openssl(
    "x509",
    "-req",
    "-in",
    at("leaf.csr"),
    "-CA",
    at("ca.pem"),
    "-CAkey",
    at("ca.key"),
    "-CAcreateserial",
    "-days",
    "7",
    "-sha256",
    "-out",
    at("leaf.pem"),
  )
  return { caPem: readFileSync(at("ca.pem"), "utf8"), leafPem: readFileSync(at("leaf.pem"), "utf8"), leafKeyPem: readFileSync(at("leaf.key"), "utf8") }
}
const mesh = mintMesh()
const pcsFetch = process.env.LIVE_PCS ? fetch : recorded
const base = "https://router.example"

test("attest", async (t) => {
  const b64url = (b: Uint8Array) => Buffer.from(b).toString("base64url")
  const pins: c8s.Pins = {
    meshCaPem: mesh.caPem,
    images: [{ mrtd: "00".repeat(48), rtmr1: "00".repeat(48), rtmr2: "00".repeat(48) }],
    routeDigest: ROUTE_DIGEST,
  }
  const attest = async (change?: (bundle: any) => void, p: c8s.Pins = pins, now = Date.now()) =>
    c8s.attest(base, p, { fetch: (await mockRouter(mesh, data("quote.bin").toString("base64"), pcsFetch, change)).fetch, now })

  // Every check before the quote passes; the recorded PCS answers are stale today, and the quote is another handshake's.
  await t.test("reaches the quote", () => assert.rejects(attest(), process.env.LIVE_PCS ? /quote does not bind this handshake/ : /CRL is not current/))
  await t.test("rejects another nonce", () =>
    assert.rejects(
      attest((b) => (b.nonce = b64url(new Uint8Array(32)))),
      /echo/,
    ),
  )
  await t.test("rejects another route digest", () =>
    assert.rejects(
      attest((b) => (b.route_digest = "66".repeat(32))),
      /route digest is not a pinned one/,
    ),
  )
  await t.test("rejects another mesh CA", () => assert.rejects(attest(undefined, { ...pins, meshCaPem: mesh.leafPem }), /mesh CA is not a pinned one/))
  await t.test("rejects a swapped ciphertext", () =>
    assert.rejects(
      attest((b) => (b.xwing_ct = b64url(xwing.encapsulate(xwing.keygen().publicKey).cipherText))),
      /identity proof signature/,
    ),
  )
  await t.test("rejects another front-door mode", () =>
    assert.rejects(
      attest((b) => (b.front_door_mode = "ta")),
      /identity proof signature/,
    ),
  )
  await t.test("rejects an expired leaf", () => assert.rejects(attest(undefined, pins, Date.now() + 8 * 86400_000), /not valid now/))
  await t.test("rejects a router without a router key", () =>
    assert.rejects(
      attest((b) => delete b.router_key),
      /no router_key/,
    ),
  )
  await t.test("rejects a substituted router key", () =>
    assert.rejects(
      attest((b) => (b.router_key.xwing_ek = b64url(xwing.keygen().publicKey))),
      /identity proof signature/,
    ),
  )
  await t.test("rejects a substituted key ID", () =>
    assert.rejects(
      attest((b) => (b.router_key.key_id = b64url(new Uint8Array(16)))),
      /identity proof signature/,
    ),
  )
  await t.test("rejects a proof for another transcript", () =>
    assert.rejects(
      attest((b) => (b.router_key.proof = b.identity_proof.signature)),
      /router key proof/,
    ),
  )
  await t.test("rejects an unstamped leaf when the allowlist is pinned", () =>
    assert.rejects(attest(undefined, { ...pins, allowlistDigest: "11".repeat(32) }), /allowlist digest/),
  )
})

test("send", async (t) => {
  const router = await mockRouter(mesh, "", fetch)
  const send = (path: string, request?: c8s.TunnelRequest, record = router.record) => c8s.send(base, record, path, request, { fetch: router.fetch })

  await t.test("seals a request the router opens, and opens its answer", async () => {
    const response = await send("/v1/chat", { method: "POST", headers: { Authorization: "Bearer token" }, body: "hello" })
    assert.equal(response.status, 200)
    assert.equal(response.headers.get("content-type"), "application/json")
    assert.deepEqual(await response.json(), {
      method: "POST",
      path: "/v1/chat",
      headers: [
        ["host", "router.example"],
        ["authorization", "Bearer token"],
      ],
      body: "hello",
      expect_route: [ROUTE_DIGEST],
      expect_router: [""],
    })
  })
  await t.test("uses a fresh encapsulation for each request", async () => {
    const bodies: string[] = []
    const spy: typeof fetch = (target, init) => {
      bodies.push(hex((init!.body as Uint8Array).slice(0, 1120)))
      return router.fetch(target, init)
    }
    await c8s.send(base, router.record, "/a", {}, { fetch: spy })
    await c8s.send(base, router.record, "/a", {}, { fetch: spy })
    assert.notEqual(bodies[0], bodies[1])
  })
  await t.test("raises a sealed refusal", () =>
    assert.rejects(
      send("/refused"),
      (e: any) =>
        e instanceof c8s.TunnelRefusal &&
        e.status === 503 &&
        e.code === "route_digest_changed" &&
        hex(e.members.get("route_digest") as Uint8Array) === "66".repeat(32),
    ),
  )
  await t.test("reports an unsealed answer", () =>
    assert.rejects(send("/a", {}, { ...router.record, keyId: Buffer.alloc(16).toString("base64url") }), /unsealed HTTP 401/),
  )
  await t.test("sends the key ID as unpadded base64url whatever the record's encoding", async () => {
    const padded = (s: string) => Buffer.from(s, "base64url").toString("base64")
    const response = await send("/a", {}, { ...router.record, keyId: padded(router.record.keyId), xwingEk: padded(router.record.xwingEk) })
    assert.equal(response.status, 200)
  })
  await t.test("refuses an expired record", () => assert.rejects(send("/a", {}, { ...router.record, expiresAt: Math.floor(Date.now() / 1000) }), /expired/))
  await t.test("refuses a malformed record", () => assert.rejects(send("/a", {}, { ...router.record, routerDigests: [] }), /malformed key record/))
})

test("attest with an injected quote verifier", async (t) => {
  // The mock router quotes its transcript hash as is; the verifier reads report data straight from it.
  const image = (n: string): c8s.Image => ({ mrtd: n.repeat(48), rtmr1: n.repeat(48), rtmr2: n.repeat(48) })
  const quoted = image("aa")
  const quotes: Uint8Array[] = []
  const verifyQuote: c8s.VerifyQuote = async (quote) => {
    quotes.push(quote)
    return { reportData: hex(quote) + "00".repeat(16), mrtd: quoted.mrtd, rtmr: ["", quoted.rtmr1, quoted.rtmr2, ""] }
  }
  const attest = async (pins: c8s.Pins, options: c8s.AttestOptions = {}) => {
    const router = await mockRouter(mesh, (transcript) => Buffer.from(transcript).toString("base64"), fetch)
    return c8s.attest(base, pins, { fetch: router.fetch, verifyQuote, ...options })
  }
  const other = mintMesh()

  await t.test("needs only the mesh CA, and records the attested route digest", async () => {
    const record = await attest({ meshCaPem: mesh.caPem })
    assert.deepEqual([record.routeDigests, record.routerDigests], [[ROUTE_DIGEST], [""]])
    assert.equal(quotes.at(-1)?.length, 48)
  })
  await t.test("accepts any pinned mesh CA", async () => {
    await attest({ meshCaPem: [other.caPem, mesh.caPem] })
    await attest({ meshCaPem: other.caPem + mesh.caPem })
    await assert.rejects(attest({ meshCaPem: [other.caPem] }), /mesh CA is not a pinned one/)
  })
  await t.test("accepts any pinned image", async () => {
    await attest({ meshCaPem: mesh.caPem, images: [image("bb"), quoted] })
    await assert.rejects(attest({ meshCaPem: mesh.caPem, images: [image("bb")] }), /not a pinned image's/)
    await assert.rejects(attest({ meshCaPem: mesh.caPem, images: [] }), /not a pinned image's/)
  })
  await t.test("does not mix measurements of different images", () =>
    assert.rejects(
      attest({
        meshCaPem: mesh.caPem,
        images: [
          { ...quoted, rtmr2: "bb".repeat(48) },
          { ...image("bb"), rtmr2: quoted.rtmr2 },
        ],
      }),
      /not a pinned image's/,
    ),
  )
  await t.test("accepts any pinned route digest", async () => {
    await attest({ meshCaPem: mesh.caPem, routeDigest: ["66".repeat(32), ROUTE_DIGEST] })
    await assert.rejects(attest({ meshCaPem: mesh.caPem, routeDigest: ["66".repeat(32)] }), /route digest is not a pinned one/)
  })
  await t.test("accepts any pinned allowlist digest", async () => {
    await attest({ meshCaPem: mesh.caPem, allowlistDigest: ["11".repeat(32), ""] })
    await assert.rejects(attest({ meshCaPem: mesh.caPem, allowlistDigest: ["11".repeat(32)] }), /allowlist digest is not a pinned one/)
  })
  await t.test("still requires the quote to bind the handshake", () =>
    assert.rejects(
      attest({ meshCaPem: mesh.caPem }, { verifyQuote: async (q) => ({ ...(await verifyQuote(q)), reportData: "00".repeat(64) }) }),
      /quote does not bind this handshake/,
    ),
  )
  await t.test("fails when the verifier rejects the quote", () =>
    assert.rejects(
      attest(
        { meshCaPem: mesh.caPem },
        {
          verifyQuote: async () => {
            throw new Error("TCB is OutOfDate")
          },
        },
      ),
      /TCB is OutOfDate/,
    ),
  )
})
