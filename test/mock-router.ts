// A router for tests, on Web APIs only so it also runs in workerd. It has a
// genuine mesh identity and router key, and answers attest-pq with another
// handshake's quote, since only a TD can quote a fresh transcript.
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js"
import { decode, encode } from "cborg"
import * as c8s from "../router-key.ts"

type Bytes = Uint8Array<ArrayBuffer>
export interface Mesh {
  caPem: string
  leafPem: string
  leafKeyPem: string
}

const subtle = crypto.subtle
const utf8 = (s: string): Bytes => new TextEncoder().encode(s)
export const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("")
export const unhex = (s: string): Bytes => Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16))
export const b64 = (s: string): Bytes => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0))
export const b64url = (b: Uint8Array) =>
  btoa(String.fromCharCode(...b))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "")
const der = (pem: string) => b64(pem.replace(/-----[^-]+-----|\s/g, ""))
const sha256 = async (b: Bytes): Promise<Bytes> => new Uint8Array(await subtle.digest("SHA-256", b))
const cat = (...parts: ArrayLike<number>[]): Bytes => Uint8Array.from(parts.flatMap((p) => Array.from(p)))
const be32 = (n: number) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]

export const ROUTE_DIGEST = "55".repeat(32)

/**
 * `fetch` serves attest-pq and the tunnel and passes anything else to
 * `fallback`. `quote` is base64, or made from the transcript hash.
 * `change` edits a bundle before it leaves.
 */
export async function mockRouter(
  mesh: Mesh,
  quote: string | ((transcript: Bytes) => string),
  fallback: typeof fetch,
  change: (bundle: any) => void = () => {},
) {
  const key = xwing.keygen()
  const keyId = crypto.getRandomValues(new Uint8Array(16))
  const leafKey = await subtle.importKey("pkcs8", der(mesh.leafKeyPem), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"])
  const sign = async (hash: Bytes) => {
    const raw = new Uint8Array(await subtle.sign({ name: "ECDSA", hash: "SHA-384" }, leafKey, hash))
    const int = (b: Uint8Array) => (b[0] & 0x80 ? [2, b.length + 1, 0, ...b] : [2, b.length, ...b])
    const body = [...int(raw.slice(0, 32)), ...int(raw.slice(32))]
    return b64url(Uint8Array.from([0x30, body.length, ...body]))
  }

  async function attest(init: RequestInit): Promise<Response> {
    const request = JSON.parse(init.body as string)
    const ek = b64(request.xwing_ek)
    const { cipherText } = xwing.encapsulate(ek)
    const sessionId = crypto.getRandomValues(new Uint8Array(16))
    const caHash = await sha256(der(mesh.caPem))
    const leafHash = await sha256(der(mesh.leafPem))
    const transcript = await c8s.transcriptHash(
      utf8("c8s-verify/v1"),
      utf8("acme"),
      caHash,
      leafHash,
      ek,
      cipherText as Bytes,
      sessionId,
      b64(request.nonce),
      unhex(ROUTE_DIGEST),
      utf8("c8s/router-key-commit/v1"),
      keyId,
      key.publicKey as Bytes,
    )
    const statement = await c8s.transcriptHash(utf8("c8s/router-key/v1"), keyId, key.publicKey as Bytes, transcript)
    const bundle = {
      version: "c8s/attest-pq/v1",
      platform: "tdx",
      nonce: request.nonce,
      evidence: { quote: typeof quote === "string" ? quote : quote(transcript) },
      ta_cert_pem: mesh.leafPem + mesh.caPem,
      front_door_mode: "acme",
      xwing_ek: request.xwing_ek,
      xwing_ct: b64url(cipherText),
      session_id: b64url(sessionId),
      route_digest: ROUTE_DIGEST,
      identity_proof: { algorithm: "ecdsa-sha384", leaf_sha256: b64url(leafHash), mesh_ca_sha256: b64url(caHash), signature: await sign(transcript) },
      router_key: request.router_key === true ? { key_id: b64url(keyId), xwing_ek: b64url(key.publicKey), proof: await sign(statement) } : undefined,
    }
    change(bundle)
    return Response.json(bundle)
  }

  // Opens a key request as the router does and echoes it back sealed, or refuses `/refused`.
  async function tunnel(init: RequestInit): Promise<Response> {
    if (new Headers(init.headers).get("x-c8s-session") !== b64url(keyId)) return Response.json({ error: "channel_error" }, { status: 401 })
    const body = init.body as Bytes
    const ciphertext = body.slice(0, 1120)
    const stamp = body.slice(1120, 1144)
    const secret = await c8s.hkdfKey(await c8s.keyRequestSecret(xwing.decapsulate(ciphertext, key.secretKey) as Bytes, keyId, ciphertext))
    const frameKey = (salt: Bytes, info: string, usage: KeyUsage) =>
      subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: utf8(info) }, secret, { name: "AES-GCM", length: 256 }, false, [usage])
    const nonce = (frame: number) => Uint8Array.from([0, 0, 0, 0, 0, 0, 0, 0, ...be32(frame)])
    const opened = await subtle.decrypt(
      { name: "AES-GCM", iv: nonce(0), additionalData: cat(utf8("c8s-verify/v2/tunnel-request"), keyId, stamp, [1]) },
      await frameKey(stamp, "c8s-verify/v2/c2s", "decrypt"),
      body.slice(1144),
    )
    const request = decode(new Uint8Array(opened))

    const responseId = crypto.getRandomValues(new Uint8Array(16))
    const responseKey = await frameKey(cat(stamp, responseId), "c8s-verify/v2/s2c", "encrypt")
    const frame = async (index: number, final: number, plaintext: Uint8Array) => {
      const additionalData = cat(utf8("c8s-verify/v2/tunnel-response"), keyId, stamp.slice(0, 16), responseId, [final])
      const sealed = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: nonce(index), additionalData }, responseKey, plaintext as Bytes))
      return cat([final], be32(sealed.length), sealed)
    }
    const octets = { "content-type": "application/octet-stream" }
    if (request.path === "/refused") {
      const refusal = encode({ status: 503, error: "route_digest_changed", route_digest: unhex("66".repeat(32)) })
      return new Response(cat(responseId, await frame(0, 1, refusal)), { headers: octets })
    }
    const echo = {
      ...request,
      body: request.body && new TextDecoder().decode(request.body),
      expect_route: request.expect_route.map(hex),
      expect_router: request.expect_router.map(hex),
    }
    const head = encode({ status: 200, headers: [["content-type", "application/json"]] })
    return new Response(cat(responseId, await frame(0, 0, head), await frame(1, 0, utf8(JSON.stringify(echo))), await frame(2, 1, utf8(""))), {
      headers: octets,
    })
  }

  const fetcher: typeof fetch = async (target, init) => {
    if (String(target).endsWith("/.well-known/c8s/attest-pq")) return attest(init!)
    if (String(target).endsWith("/.well-known/c8s/tunnel")) return tunnel(init!)
    return fallback(target, init)
  }
  const record: c8s.KeyRecord = {
    version: 1,
    keyId: b64url(keyId),
    xwingEk: b64url(key.publicKey),
    routeDigests: [ROUTE_DIGEST],
    routerDigests: [""],
    expiresAt: Math.floor(Date.now() / 1000) + 3600,
  }
  return { fetch: fetcher, record }
}
