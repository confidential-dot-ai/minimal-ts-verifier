// Minimal Confidential Kubernetes client: attest a TDX router over attest-pq, take its router key,
// and seal each request to that key with X-Wing through the tunnel. Wire
// formats are Confidential Kubernetes': attest-pq v1, router-key v1 and `pkg/overenc` (tunnel v2).
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js"
import { decode, encode } from "cborg"
import { verifyTdxQuote } from "./attestation.ts"

export { type TdReport, verifyTdxQuote } from "./attestation.ts"

type Bytes = Uint8Array<ArrayBuffer>
type Fetch = typeof fetch

function ensure(ok: unknown, message: string): asserts ok {
  if (!ok) throw new Error(`c8s: ${message}`)
}

const utf8 = (text: string): Bytes => new TextEncoder().encode(text)
const toHex = (bytes: Iterable<number>) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")
const fromHex = (hex: string): Bytes => Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16))
const fromBase64 = (text: string): Bytes => Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (char) => char.charCodeAt(0))
const toBase64Url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/[+/=]/g, (char) => ({ "+": "-", "/": "_" })[char] ?? "")
const sha = async (hash: "SHA-256" | "SHA-384", data: Bytes): Promise<Bytes> => new Uint8Array(await crypto.subtle.digest(hash, data))
const pemBlocks = (pem: string) =>
  [...pem.matchAll(/-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----/g)].map((m) => fromBase64(m[1].replace(/\s/g, "")))

function concat(...parts: ArrayLike<number>[]): Bytes {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0))
  let offset = 0
  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }
  return out
}

const uintBE = (value: number, size: number) => Uint8Array.from({ length: size }, (_, i) => Math.floor(value / 256 ** (size - 1 - i)) % 256)

// ---- The mesh leaf: just enough DER, X.509 and ECDSA ----

type Der = { tag: number; body: Bytes; encoded: Bytes }

/** The DER elements that make up all of `input` (X.690 10.1: minimal definite lengths). */
function derList(input: Bytes): Der[] {
  const elements: Der[] = []
  for (let at = 0; at < input.length; ) {
    const tag = input[at]
    let length = input[at + 1]
    let header = 2
    if (length & 0x80) {
      header += length & 0x7f
      const lengthBytes = input.subarray(at + 2, at + header)
      length = lengthBytes.reduce((value, byte) => value * 256 + byte, 0)
      ensure(header > 2 && header <= 6 && lengthBytes.length === header - 2 && lengthBytes[0] !== 0 && length >= 0x80, "non-DER length")
    }
    ensure((tag & 0x1f) !== 0x1f && length !== undefined && at + header + length <= input.length, "truncated DER")
    elements.push({ tag, body: input.subarray(at + header, at + header + length), encoded: input.subarray(at, at + header + length) })
    at += header + length
  }
  return elements
}

/** The elements inside the single SEQUENCE `input` holds, with nothing after it. */
function sequence(input: Bytes): Der[] {
  const [element, ...rest] = derList(input)
  ensure(element?.tag === 0x30 && rest.length === 0, "expected one DER SEQUENCE")
  return derList(element.body)
}

/** UTCTime (RFC 5280 4.1.2.5.1: years 1950-2049) or GeneralizedTime, in ms. */
function derTime({ tag, body }: Der): number {
  const text = new TextDecoder().decode(body)
  const full = tag === 0x17 ? (text < "50" ? "20" : "19") + text : tag === 0x18 ? text : ""
  ensure(/^\d{14}Z$/.test(full), "bad DER time")
  return Date.parse(full.replace(/(....)(..)(..)(..)(..)/, "$1-$2-$3T$4:$5:"))
}

/** Verify a DER ECDSA signature (X.509 and Confidential Kubernetes proofs) under a P-256 or P-384 SubjectPublicKeyInfo. */
async function verifyEcdsa(spki: Bytes, hash: "SHA-256" | "SHA-384", signature: Bytes, data: Bytes): Promise<boolean> {
  const curve = derList(sequence(spki)[0].body)[1]
  const size = ({ "2a8648ce3d030107": 32, "2b81040022": 48 } as Record<string, number>)[toHex(curve?.body ?? [])]
  ensure(size, "unsupported curve")
  const integers = sequence(signature)
  ensure(integers.length === 2, "bad ECDSA signature")
  const raw = new Uint8Array(2 * size)
  for (const [i, { tag, body }] of integers.entries()) {
    const start = body.findIndex((byte) => byte !== 0)
    const value = body.subarray(start < 0 ? body.length : start)
    ensure(tag === 0x02 && body[0] < 0x80 && value.length <= size, "bad ECDSA signature")
    raw.set(value, (i + 1) * size - value.length)
  }
  const key = await crypto.subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: `P-${size * 8}` }, false, ["verify"])
  return crypto.subtle.verify({ name: "ECDSA", hash }, key, raw, data)
}

type Certificate = ReturnType<typeof parseCertificate>

function parseCertificate(der: Bytes) {
  const [tbs, algorithm, signature, ...rest] = sequence(der)
  ensure(tbs?.tag === 0x30 && signature?.tag === 0x03 && signature.body[0] === 0 && rest.length === 0, "malformed certificate")
  const fields = derList(tbs.body)
  const [, innerAlgorithm, issuer, validity, subject, spki, ...optional] = fields.slice(fields[0]?.tag === 0xa0 ? 1 : 0)
  ensure(toHex(innerAlgorithm?.encoded ?? []) === toHex(algorithm.encoded) && validity?.tag === 0x30 && spki?.tag === 0x30, "malformed certificate")
  // An ECDSA AlgorithmIdentifier carries no parameters.
  const [oid, ...parameters] = derList(algorithm.body)
  const hash = parameters.length
    ? undefined
    : ({ "2a8648ce3d040302": "SHA-256", "2a8648ce3d040303": "SHA-384" } as Record<string, "SHA-256" | "SHA-384">)[toHex(oid?.body ?? [])]
  ensure(hash, "signature algorithm is not ECDSA with SHA-256 or SHA-384")
  const [notBefore, notAfter] = derList(validity.body).map(derTime)
  const extensions = new Map<string, Bytes>()
  const extensionList = optional.find((field) => field.tag === 0xa3)
  for (const extension of extensionList ? sequence(extensionList.body) : []) {
    const [oid, ...value] = derList(extension.body) // extnID, critical (optional), extnValue
    ensure(!extensions.has(toHex(oid.body)), `certificate repeats extension ${toHex(oid.body)}`)
    extensions.set(toHex(oid.body), value[value.length - 1].body)
  }
  return {
    der,
    signed: tbs.encoded,
    hash,
    signature: signature.body.subarray(1),
    issuer: toHex(issuer.encoded),
    subject: toHex(subject.encoded),
    spki: spki.encoded,
    notBefore,
    notAfter,
    extensions,
  }
}

// ---- Public types ----

/** The launch measurements of one node image, 96 hex characters each. */
export interface Image {
  mrtd: string
  rtmr1: string
  rtmr2: string
}

/** What `attest` accepts. A list allows any one of its values, as during a blue/green rollout. */
export interface Pins {
  /** The cluster's mesh CA certificates, PEM. Without it any genuine Confidential Kubernetes router passes. */
  meshCaPem: string | string[]
  /** The node images the router may run. Not pinned when absent: the quote is still verified. */
  images?: Image[]
  /** SHA-256 of the route manifest, 64 hex characters (`c8s routes digest`). Without it the router's attested digest is used. */
  routeDigest?: string | string[]
  /** SHA-256 of the allowlist the router's leaf must be stamped with, 64 hex characters. Not checked when absent. */
  allowlistDigest?: string | string[]
}

/**
 * Verifies a TDX quote and returns its measurements, hex. A replacement for `verifyTdxQuote` must check as much: chain to the
 * Intel SGX root, CRLs, current collateral, TCB UpToDate, non-debug TD. `attest` still checks that the report data binds the handshake.
 */
export type VerifyQuote = (quote: Uint8Array) => Promise<{ reportData: string; mrtd: string; rtmr: string[] }>

export interface AttestOptions {
  /** Fetches the router's handshake and, for the built-in verifier, Intel's collateral. */
  fetch?: Fetch
  /** Milliseconds since the epoch. */
  now?: number
  /** Defaults to `verifyTdxQuote`. */
  verifyQuote?: VerifyQuote
}

/**
 * A verified router key and the digests it was verified under, in c8s-verify-js's format. It holds no secret, but
 * whoever can change it can read and answer the requests sealed with it: store it with integrity.
 */
export interface KeyRecord {
  version: 1
  /** Unpadded base64url. */
  keyId: string
  xwingEk: string
  routeDigests: string[]
  /** An empty string names a router leaf without an allowlist stamp. */
  routerDigests: string[]
  /** Whole Unix seconds. */
  expiresAt: number
}

export interface TunnelRequest {
  method?: string
  headers?: Record<string, string>
  body?: string | Bytes
}

/** A sealed refusal: the router authenticated the request and refused it. */
export class TunnelRefusal extends Error {
  declare readonly status: number
  declare readonly code: string
  /** Every member of the refusal, such as `time` or `route_digest`. */
  declare readonly members: Map<string, unknown>
  constructor(status: number, code: string, members: Map<string, unknown>) {
    super(`c8s: tunnel request refused: ${status} ${code}`)
    Object.assign(this, { status, code, members })
  }
}

// ---- Tunnel record layer v2 ----

const hkdf = (salt: Bytes, info: string) => ({ name: "HKDF", hash: "SHA-256", salt, info: utf8(info) })
/** Import a request secret for HKDF. */
export const hkdfKey = (secret: Bytes) => crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveBits", "deriveKey"])
/** One direction's AES-256-GCM key; the salt makes it unique to the request (and response). */
const directionKey = (requestSecret: CryptoKey, salt: Bytes, info: string, usage: KeyUsage) =>
  crypto.subtle.deriveKey(hkdf(salt, info), requestSecret, { name: "AES-GCM", length: 256 }, false, [usage])
/** Frame `index`'s nonce: 4 zero bytes and a 64-bit big-endian counter (`overenc.frameNonce`). */
const frameNonce = (index: number) => uintBE(index, 12)

/** Seal one request plaintext; `timestamp` is whole Unix seconds. */
export async function sealRequest(requestSecret: CryptoKey, sessionId: Bytes, plaintext: Bytes, requestId: Bytes, timestamp: number): Promise<Bytes> {
  const stamp = concat(requestId, uintBE(timestamp, 8))
  const key = await directionKey(requestSecret, stamp, "c8s-verify/v2/c2s", "encrypt")
  // A request is a single final frame (flag 1) under its own key.
  const additionalData = concat(utf8("c8s-verify/v2/tunnel-request"), sessionId, stamp, [1])
  return concat(stamp, new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: frameNonce(0), additionalData }, key, plaintext)))
}

// A response head is a CBOR map of distinct text keys, minimally encoded with definite lengths.
const HEAD_CBOR = { strict: true, useMaps: true, rejectDuplicateMapKeys: true, allowIndefinite: false, allowUndefined: false }

/** Open the sealed response to a request. Resolves once the head authenticates; the body fails on a bad frame or a cut. */
export async function openResponse(requestSecret: CryptoKey, sessionId: Bytes, requestId: Bytes, timestamp: number, sealed: ReadableStream<Uint8Array>) {
  const reader = sealed.getReader()
  // Chunks are joined only when a read spans several, so small chunks do not cost quadratic copying.
  let chunks: Bytes[] = []
  let buffered = 0
  let ended = false
  const fill = async (length: number) => {
    while (buffered < length && !ended) {
      const { done, value } = await reader.read()
      if (done) ended = true
      else buffered += value.length
      if (value) chunks.push(value as Bytes)
    }
  }
  const take = async (length: number) => {
    await fill(length)
    ensure(buffered >= length, "tunnel response truncated")
    const joined = chunks.length === 1 ? chunks[0] : concat(...chunks)
    chunks = [joined.subarray(length)]
    buffered -= length
    return joined.subarray(0, length)
  }
  const fail = async (error: unknown) => {
    await reader.cancel(error).catch(() => {})
    throw error
  }

  try {
    const responseId = await take(16)
    const key = await directionKey(requestSecret, concat(requestId, uintBE(timestamp, 8), responseId), "c8s-verify/v2/s2c", "decrypt")
    const aad = concat(utf8("c8s-verify/v2/tunnel-response"), sessionId, requestId, responseId)
    let frames = 0
    let final = false
    // A frame: 1 byte final flag, 4 byte ciphertext size (16..64 KiB, `overenc.maxFrameCiphertext`), ciphertext.
    const frame = async (): Promise<Bytes> => {
      const header = await take(5)
      const size = new DataView(header.buffer, header.byteOffset).getUint32(1)
      ensure(header[0] <= 1 && size >= 16 && size <= 65536, "malformed tunnel frame")
      const iv = frameNonce(frames++)
      const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: concat(aad, [header[0]]) }, key, await take(size)).catch(() => {
        throw new Error("c8s: tunnel frame failed authentication")
      })
      if (header[0] === 1) {
        await fill(1)
        ensure(buffered === 0, "bytes after the final tunnel frame")
        final = true
      }
      return new Uint8Array(plaintext)
    }

    const head = decode(await frame(), { ...HEAD_CBOR, allowNaN: false, allowInfinity: false })
    ensure(head instanceof Map && [...head.keys()].every((k) => typeof k === "string"), "malformed tunnel response head")
    const status = head.get("status")
    ensure(typeof status === "number" && Number.isInteger(status), "malformed tunnel response status")
    if (head.has("error")) {
      const code = head.get("error")
      ensure(final && typeof code === "string" && code && !head.has("headers"), "malformed tunnel refusal")
      throw new TunnelRefusal(status, code, head)
    }
    ensure(status >= 200 && status <= 599, `tunnel response status ${status} is not a final HTTP status`)
    const headers = head.get("headers") ?? []
    const isPair = (h: unknown) => Array.isArray(h) && h.length === 2 && h.every((s) => typeof s === "string")
    ensure(Array.isArray(headers) && headers.every(isPair), "malformed tunnel response headers")
    if ([204, 205, 304].includes(status)) {
      while (!final) await frame()
      return new Response(null, { status, headers })
    }
    const body = new ReadableStream<Uint8Array>({
      async pull(controller) {
        while (!final) {
          const chunk = await frame().catch(fail)
          if (chunk.length) return controller.enqueue(chunk)
        }
        controller.close()
      },
      cancel: (reason) => reader.cancel(reason),
    })
    return new Response(body, { status, headers })
  } catch (error) {
    return fail(error)
  }
}

// ---- attest-pq and the router key ----

const OID_MATCHED_WORKLOAD = "2b0601040184864a0105"
const SHA256_HEX = /^[0-9a-f]{64}$/

/** SHA-384 over 4-byte-length-prefixed fields: the attest-pq transcript and the router key statement. */
export const transcriptHash = (...fields: Bytes[]) => sha("SHA-384", concat(...fields.flatMap((field) => [uintBE(field.length, 4), field])))

/** The request secret of one key request, from its own encapsulation. */
export async function keyRequestSecret(sharedSecret: Bytes, keyId: Bytes, ciphertext: Bytes): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.deriveBits(hkdf(concat(keyId, ciphertext), "c8s-verify/v2/request-key"), await hkdfKey(sharedSecret), 256))
}

/** The allowlist digest stamped on a verified mesh leaf, hex; empty without a stamp. */
function routerDigest(leaf: Certificate): string {
  const stamp = leaf.extensions.get(OID_MATCHED_WORKLOAD)
  if (!stamp) return ""
  // MatchedWorkload ::= SEQUENCE { version INTEGER (1), name IA5String, allowlistVersion IA5String, allowlistDigest OCTET STRING (SIZE 32) }
  const [version, name, allowlistVersion, digest, ...rest] = sequence(stamp)
  ensure(toHex(version?.encoded ?? []) === "020101" && name?.tag === 0x16 && allowlistVersion?.tag === 0x16, "malformed matched-workload stamp")
  ensure(digest?.tag === 0x04 && digest.body.length === 32 && rest.length === 0, "malformed matched-workload stamp")
  return toHex(digest.body)
}

/**
 * Attest the router at `baseUrl` against `pins` and return its router key, valid for one hour.
 * Call `attest` again then, or once `send` fails with HTTP 401 or a digest refusal.
 */
export async function attest(baseUrl: string, pins: Pins, options: AttestOptions = {}): Promise<KeyRecord> {
  const { fetch: fetcher = fetch, now = Date.now() } = options
  const verifyQuote = options.verifyQuote ?? ((quote: Bytes) => verifyTdxQuote(quote, { fetch: fetcher, now }))
  const isPinned = (pin: string | string[] | undefined, value: string) => pin === undefined || [pin].flat().includes(value)
  // attest-pq always sets up a session to the client's X-Wing key; this client never uses it.
  const clientKey = xwing.keygen().publicKey as Bytes
  const nonce = crypto.getRandomValues(new Uint8Array(32))

  const response = await fetcher(new URL("/.well-known/c8s/attest-pq", baseUrl), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ nonce: toBase64Url(nonce), xwing_ek: toBase64Url(clientKey), router_key: true }),
  })
  ensure(response.ok, `attest-pq: HTTP ${response.status}`)
  const bundle = await response.json()
  ensure(bundle.version === "c8s/attest-pq/v1" && bundle.platform === "tdx", "not a TDX attest-pq bundle")
  ensure(bundle.nonce === toBase64Url(nonce) && bundle.xwing_ek === toBase64Url(clientKey), "bundle does not echo the request")
  ensure(typeof bundle.front_door_mode === "string" && bundle.front_door_mode, "bundle lacks front_door_mode")
  const routeDigest = bundle.route_digest
  ensure(typeof routeDigest === "string" && SHA256_HEX.test(routeDigest), "bundle lacks a route digest")
  ensure(isPinned(pins.routeDigest, routeDigest), "route digest is not a pinned one")
  const ciphertext = fromBase64(bundle.xwing_ct)
  const sessionId = fromBase64(bundle.session_id)
  ensure(ciphertext.length === 1120 && sessionId.length === 16, "bad key exchange sizes")

  // The mesh leaf must be issued by the pinned CA the proof names, and sign this transcript.
  // Both get 5 minutes of NotBefore skew, as Confidential Kubernetes' `certutil.CheckValidity` allows.
  const proof = bundle.identity_proof
  const caDers = [pins.meshCaPem].flat().flatMap(pemBlocks)
  const caHashes = await Promise.all(caDers.map((der) => sha("SHA-256", der)))
  const caIndex = caHashes.findIndex((hash) => toBase64Url(hash) === proof?.mesh_ca_sha256)
  ensure(caIndex >= 0, "mesh CA is not a pinned one")
  const ca = parseCertificate(caDers[caIndex])
  const leaf = parseCertificate(pemBlocks(String(bundle.ta_cert_pem))[0] ?? new Uint8Array())
  const validNow = (cert: Certificate) => cert.notBefore - 5 * 60_000 <= now && now <= cert.notAfter
  ensure(leaf.issuer === ca.subject, "certificate issuer does not match")
  ensure(await verifyEcdsa(ca.spki, leaf.hash, leaf.signature, leaf.signed), "certificate signature is invalid")
  ensure(validNow(leaf) && validNow(ca), "certificate is not valid now")
  const leafHash = await sha("SHA-256", leaf.der)
  ensure(proof.algorithm === "ecdsa-sha384" && proof.leaf_sha256 === toBase64Url(leafHash), "identity proof names other certificates")
  const routerKey = bundle.router_key
  ensure(routerKey, "bundle has no router_key: the router is older than c8s v0.143.0")
  const keyId = fromBase64(routerKey.key_id)
  const routerEk = fromBase64(routerKey.xwing_ek)
  ensure(keyId.length === 16 && routerEk.length === 1216, "bad router key sizes")
  const handshake = [clientKey, ciphertext, sessionId, nonce, fromHex(routeDigest), utf8("c8s/router-key-commit/v1"), keyId, routerEk]
  const transcript = await transcriptHash(utf8("c8s-verify/v1"), utf8(bundle.front_door_mode), caHashes[caIndex], leafHash, ...handshake)
  ensure(await verifyEcdsa(leaf.spki, "SHA-384", fromBase64(proof.signature), transcript), "identity proof signature is invalid")

  // The same leaf key signs the router key for this transcript.
  const statement = await transcriptHash(utf8("c8s/router-key/v1"), keyId, routerEk, transcript)
  ensure(await verifyEcdsa(leaf.spki, "SHA-384", fromBase64(routerKey.proof), statement), "router key proof is invalid")
  const allowlistDigest = routerDigest(leaf)
  ensure(isPinned(pins.allowlistDigest, allowlistDigest), "router allowlist digest is not a pinned one")

  // The report data is the transcript hash padded to 64 bytes: it binds this handshake to the TD.
  const td = await verifyQuote(fromBase64(bundle.evidence.quote))
  ensure(td.reportData === toHex(transcript) + "00".repeat(16), "quote does not bind this handshake")
  const isQuoted = (image: Image) => image.mrtd === td.mrtd && image.rtmr1 === td.rtmr[1] && image.rtmr2 === td.rtmr[2]
  ensure(!pins.images || pins.images.some(isQuoted), "node image measurements are not a pinned image's")

  return {
    version: 1,
    keyId: toBase64Url(keyId),
    xwingEk: toBase64Url(routerEk),
    routeDigests: [routeDigest],
    routerDigests: [allowlistDigest],
    expiresAt: Math.floor(now / 1000) + 3600,
  }
}

/**
 * Send one request, sealed to the router key of `record` with a fresh encapsulation. `path` is
 * in origin form. The router routes it only under the digests the record names.
 */
export async function send(baseUrl: string, record: KeyRecord, path: string, request: TunnelRequest = {}, options: { fetch?: Fetch } = {}): Promise<Response> {
  const fetcher = options.fetch ?? fetch
  const timestamp = Math.floor(Date.now() / 1000)
  const keyId = fromBase64(record.keyId)
  const routerEk = fromBase64(record.xwingEk)
  const isDigestList = (list: string[], pattern: RegExp) => Array.isArray(list) && list.length >= 1 && list.length <= 8 && list.every((d) => pattern.test(d))
  ensure(record.version === 1 && keyId.length === 16 && routerEk.length === 1216, "malformed key record")
  ensure(isDigestList(record.routeDigests, SHA256_HEX) && isDigestList(record.routerDigests, /^([0-9a-f]{64})?$/), "malformed key record digests")
  ensure(timestamp < record.expiresAt, "key record expired")

  // The router routes by the sealed host header.
  const headers = Object.entries(request.headers ?? {}).map(([name, value]) => [name.toLowerCase(), value])
  if (!headers.some(([name]) => name === "host")) headers.unshift(["host", new URL(baseUrl).host])
  const body = typeof request.body === "string" ? utf8(request.body) : request.body
  const plaintext = encode({
    method: request.method ?? "GET",
    path,
    headers,
    ...(body?.length ? { body } : {}),
    expect_route: record.routeDigests.map(fromHex),
    expect_router: record.routerDigests.map(fromHex),
  })

  // A fresh encapsulation per request, so the record holds no shared secret.
  const { cipherText, sharedSecret } = xwing.encapsulate(routerEk)
  const requestSecret = await hkdfKey(await keyRequestSecret(sharedSecret as Bytes, keyId, cipherText as Bytes))
  sharedSecret.fill(0)
  const requestId = crypto.getRandomValues(new Uint8Array(16))
  const sealed = await fetcher(new URL("/.well-known/c8s/tunnel", baseUrl), {
    method: "POST",
    headers: { "x-c8s-session": toBase64Url(keyId), "content-type": "application/octet-stream" },
    body: concat(cipherText, await sealRequest(requestSecret, keyId, plaintext, requestId, timestamp)),
  })
  // Anything but a sealed 200 is unauthenticated: it says nothing about whether the request ran.
  const isSealed = sealed.status === 200 && sealed.headers.get("content-type")?.startsWith("application/octet-stream")
  ensure(isSealed && sealed.body, `tunnel: unsealed HTTP ${sealed.status}`)
  return openResponse(requestSecret, keyId, requestId, timestamp, sealed.body)
}
