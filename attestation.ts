// Minimal C8s client: verify a TDX router over attest-pq and get its router
// key, then seal each request to that key with X-Wing. X-Wing and CBOR are
// dependencies; the rest is WebCrypto.
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js"
import { decode, encode } from "cborg"

type Bytes = Uint8Array<ArrayBuffer>
type Fetch = typeof fetch
type Hash = "SHA-256" | "SHA-384"

const subtle = crypto.subtle
const utf8 = (s: string): Bytes => new TextEncoder().encode(s)
const text = (b: Bytes) => new TextDecoder("utf-8", { fatal: true }).decode(b)
const hex = (b: Iterable<number>) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("")
const unhex = (s: string): Bytes => Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16))
const b64 = (s: string): Bytes => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0))
const b64url = (b: Bytes) => btoa(String.fromCharCode(...b)).replace(/[+/=]/g, (c) => (c === "+" ? "-" : c === "/" ? "_" : ""))
const digest = async (h: Hash, b: Bytes): Promise<Bytes> => new Uint8Array(await subtle.digest(h, b))
const pem = (s: string) => [...s.matchAll(/-----BEGIN CERTIFICATE-----([^-]+)-----END CERTIFICATE-----/g)].map((m) => b64(m[1]))
const rand = (n: number): Bytes => crypto.getRandomValues(new Uint8Array(n))
const beInt = (b: Bytes) => b.reduce((n, x) => n * 256 + x, 0)

function cat(...parts: ArrayLike<number>[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let o = 0
  for (const p of parts) {
    out.set(p, o)
    o += p.length
  }
  return out
}

function be(n: number, size: number): Bytes {
  const out = new Uint8Array(size)
  new DataView(out.buffer).setUint32(size - 4, n)
  return out
}

function must(ok: unknown, message: string): asserts ok {
  if (!ok) throw new Error(`c8s: ${message}`)
}

// ---- DER, X.509 and ECDSA ----

type Tlv = { tag: number; body: Bytes; raw: Bytes }

function tlvs(b: Bytes): Tlv[] {
  const out: Tlv[] = []
  for (let i = 0; i < b.length; ) {
    const start = i
    const tag = b[i++]
    let len = b[i++]
    if (len & 0x80) {
      const n = len & 0x7f
      must(n >= 1 && n <= 4, "unsupported DER length")
      len = beInt(b.subarray(i, i + n))
      i += n
    }
    must(i + len <= b.length, "truncated DER")
    out.push({ tag, body: b.subarray(i, i + len), raw: b.subarray(start, i + len) })
    i += len
  }
  return out
}
const unwrap = (b: Bytes) => tlvs(b)[0].body

const sigHash = (algorithm: Tlv): Hash => {
  const h = ({ "2a8648ce3d040302": "SHA-256", "2a8648ce3d040303": "SHA-384" } as Record<string, Hash>)[hex(unwrap(algorithm.body))]
  must(h, "signature algorithm is not ECDSA with SHA-256 or SHA-384")
  return h
}

function time({ tag, body }: Tlv): number {
  const s = text(body)
  const full = tag === 0x17 ? (s < "5" ? "20" : "19") + s : tag === 0x18 ? s : ""
  must(/^\d{14}Z$/.test(full), "bad DER time")
  return Date.parse(full.replace(/(....)(..)(..)(..)(..)/, "$1-$2-$3T$4:$5:"))
}

function cert(der: Bytes) {
  const [tbs, algorithm, signature] = tlvs(unwrap(der))
  const f = tlvs(tbs.body)
  const o = f[0].tag === 0xa0 ? 1 : 0
  const [notBefore, notAfter] = tlvs(f[o + 3].body).map(time)
  const ext = f.find((x) => x.tag === 0xa3)
  return {
    der,
    notBefore,
    notAfter,
    tbs: tbs.raw,
    hash: sigHash(algorithm),
    signature: signature.body.subarray(1),
    serial: hex(f[o].body),
    issuer: hex(f[o + 2].raw),
    subject: hex(f[o + 4].raw),
    spki: f[o + 5].raw,
    extensions: ext ? tlvs(unwrap(ext.body)).map((e) => tlvs(e.body)) : [],
  }
}
type Cert = ReturnType<typeof cert>
type Issuer = Pick<Cert, "subject" | "spki">

/** The value of the extension with this OID, if the certificate carries it. */
function extension(c: Cert, oid: string): Bytes | undefined {
  const found = c.extensions.filter((e) => hex(e[0].body) === oid)
  must(found.length <= 1, `certificate repeats extension ${oid}`)
  return found[0]?.[found[0].length - 1].body
}

/**
 * Verify an ECDSA signature, DER or raw r||s, under a P-256 or P-384 SPKI.
 * A DER signature as long as a raw one is read as raw and does not verify.
 */
async function verify(spki: Bytes, hash: Hash, signature: Bytes, data: Bytes): Promise<boolean> {
  const size = ({ "2a8648ce3d030107": 32, "2b81040022": 48 } as Record<string, number>)[hex(tlvs(unwrap(unwrap(spki)))[1].body)]
  must(size, "unsupported curve")
  let raw = signature
  if (signature.length !== 2 * size) {
    raw = new Uint8Array(2 * size)
    tlvs(unwrap(signature)).forEach((int, i) => {
      const n = int.body.subarray(int.body.findIndex((x) => x !== 0))
      must(i < 2 && n.length <= size, "bad ECDSA signature")
      raw.set(n, (i + 1) * size - n.length)
    })
  }
  const key = await subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: `P-${size * 8}` }, false, ["verify"])
  return subtle.verify({ name: "ECDSA", hash }, key, raw, data)
}

async function requireIssued(child: Cert, parent: Issuer, now: number, skew = 0) {
  must(child.issuer === parent.subject, "certificate issuer does not match")
  must(await verify(parent.spki, child.hash, child.signature, child.tbs), "certificate signature is invalid")
  must(child.notBefore - skew <= now && now <= child.notAfter, "certificate is not valid now")
}

// ---- Intel TDX quote (v4) with PCS collateral ----

const PCS = "https://api.trustedservices.intel.com"
const ROOT_CRL = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"
const P256_SPKI_PREFIX = unhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
const OID_SGX = "2a864886f84d010d01"
// Intel SGX Root CA (CN=Intel SGX Root CA, O=Intel Corporation, L=Santa Clara, ST=CA, C=US): P-256 SPKI and DER subject.
const INTEL_SGX_ROOT_CA: Issuer = {
  spki: cat(P256_SPKI_PREFIX, b64("C6nEwMDIYZOj/iPWsCzaEKi71OiOSLRFhWGjbnBVJfVnkY4u3IjkDYYL0MxO4mqsyYjlBalTVYxFP2sJBK5zlA==")),
  subject: hex(
    b64("MGgxGjAYBgNVBAMMEUludGVsIFNHWCBSb290IENBMRowGAYDVQQKDBFJbnRlbCBDb3Jwb3JhdGlvbjEUMBIGA1UEBwwLU2FudGEgQ2xhcmExCzAJBgNVBAgMAkNBMQswCQYDVQQGEwJVUw=="),
  ),
}

/** A chain served by Intel, leaf first, verified up to the pinned root. */
async function intelChain(pemText: string, now: number): Promise<Cert[]> {
  const rootKey = hex(INTEL_SGX_ROOT_CA.spki)
  const chain = pem(pemText)
    .map(cert)
    .filter((c) => c.subject !== INTEL_SGX_ROOT_CA.subject || hex(c.spki) !== rootKey)
  must(chain.length >= 1, "no Intel certificate chain")
  for (const [i, c] of chain.entries()) await requireIssued(c, chain[i + 1] ?? INTEL_SGX_ROOT_CA, now)
  return chain
}

async function get(fetcher: Fetch, url: string): Promise<Response> {
  const response = await fetcher(url)
  must(response.ok, `collateral ${url}: HTTP ${response.status}`)
  return response
}

/** The serial numbers a current CRL of this issuer revokes. */
async function revoked(fetcher: Fetch, url: string, issuer: Issuer, now: number): Promise<Set<string>> {
  const [tbs, algorithm, signature] = tlvs(unwrap(await (await get(fetcher, url)).bytes()))
  must(await verify(issuer.spki, sigHash(algorithm), signature.body.subarray(1), tbs.raw), "CRL signature is invalid")
  const fields = tlvs(tbs.body)
  const [thisUpdate, nextUpdate] = fields.filter((f) => f.tag === 0x17 || f.tag === 0x18).map(time)
  must(thisUpdate <= now && now <= nextUpdate, "CRL is not current")
  const [, name, entries] = fields.filter((f) => f.tag === 0x30)
  must(hex(name.raw) === issuer.subject, "CRL issuer does not match")
  return new Set(entries ? tlvs(entries.body).map((e) => hex(unwrap(e.body))) : [])
}

/** The Intel-signed member `name` of a PCS answer, once its signature and dates hold. */
async function signedJson(fetcher: Fetch, path: string, chainHeader: string, name: string, rootRevoked: Set<string>, now: number) {
  const url = `${PCS}/tdx/certification/v4/${path}`
  const response = await get(fetcher, url)
  const [signer] = await intelChain(decodeURIComponent(response.headers.get(chainHeader) ?? ""), now)
  must(signer.subject.includes(hex(utf8("Intel SGX TCB Signing"))), "collateral signer is not the TCB signing certificate")
  must(!rootRevoked.has(signer.serial), "TCB signing certificate is revoked")
  const m = /^\{"(\w+)":(\{.*\}),"signature":"([0-9a-f]{128})"\}\s*$/s.exec(await response.text())
  must(m && m[1] === name, `collateral ${url} is not a signed ${name}`)
  must(await verify(signer.spki, "SHA-256", unhex(m[3]), utf8(m[2])), `${name} signature is invalid`)
  const signed = JSON.parse(m[2])
  must(Date.parse(signed.issueDate) <= now && now <= Date.parse(signed.nextUpdate), `${name} is not current`)
  return signed
}

function pckTcb(pck: Cert) {
  const entries = (b?: Bytes) => new Map(tlvs(b ?? new Uint8Array()).map((e) => [hex(unwrap(e.body)), tlvs(e.body)[1].body]))
  const sgx = entries(tlvs(extension(pck, OID_SGX) ?? new Uint8Array())[0]?.body)
  const tcb = entries(sgx.get(OID_SGX + "02"))
  const svns = Array.from({ length: 17 }, (_, i) => {
    const v = tcb.get(OID_SGX + "02" + hex([i + 1]))
    must(v && v.length <= 4, "PCK certificate lacks a TCB component")
    return beInt(v)
  })
  return { fmspc: hex(sgx.get(OID_SGX + "04") ?? []), pceId: hex(sgx.get(OID_SGX + "03") ?? []), pceSvn: svns[16], cpuSvn: svns }
}

type TcbLevel = { tcb: { sgxtcbcomponents: { svn: number }[]; tdxtcbcomponents: { svn: number }[]; pcesvn: number; isvsvn: number }; tcbStatus: string }

export interface TdReport {
  mrtd: string
  rtmr: string[]
  reportData: string
  mrConfigId: string
}

/**
 * Verify a TDX v4 quote as `c8s verify` does: signatures up to the Intel SGX
 * root, the QE identity, PCK and root CRLs, a non-debug TD and an UpToDate TCB.
 * Collateral comes from Intel PCS through `options.fetch`. Returns the
 * measurements for the caller to compare; it pins none itself.
 */
export async function verifyTdxQuote(quote: Bytes, options: { fetch?: Fetch; now?: number } = {}): Promise<TdReport> {
  const { fetch: fetcher = fetch, now = Date.now() } = options
  let o = 0
  const take = (n: number) => {
    must(o + n <= quote.length, "truncated quote")
    o += n
    return quote.subarray(o - n, o)
  }
  const uint = (size: 2 | 4) => take(size).reduceRight((n, x) => n * 256 + x, 0)

  must(uint(2) === 4 && uint(2) === 2 && uint(4) === 0x81, "not an ECDSA-P256 TDX v4 quote")
  o = 48
  const body = take(584)
  must(uint(4) <= quote.length - o, "truncated quote")
  const signature = take(64)
  const attestationKey = take(64)
  must(uint(2) === 6, "quote lacks QE report certification data")
  o += 4
  const qeReport = take(384)
  const qeSignature = take(64)
  const qeAuthData = take(uint(2))
  must(uint(2) === 5, "quote lacks a PCK certificate chain")
  const [pck, intermediate] = await intelChain(text(take(uint(4))).replace(/\0+$/, ""), now)
  must(intermediate, "quote lacks the PCK issuer certificate")

  must(await verify(pck.spki, "SHA-256", qeSignature, qeReport), "QE report signature is invalid")
  const binding = await digest("SHA-256", cat(attestationKey, qeAuthData))
  must(hex(qeReport.subarray(320)) === hex(binding) + "00".repeat(32), "QE report does not bind the attestation key")
  must(await verify(cat(P256_SPKI_PREFIX, attestationKey), "SHA-256", signature, quote.subarray(0, 632)), "quote signature is invalid")
  must((body[120] & 1) === 0, "TD runs with the debug attribute")

  const rootRevoked = await revoked(fetcher, ROOT_CRL, INTEL_SGX_ROOT_CA, now)
  must(!rootRevoked.has(intermediate.serial), "PCK issuer certificate is revoked")
  const ca = ["platform", "processor"].find((name) => intermediate.subject.includes(hex(utf8(`Intel SGX PCK P${name.slice(1)} CA`))))
  must(ca, "PCK certificate issuer is not an Intel PCK CA")
  must(!(await revoked(fetcher, `${PCS}/sgx/certification/v4/pckcrl?ca=${ca}&encoding=der`, intermediate, now)).has(pck.serial), "PCK certificate is revoked")

  const platform = pckTcb(pck)
  const tcb = await signedJson(fetcher, `tcb?fmspc=${platform.fmspc}`, "TCB-Info-Issuer-Chain", "tcbInfo", rootRevoked, now)
  const qe = await signedJson(fetcher, "qe/identity", "SGX-Enclave-Identity-Issuer-Chain", "enclaveIdentity", rootRevoked, now)
  const masked = (value: Bytes, mask: string) => hex(value.map((x, i) => x & unhex(mask)[i]))
  const lower = (s: unknown) => String(s).toLowerCase()

  must(qe.id === "TD_QE" && qe.version === 2, "unexpected QE identity")
  must(masked(qeReport.subarray(16, 20), qe.miscselectMask) === lower(qe.miscselect), "QE MISCSELECT is not Intel's")
  must(masked(qeReport.subarray(48, 64), qe.attributesMask) === lower(qe.attributes), "QE attributes are not Intel's")
  must(hex(qeReport.subarray(128, 160)) === lower(qe.mrsigner), "QE MRSIGNER is not Intel's")
  must(qeReport[256] + qeReport[257] * 256 === qe.isvprodid, "QE ISVPRODID is not the TD QE's")

  must(tcb.id === "TDX" && tcb.version === 3, "unexpected TCB info")
  must(lower(tcb.fmspc) === platform.fmspc && lower(tcb.pceId) === platform.pceId, "TCB info is for another platform")
  must(hex(body.subarray(64, 112)) === lower(tcb.tdxModule.mrsigner), "TDX module MRSIGNER is not Intel's")
  must(masked(body.subarray(112, 120), tcb.tdxModule.attributesMask) === lower(tcb.tdxModule.attributes), "TDX module attributes are not Intel's")

  // The first level whose every component the platform meets names its status.
  const teeSvn = body.subarray(0, 16)
  const meets = (comps: { svn: number }[], actual: ArrayLike<number>, from = 0) => comps.length === 16 && comps.every((c, i) => i < from || actual[i] >= c.svn)
  const checkTcb = (name: string, list: TcbLevel[] | undefined, ok: (t: TcbLevel["tcb"]) => boolean) => {
    const status = list?.find((l) => ok(l.tcb))?.tcbStatus
    must(status === "UpToDate", `${name} TCB status is ${status ?? "unknown"}, not UpToDate`)
  }
  checkTcb(
    "platform",
    tcb.tcbLevels,
    (t) => meets(t.sgxtcbcomponents, platform.cpuSvn) && platform.pceSvn >= t.pcesvn && meets(t.tdxtcbcomponents, teeSvn, teeSvn[1] ? 2 : 0),
  )
  checkTcb("QE", qe.tcbLevels, (t) => qeReport[258] + qeReport[259] * 256 >= t.isvsvn)
  if (teeSvn[1]) {
    const mod = tcb.tdxModuleIdentities.find((m: { id: string; tcbLevels: TcbLevel[] }) => lower(m.id) === "tdx_" + hex([teeSvn[1]]))
    checkTcb("TDX module", mod?.tcbLevels, (t) => teeSvn[0] >= t.isvsvn)
  }

  const slice = (a: number, n = 48) => hex(body.subarray(a, a + n))
  return { mrtd: slice(136), mrConfigId: slice(184), rtmr: [0, 1, 2, 3].map((i) => slice(328 + 48 * i)), reportData: slice(520, 64) }
}

// ---- Tunnel record layer v2 ----

export const hkdfKey = (secret: Bytes) => subtle.importKey("raw", secret, "HKDF", false, ["deriveBits", "deriveKey"])
const hkdf = (salt: Bytes, info: string) => ({ name: "HKDF", hash: "SHA-256", salt, info: utf8(info) })
const frameKey = (requestSecret: CryptoKey, salt: Bytes, info: string, usage: KeyUsage) =>
  subtle.deriveKey(hkdf(salt, info), requestSecret, { name: "AES-GCM", length: 256 }, false, [usage])

/** Seal one request plaintext; `timestamp` is whole Unix seconds. */
export async function sealRequest(requestSecret: CryptoKey, sessionId: Bytes, plaintext: Bytes, requestId: Bytes, timestamp: number): Promise<Bytes> {
  const stamp = cat(requestId, be(timestamp, 8))
  const key = await frameKey(requestSecret, stamp, "c8s-verify/v2/c2s", "encrypt")
  const additionalData = cat(utf8("c8s-verify/v2/tunnel-request"), sessionId, stamp, [1])
  return cat(stamp, new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: be(0, 12), additionalData }, key, plaintext)))
}

/** A sealed refusal: the router authenticated the request and refused it. */
export class TunnelRefusal extends Error {
  readonly status: number
  readonly code: string
  /** Every member of the refusal, such as `time` or `route_digest`. */
  readonly members: Map<string, unknown>
  constructor(status: number, code: string, members: Map<string, unknown>) {
    super(`c8s: tunnel request refused: ${status} ${code}`)
    this.status = status
    this.code = code
    this.members = members
  }
}

/**
 * Open a sealed response to the request sealed with `requestId` and
 * `timestamp`. Resolves once the head authenticates; the body stream fails if
 * a frame does not authenticate or the response is cut short.
 */
export async function openResponse(requestSecret: CryptoKey, sessionId: Bytes, requestId: Bytes, timestamp: number, sealed: ReadableStream<Uint8Array>) {
  const reader = sealed.getReader()
  let buffered: Bytes = new Uint8Array(0)
  let ended = false
  const fill = async (n: number) => {
    while (buffered.length < n && !ended) {
      const { done, value } = await reader.read()
      if (done) ended = true
      else buffered = cat(buffered, value)
    }
  }
  const take = async (n: number) => {
    await fill(n)
    must(buffered.length >= n, "tunnel response truncated")
    const out = buffered.subarray(0, n)
    buffered = buffered.subarray(n)
    return out
  }

  try {
    const responseId = await take(16)
    const key = await frameKey(requestSecret, cat(requestId, be(timestamp, 8), responseId), "c8s-verify/v2/s2c", "decrypt")
    const aad = cat(utf8("c8s-verify/v2/tunnel-response"), sessionId, requestId, responseId)
    let frames = 0
    let final = false
    const frame = async (): Promise<Bytes> => {
      const header = await take(5)
      const size = beInt(header.subarray(1))
      must(header[0] <= 1 && size >= 16 && size <= 65536, "malformed tunnel frame")
      const additionalData = cat(aad, [header[0]])
      const plaintext = await subtle.decrypt({ name: "AES-GCM", iv: be(frames++, 12), additionalData }, key, await take(size)).catch(() => {
        throw new Error("c8s: tunnel frame failed authentication")
      })
      if (header[0] === 1) {
        await fill(1)
        must(buffered.length === 0, "bytes after the final tunnel frame")
        final = true
      }
      return new Uint8Array(plaintext)
    }

    // A head is a definite-length map of distinct text keys.
    const head = decode(await frame(), { useMaps: true, rejectDuplicateMapKeys: true, allowIndefinite: false })
    must(head instanceof Map && [...head.keys()].every((k) => typeof k === "string"), "malformed tunnel response head")
    const status = head.get("status")
    must(typeof status === "number" && Number.isInteger(status), "malformed tunnel response status")
    const headers = head.get("headers") ?? []
    if (head.has("error")) {
      const code = head.get("error")
      must(final && typeof code === "string" && code && !head.has("headers"), "malformed tunnel refusal")
      throw new TunnelRefusal(status, code, head)
    }
    must(status >= 200 && status <= 599, `tunnel response status ${status} is not a final HTTP status`)
    must(
      Array.isArray(headers) && headers.every((h) => Array.isArray(h) && h.length === 2 && h.every((s) => typeof s === "string")),
      "malformed tunnel response headers",
    )
    let body: ReadableStream<Uint8Array> | null = null
    if ([204, 205, 304].includes(status)) {
      while (!final) await frame()
    } else {
      body = new ReadableStream({
        async pull(controller) {
          while (!final) {
            const chunk = await frame()
            if (chunk.length) return controller.enqueue(chunk)
          }
          controller.close()
        },
        cancel: (reason) => reader.cancel(reason),
      })
    }
    return new Response(body, { status, headers: headers as [string, string][] })
  } catch (error) {
    await reader.cancel(error).catch(() => {})
    throw error
  }
}

// ---- attest-pq and the router key ----

/** The launch measurements of one node image, 96 hex characters each. */
export interface Image {
  mrtd: string
  rtmr1: string
  rtmr2: string
}

/** What `attest` accepts. A list allows any one of its values, as during a blue/green rollout. */
export interface Pins {
  /** The cluster's mesh CA certificates, PEM. Without it any genuine C8s router passes. */
  meshCaPem: string | string[]
  /** The node images the router may run. Not pinned when absent: the quote is still verified. */
  images?: Image[]
  /** SHA-256 of the route manifest, 64 hex characters (`c8s routes digest`). Without it the router's attested digest is used. */
  routeDigest?: string | string[]
  /** SHA-256 of the allowlist the router's leaf must be stamped with, 64 hex characters. Not checked when absent. */
  allowlistDigest?: string | string[]
}

/**
 * Verifies a TDX quote and returns its measurements, hex. A replacement for
 * `verifyTdxQuote` must check as much: the chain up to the Intel SGX root,
 * the CRLs, current collateral, TCB status UpToDate and a non-debug TD.
 * `attest` still checks that the report data binds the handshake.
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
 * A verified router key and the digests it was verified under, in the format
 * c8s-verify-js reads. It holds no secret, but whoever can change it can read
 * and answer the requests sealed with it: store it with integrity.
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

const OID_MATCHED_WORKLOAD = "2b0601040184864a0105"

/** SHA-384 over length-prefixed fields: the attest-pq transcript and the router key statement. */
export const transcriptHash = (...fields: Bytes[]) => digest("SHA-384", cat(...fields.flatMap((f) => [be(f.length, 4), f])))

/** The request secret of one key request, from its own encapsulation. */
export async function keyRequestSecret(sharedSecret: Bytes, keyId: Bytes, ciphertext: Bytes): Promise<Bytes> {
  return new Uint8Array(await subtle.deriveBits(hkdf(cat(keyId, ciphertext), "c8s-verify/v2/request-key"), await hkdfKey(sharedSecret), 256))
}

/** The allowlist digest stamped on a verified mesh leaf, in hex; empty without a stamp. */
function routerDigest(leaf: Cert): string {
  const stamp = extension(leaf, OID_MATCHED_WORKLOAD)
  if (!stamp) return ""
  const [version, name, allowlistVersion, allowlistDigest, ...rest] = tlvs(unwrap(stamp))
  must(hex(version.raw) === "020101" && name.tag === 0x16 && allowlistVersion.tag === 0x16, "malformed matched-workload stamp")
  must(allowlistDigest.tag === 0x04 && allowlistDigest.body.length === 32 && !rest.length, "malformed matched-workload stamp")
  return hex(allowlistDigest.body)
}

/**
 * Attest the router at `baseUrl` against `pins` and return its router key.
 * The record expires one hour after the handshake. Call `attest` again then,
 * or once `send` fails with HTTP 401 or a digest refusal.
 */
export async function attest(baseUrl: string, pins: Pins, options: AttestOptions = {}): Promise<KeyRecord> {
  const { fetch: fetcher = fetch, now = Date.now() } = options
  const verifyQuote = options.verifyQuote ?? ((quote: Bytes) => verifyTdxQuote(quote, { fetch: fetcher, now }))
  const allowed = (pin: string | string[] | undefined, value: string) => pin === undefined || [pin].flat().includes(value)
  // The handshake still exchanges a session key; this client never uses that session.
  const ek = xwing.keygen().publicKey as Bytes
  const nonce = rand(32)

  const response = await fetcher(new URL("/.well-known/c8s/attest-pq", baseUrl), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ nonce: b64url(nonce), xwing_ek: b64url(ek), router_key: true }),
  })
  must(response.ok, `attest-pq: HTTP ${response.status}`)
  const bundle = await response.json()
  must(bundle.version === "c8s/attest-pq/v1" && bundle.platform === "tdx", "not a TDX attest-pq bundle")
  must(bundle.nonce === b64url(nonce) && bundle.xwing_ek === b64url(ek), "bundle does not echo the request")
  must(typeof bundle.front_door_mode === "string" && bundle.front_door_mode, "bundle lacks front_door_mode")
  const routeDigest = bundle.route_digest
  must(typeof routeDigest === "string" && /^[0-9a-f]{64}$/.test(routeDigest), "bundle lacks a route digest")
  must(allowed(pins.routeDigest, routeDigest), "route digest is not a pinned one")
  const ct = b64(bundle.xwing_ct)
  const sid = b64(bundle.session_id)
  must(ct.length === 1120 && sid.length === 16, "bad key exchange sizes")

  // The leaf must be issued by a pinned CA and prove it holds its key over this transcript.
  const proof = bundle.identity_proof
  const cas = await Promise.all(
    [pins.meshCaPem]
      .flat()
      .flatMap(pem)
      .map(async (der) => ({ ca: cert(der), hash: await digest("SHA-256", der) })),
  )
  const pinned = cas.find((c) => b64url(c.hash) === proof?.mesh_ca_sha256)
  must(pinned, "mesh CA is not a pinned one")
  const { ca, hash: caHash } = pinned
  const leaf = cert(pem(bundle.ta_cert_pem)[0])
  await requireIssued(leaf, ca, now, 5 * 60_000)
  const leafHash = await digest("SHA-256", leaf.der)
  must(proof.algorithm === "ecdsa-sha384" && proof.leaf_sha256 === b64url(leafHash), "identity proof names other certificates")
  const transcript = await transcriptHash(utf8("c8s-verify/v1"), utf8(bundle.front_door_mode), caHash, leafHash, ek, ct, sid, nonce, unhex(routeDigest))
  must(await verify(leaf.spki, "SHA-384", b64(proof.signature), transcript), "identity proof signature is invalid")

  // The same leaf key signs the router key for this transcript.
  const rk = bundle.router_key
  must(rk, "bundle has no router_key: the router is older than c8s v0.143.0")
  const keyId = b64(rk.key_id)
  const routerEk = b64(rk.xwing_ek)
  must(keyId.length === 16 && routerEk.length === 1216, "bad router key sizes")
  const statement = await transcriptHash(utf8("c8s/router-key/v1"), keyId, routerEk, transcript)
  must(await verify(leaf.spki, "SHA-384", b64(rk.proof), statement), "router key proof is invalid")
  const allowlistDigest = routerDigest(leaf)
  must(allowed(pins.allowlistDigest, allowlistDigest), "router allowlist digest is not a pinned one")

  const td = await verifyQuote(b64(bundle.evidence.quote))
  must(td.reportData === hex(transcript) + "00".repeat(16), "quote does not bind this handshake")
  must(
    !pins.images || pins.images.some((i) => i.mrtd === td.mrtd && i.rtmr1 === td.rtmr[1] && i.rtmr2 === td.rtmr[2]),
    "node image measurements are not a pinned image's",
  )

  return {
    version: 1,
    keyId: b64url(keyId),
    xwingEk: b64url(routerEk),
    routeDigests: [routeDigest],
    routerDigests: [allowlistDigest],
    expiresAt: Math.floor(now / 1000) + 3600,
  }
}

/**
 * Send one request through the tunnel at `baseUrl`, sealed to the router key
 * of `record` with a fresh encapsulation. `path` is in origin form. The
 * router routes it only under the digests the record names.
 */
export async function send(baseUrl: string, record: KeyRecord, path: string, request: TunnelRequest = {}, options: { fetch?: Fetch } = {}): Promise<Response> {
  const fetcher = options.fetch ?? fetch
  const timestamp = Math.floor(Date.now() / 1000)
  const keyId = b64(record.keyId)
  const ek = b64(record.xwingEk)
  const digests = (list: string[], pattern: RegExp) => Array.isArray(list) && list.length >= 1 && list.length <= 8 && list.every((d) => pattern.test(d))
  must(record.version === 1 && keyId.length === 16 && ek.length === 1216, "malformed key record")
  must(digests(record.routeDigests, /^[0-9a-f]{64}$/) && digests(record.routerDigests, /^([0-9a-f]{64})?$/), "malformed key record digests")
  must(timestamp < record.expiresAt, "key record expired")

  const headers = Object.entries(request.headers ?? {}).map(([name, value]) => [name.toLowerCase(), value])
  if (!headers.some(([name]) => name === "host")) headers.unshift(["host", new URL(baseUrl).host])
  const body = typeof request.body === "string" ? utf8(request.body) : request.body
  const plaintext = encode({
    method: request.method ?? "GET",
    path,
    headers,
    ...(body?.length ? { body } : {}),
    expect_route: record.routeDigests.map(unhex),
    expect_router: record.routerDigests.map(unhex),
  })

  const { cipherText, sharedSecret } = xwing.encapsulate(ek)
  const ct = cipherText as Bytes
  const requestSecret = await hkdfKey(await keyRequestSecret(sharedSecret as Bytes, keyId, ct))
  sharedSecret.fill(0)
  const requestId = rand(16)
  const sealed = await fetcher(new URL("/.well-known/c8s/tunnel", baseUrl), {
    method: "POST",
    headers: { "x-c8s-session": b64url(keyId), "content-type": "application/octet-stream" },
    body: cat(ct, await sealRequest(requestSecret, keyId, plaintext, requestId, timestamp)),
  })
  // Anything but a sealed 200 is unauthenticated: it says nothing about whether the request ran.
  must(
    sealed.status === 200 && sealed.body && sealed.headers.get("content-type")?.startsWith("application/octet-stream"),
    `tunnel: unsealed HTTP ${sealed.status}`,
  )
  return openResponse(requestSecret, keyId, requestId, timestamp, sealed.body)
}
