// Minimal C8s client: verify a TDX router over attest-pq, then send requests
// through its X-Wing over-encrypted tunnel. One dependency; the rest is WebCrypto.
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js"

type Bytes = Uint8Array<ArrayBuffer>
type Fetch = typeof fetch
type Hash = "SHA-256" | "SHA-384"

const subtle = crypto.subtle
const utf8 = (s: string): Bytes => new TextEncoder().encode(s)
const text = (b: Bytes) => new TextDecoder("utf-8", { fatal: true }).decode(b)
const hex = (b: Iterable<number>) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("")
const unhex = (s: string): Bytes => Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16))
const b64 = (s: string): Bytes =>
  Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0))
const b64url = (b: Bytes) =>
  btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
const digest = async (h: Hash, b: Bytes): Promise<Bytes> => new Uint8Array(await subtle.digest(h, b))
const pem = (s: string) =>
  [...s.matchAll(/-----BEGIN CERTIFICATE-----([^-]+)-----END CERTIFICATE-----/g)].map((m) => b64(m[1].replace(/\s/g, "")))

function cat(...parts: ArrayLike<number>[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let o = 0
  for (const p of parts) out.set(p, o), (o += p.length)
  return out
}

function be(n: number, size: 4 | 8): Bytes {
  const out = new Uint8Array(size)
  new DataView(out.buffer).setUint32(size - 4, n)
  return out
}

function must(ok: unknown, message: string): asserts ok {
  if (!ok) throw new Error(`c8s: ${message}`)
}

// ---- DER, X.509 and ECDSA ----

interface Tlv { tag: number; body: Bytes; raw: Bytes }

function tlvs(b: Bytes): Tlv[] {
  const out: Tlv[] = []
  for (let i = 0; i < b.length; ) {
    const start = i
    const tag = b[i++]
    let length = b[i++]
    if (length & 0x80) {
      const n = length & 0x7f
      must(n >= 1 && n <= 4, "unsupported DER length")
      length = 0
      for (let k = 0; k < n; k++) length = length * 256 + b[i++]
    }
    must(i + length <= b.length, "truncated DER")
    out.push({ tag, body: b.subarray(i, i + length), raw: b.subarray(start, i + length) })
    i += length
  }
  return out
}

const sigHash = (algorithm: Tlv): Hash => {
  const oid = hex(tlvs(algorithm.body)[0].body)
  must(oid === "2a8648ce3d040302" || oid === "2a8648ce3d040303", "certificate is not ECDSA-signed")
  return oid.endsWith("2") ? "SHA-256" : "SHA-384"
}

function time(t: Tlv): number {
  const s = text(t.body)
  const m = /^(\d{2,4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(s)
  must(m && (t.tag === 0x17 ? m[1].length === 2 : t.tag === 0x18 && m[1].length === 4), "bad DER time")
  const year = t.tag === 0x18 ? +m[1] : +m[1] + (+m[1] < 50 ? 2000 : 1900)
  return Date.UTC(year, +m[2] - 1, +m[3], +m[4], +m[5], +m[6])
}

function cert(der: Bytes) {
  const [tbs, algorithm, signature] = tlvs(tlvs(der)[0].body)
  const f = tlvs(tbs.body)
  const o = f[0].tag === 0xa0 ? 1 : 0
  const [notBefore, notAfter] = tlvs(f[o + 3].body).map(time)
  const extensions = f.find((x) => x.tag === 0xa3)
  return {
    der, notBefore, notAfter,
    tbs: tbs.raw,
    hash: sigHash(algorithm),
    signature: signature.body.subarray(1),
    serial: hex(f[o].body),
    issuer: hex(f[o + 2].raw),
    subject: hex(f[o + 4].raw),
    spki: f[o + 5].raw,
    extensions: extensions ? tlvs(tlvs(extensions.body)[0].body).map((e) => tlvs(e.body)) : [],
  }
}
type Cert = ReturnType<typeof cert>

/** The value of the one extension with this OID. */
function extension(c: Cert, oid: string): Bytes {
  const found = c.extensions.filter((e) => hex(e[0].body) === oid)
  must(found.length === 1, `certificate must carry extension ${oid} once`)
  return found[0][found[0].length - 1].body
}

/**
 * Verify an ECDSA signature, DER or raw r||s, under a P-256 or P-384 SPKI.
 * A DER signature as long as a raw one is read as raw and does not verify.
 */
async function verify(spki: Bytes, hash: Hash, signature: Bytes, data: Bytes): Promise<boolean> {
  const curve = hex(tlvs(tlvs(tlvs(spki)[0].body)[0].body)[1].body)
  must(curve === "2a8648ce3d030107" || curve === "2b81040022", "unsupported curve")
  const size = curve === "2b81040022" ? 48 : 32
  let raw = signature
  if (signature.length !== 2 * size) {
    raw = new Uint8Array(2 * size)
    tlvs(tlvs(signature)[0].body).forEach((int, i) => {
      const n = int.body.subarray(int.body.findIndex((x) => x !== 0))
      must(i < 2 && n.length <= size, "bad ECDSA signature")
      raw.set(n, (i + 1) * size - n.length)
    })
  }
  const namedCurve = size === 48 ? "P-384" : "P-256"
  const key = await subtle.importKey("spki", spki, { name: "ECDSA", namedCurve }, false, ["verify"])
  return subtle.verify({ name: "ECDSA", hash }, key, raw, data)
}

async function requireIssued(child: Cert, parent: Cert, now: number, skew = 0) {
  must(child.issuer === parent.subject, "certificate issuer does not match")
  must(await verify(parent.spki, child.hash, child.signature, child.tbs), "certificate signature is invalid")
  must(child.notBefore - skew <= now && now <= child.notAfter, "certificate is not valid now")
}

// ---- Intel TDX quote (v4) with PCS collateral ----

const INTEL_SGX_ROOT_CA = cert(pem(`-----BEGIN CERTIFICATE-----
MIICjzCCAjSgAwIBAgIUImUM1lqdNInzg7SVUr9QGzknBqwwCgYIKoZIzj0EAwIw
aDEaMBgGA1UEAwwRSW50ZWwgU0dYIFJvb3QgQ0ExGjAYBgNVBAoMEUludGVsIENv
cnBvcmF0aW9uMRQwEgYDVQQHDAtTYW50YSBDbGFyYTELMAkGA1UECAwCQ0ExCzAJ
BgNVBAYTAlVTMB4XDTE4MDUyMTEwNDUxMFoXDTQ5MTIzMTIzNTk1OVowaDEaMBgG
A1UEAwwRSW50ZWwgU0dYIFJvb3QgQ0ExGjAYBgNVBAoMEUludGVsIENvcnBvcmF0
aW9uMRQwEgYDVQQHDAtTYW50YSBDbGFyYTELMAkGA1UECAwCQ0ExCzAJBgNVBAYT
AlVTMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEC6nEwMDIYZOj/iPWsCzaEKi7
1OiOSLRFhWGjbnBVJfVnkY4u3IjkDYYL0MxO4mqsyYjlBalTVYxFP2sJBK5zlKOB
uzCBuDAfBgNVHSMEGDAWgBQiZQzWWp00ifODtJVSv1AbOScGrDBSBgNVHR8ESzBJ
MEegRaBDhkFodHRwczovL2NlcnRpZmljYXRlcy50cnVzdGVkc2VydmljZXMuaW50
ZWwuY29tL0ludGVsU0dYUm9vdENBLmRlcjAdBgNVHQ4EFgQUImUM1lqdNInzg7SV
Ur9QGzknBqwwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQEwCgYI
KoZIzj0EAwIDSQAwRgIhAOW/5QkR+S9CiSDcNoowLuPRLsWGf/Yi7GSX94BgwTwg
AiEA4J0lrHoMs+Xo5o/sX6O9QWxHRAvZUGOdRQ7cvqRXaqI=
-----END CERTIFICATE-----`)[0])
const PCS = "https://api.trustedservices.intel.com"
const ROOT_CRL = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"
const P256_SPKI_PREFIX = unhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
const OID_SGX = "2a864886f84d010d01"

/** A chain served by Intel, leaf first, verified up to the pinned root. */
async function intelChain(pemText: string, now: number): Promise<Cert[]> {
  const chain = pem(pemText).map(cert).filter((c) => hex(c.der) !== hex(INTEL_SGX_ROOT_CA.der))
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
async function revoked(fetcher: Fetch, url: string, issuer: Cert, now: number): Promise<Set<string>> {
  const der = new Uint8Array(await (await get(fetcher, url)).arrayBuffer())
  const [tbs, algorithm, signature] = tlvs(tlvs(der)[0].body)
  must(await verify(issuer.spki, sigHash(algorithm), signature.body.subarray(1), tbs.raw), "CRL signature is invalid")
  const fields = tlvs(tbs.body)
  const [thisUpdate, nextUpdate] = fields.filter((f) => f.tag === 0x17 || f.tag === 0x18).map(time)
  must(thisUpdate <= now && now <= nextUpdate, "CRL is not current")
  const [, name, entries] = fields.filter((f) => f.tag === 0x30)
  must(hex(name.raw) === issuer.subject, "CRL issuer does not match")
  return new Set(entries ? tlvs(entries.body).map((e) => hex(tlvs(e.body)[0].body)) : [])
}

/** The Intel-signed member `name` of a PCS answer, once its signature and dates hold. */
async function signedJson(fetcher: Fetch, url: string, chainHeader: string, name: string, rootRevoked: Set<string>, now: number) {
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
  const entries = (b: Bytes) => new Map(tlvs(b).map((e) => tlvs(e.body)).map(([oid, value]) => [hex(oid.body), value.body]))
  const sgx = entries(tlvs(extension(pck, OID_SGX))[0].body)
  const tcb = entries(sgx.get(OID_SGX + "02") ?? utf8(""))
  const int = (oid: string) => {
    const v = tcb.get(OID_SGX + "02" + oid)
    must(v && v.length <= 4, "PCK certificate lacks a TCB component")
    return v.reduce((n, x) => n * 256 + x, 0)
  }
  return {
    fmspc: hex(sgx.get(OID_SGX + "04") ?? []),
    pceId: hex(sgx.get(OID_SGX + "03") ?? []),
    pceSvn: int("11"),
    cpuSvn: Array.from({ length: 16 }, (_, i) => int(hex([i + 1]))),
  }
}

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
    return quote.subarray(o, (o += n))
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
  const pckRevoked = await revoked(fetcher, `${PCS}/sgx/certification/v4/pckcrl?ca=${ca}&encoding=der`, intermediate, now)
  must(!pckRevoked.has(pck.serial), "PCK certificate is revoked")

  const platform = pckTcb(pck)
  const tcb = await signedJson(fetcher, `${PCS}/tdx/certification/v4/tcb?fmspc=${platform.fmspc}`, "TCB-Info-Issuer-Chain", "tcbInfo", rootRevoked, now)
  const qe = await signedJson(fetcher, `${PCS}/tdx/certification/v4/qe/identity`, "SGX-Enclave-Identity-Issuer-Chain", "enclaveIdentity", rootRevoked, now)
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
  const from = teeSvn[1] > 0 ? 2 : 0
  const levels: Record<string, { tcbStatus: string } | undefined> = {
    platform: tcb.tcbLevels.find((l: any) =>
      l.tcb.sgxtcbcomponents.length === 16 && l.tcb.tdxtcbcomponents.length === 16 &&
      l.tcb.sgxtcbcomponents.every((c: any, i: number) => platform.cpuSvn[i] >= c.svn) &&
      platform.pceSvn >= l.tcb.pcesvn &&
      l.tcb.tdxtcbcomponents.every((c: any, i: number) => i < from || teeSvn[i] >= c.svn)),
    QE: qe.tcbLevels.find((l: any) => qeReport[258] + qeReport[259] * 256 >= l.tcb.isvsvn),
  }
  if (teeSvn[1] > 0) {
    levels["TDX module"] = tcb.tdxModuleIdentities
      .find((m: any) => lower(m.id) === "tdx_" + hex([teeSvn[1]]))
      ?.tcbLevels.find((l: any) => teeSvn[0] >= l.tcb.isvsvn)
  }
  for (const [name, level] of Object.entries(levels)) {
    must(level?.tcbStatus === "UpToDate", `${name} TCB status is ${level?.tcbStatus ?? "unknown"}, not UpToDate`)
  }

  return {
    mrtd: hex(body.subarray(136, 184)),
    mrConfigId: hex(body.subarray(184, 232)),
    rtmr: [0, 1, 2, 3].map((i) => hex(body.subarray(328 + 48 * i, 376 + 48 * i))),
    reportData: hex(body.subarray(520, 584)),
  }
}

// ---- CBOR, the subset the tunnel envelopes use ----

function cborHead(major: number, n: number): Bytes {
  const m = major << 5
  if (n < 24) return Uint8Array.of(m | n)
  if (n < 0x100) return Uint8Array.of(m | 24, n)
  if (n < 0x10000) return Uint8Array.of(m | 25, n >> 8, n)
  return cat([m | 26], be(n, 4))
}

export function cborEncode(v: unknown): Bytes {
  if (typeof v === "number") return cborHead(0, v)
  if (typeof v === "string") return cat(cborHead(3, utf8(v).length), utf8(v))
  if (v instanceof Uint8Array) return cat(cborHead(2, v.length), v)
  if (Array.isArray(v)) return cat(cborHead(4, v.length), ...v.map(cborEncode))
  const members = Object.entries(v as object)
  return cat(cborHead(5, members.length), ...members.flatMap(([k, x]) => [cborEncode(k), cborEncode(x)]))
}

/** Decode one definite-length item; a map must have distinct text keys. */
export function cborDecode(b: Bytes): unknown {
  let o = 0
  const take = (n: number) => {
    must(o + n <= b.length, "truncated CBOR")
    return b.subarray(o, (o += n))
  }
  const item = (): unknown => {
    const [initial] = take(1)
    const major = initial >> 5
    const info = initial & 31
    must(info <= 27, "unsupported CBOR length")
    const n = info < 24 ? info : take(1 << (info - 24)).reduce((x, y) => x * 256 + y, 0)
    if (major === 0) return n
    if (major === 1) return -1 - n
    if (major === 6) return { tag: n, value: item() }
    if (major === 7) return info === 20 || info === 21 ? info === 21 : null
    if (major === 2) return take(n).slice()
    if (major === 3) return text(take(n))
    must(n <= b.length, "truncated CBOR")
    if (major === 4) return Array.from({ length: n }, item)
    must(major === 5, "unsupported CBOR type")
    const map = new Map<string, unknown>()
    for (let i = 0; i < n; i++) {
      const key = item()
      must(typeof key === "string" && !map.has(key), "CBOR map key is repeated or not text")
      map.set(key, item())
    }
    return map
  }
  const value = item()
  must(o === b.length, "bytes after the CBOR item")
  return value
}

// ---- Tunnel record layer v2 ----

export const hkdfKey = (secret: Bytes) => subtle.importKey("raw", secret, "HKDF", false, ["deriveBits", "deriveKey"])
const frameKey = (requestSecret: CryptoKey, salt: Bytes, info: string, usage: KeyUsage) =>
  subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: utf8(info) }, requestSecret, { name: "AES-GCM", length: 256 }, false, [usage])
const frameNonce = (frame: number) => cat(be(0, 4), be(frame, 8))

/** Seal one request plaintext; `timestamp` is whole Unix seconds. */
export async function sealRequest(requestSecret: CryptoKey, sessionId: Bytes, plaintext: Bytes, requestId: Bytes, timestamp: number): Promise<Bytes> {
  const stamp = cat(requestId, be(timestamp, 8))
  const key = await frameKey(requestSecret, stamp, "c8s-verify/v2/c2s", "encrypt")
  const additionalData = cat(utf8("c8s-verify/v2/tunnel-request"), sessionId, stamp, [1])
  return cat(stamp, new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: frameNonce(0), additionalData }, key, plaintext)))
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
export async function openResponse(requestSecret: CryptoKey, sessionId: Bytes, requestId: Bytes, timestamp: number, sealed: ReadableStream<Uint8Array>): Promise<Response> {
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

  const responseId = await take(16)
  const key = await frameKey(requestSecret, cat(requestId, be(timestamp, 8), responseId), "c8s-verify/v2/s2c", "decrypt")
  const aad = cat(utf8("c8s-verify/v2/tunnel-response"), sessionId, requestId, responseId)
  let frames = 0
  let final = false
  const frame = async (): Promise<Bytes> => {
    const header = await take(5)
    const size = new DataView(header.buffer, header.byteOffset).getUint32(1)
    must(header[0] <= 1 && size >= 16 && size <= 65536, "malformed tunnel frame")
    const iv = frameNonce(frames++)
    const additionalData = cat(aad, [header[0]])
    const plaintext = await subtle.decrypt({ name: "AES-GCM", iv, additionalData }, key, await take(size)).catch(() => {
      throw new Error("c8s: tunnel frame failed authentication")
    })
    if (header[0] === 1) {
      await fill(1)
      must(buffered.length === 0, "bytes after the final tunnel frame")
      final = true
    }
    return new Uint8Array(plaintext)
  }

  const openHead = async () => {
    const head = cborDecode(await frame())
    must(head instanceof Map && Number.isInteger(head.get("status")), "malformed tunnel response head")
    const status = head.get("status") as number
    const headers = head.get("headers") ?? []
    if (head.has("error")) {
      const code = head.get("error")
      must(final && typeof code === "string" && code && !head.has("headers"), "malformed tunnel refusal")
      throw new TunnelRefusal(status, code, head)
    }
    must(status >= 200 && status <= 599, `tunnel response status ${status} is not a final HTTP status`)
    must(Array.isArray(headers) && headers.every((h) => Array.isArray(h) && h.length === 2 && h.every((s) => typeof s === "string")), "malformed tunnel response headers")
    const body = new ReadableStream<Uint8Array>({
      async pull(controller) {
        while (!final) {
          const chunk = await frame()
          if (chunk.length) {
            controller.enqueue(chunk)
            break
          }
        }
        if (final) controller.close()
      },
      cancel: (reason) => reader.cancel(reason),
    })
    if (![204, 205, 304].includes(status)) return new Response(body, { status, headers: headers as [string, string][] })
    while (!final) await frame()
    return new Response(null, { status, headers: headers as [string, string][] })
  }
  return openHead().catch(async (error) => {
    await reader.cancel(error).catch(() => {})
    throw error
  })
}

// ---- attest-pq ----

export interface Pins {
  /** The cluster's mesh CA certificate, PEM. */
  meshCaPem: string
  /** The node image's launch measurements, 96 hex characters each. */
  mrtd: string
  rtmr1: string
  rtmr2: string
  /** SHA-256 of the route manifest, 64 hex characters (`c8s routes digest`). */
  routeDigest: string
}

export interface TunnelRequest {
  method?: string
  headers?: Record<string, string>
  body?: string | Bytes
}

/** The session secrets of a verified handshake; the golden vectors pin them. */
export async function sessionSecrets(sharedSecret: Bytes, transcriptHash: Bytes) {
  const derive = async (info: string): Promise<Bytes> =>
    new Uint8Array(await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: transcriptHash, info: utf8(info) }, await hkdfKey(sharedSecret), 256))
  return { requestSecret: await derive("c8s-verify/v2/request"), exporter: await derive("c8s-verify/v1/exporter") }
}

/** SHA-384 over the length-prefixed fields of the attest-pq transcript. */
export const transcriptHash = (...fields: Bytes[]) => digest("SHA-384", cat(...fields.flatMap((f) => [be(f.length, 4), f])))

/**
 * Attest the router at `baseUrl` against `pins` and open a strict session.
 * Returns a fetch for requests through the tunnel; `path` is in origin form.
 * After a 401 or a sealed digest refusal, call `connect` again.
 */
export async function connect(baseUrl: string, pins: Pins, options: { fetch?: Fetch; now?: number } = {}) {
  const { fetch: fetcher = fetch, now = Date.now() } = options
  const endpoint = (name: string) => new URL(`/.well-known/c8s/${name}`, baseUrl)
  const keys = xwing.keygen()
  const ek = keys.publicKey as Bytes
  const nonce = crypto.getRandomValues(new Uint8Array(32))

  const response = await fetcher(endpoint("attest-pq"), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ nonce: b64url(nonce), xwing_ek: b64url(ek) }),
  })
  must(response.ok, `attest-pq: HTTP ${response.status}`)
  const bundle = await response.json()
  must(bundle.version === "c8s/attest-pq/v1" && bundle.platform === "tdx", "not a TDX attest-pq bundle")
  must(bundle.nonce === b64url(nonce) && bundle.xwing_ek === b64url(ek), "bundle does not echo the request")
  must(typeof bundle.front_door_mode === "string" && bundle.front_door_mode, "bundle lacks front_door_mode")
  must(bundle.route_digest === pins.routeDigest && /^[0-9a-f]{64}$/.test(pins.routeDigest), "route digest is not the pinned one")
  const ciphertext = b64(bundle.xwing_ct)
  const sessionId = b64(bundle.session_id)
  must(ciphertext.length === 1120 && sessionId.length === 16, "bad key exchange sizes")

  // The leaf must be issued by the pinned CA and prove it holds its key over this transcript.
  const ca = cert(pem(pins.meshCaPem)[0])
  const leaf = cert(pem(bundle.ta_cert_pem)[0])
  await requireIssued(leaf, ca, now, 5 * 60_000)
  const caHash = await digest("SHA-256", ca.der)
  const leafHash = await digest("SHA-256", leaf.der)
  const proof = bundle.identity_proof
  must(proof?.algorithm === "ecdsa-sha384" && proof.mesh_ca_sha256 === b64url(caHash) && proof.leaf_sha256 === b64url(leafHash), "identity proof names other certificates")
  const transcript = await transcriptHash(utf8("c8s-verify/v1"), utf8(bundle.front_door_mode), caHash, leafHash, ek, ciphertext, sessionId, nonce, unhex(pins.routeDigest))
  must(await verify(leaf.spki, "SHA-384", b64(proof.signature), transcript), "identity proof signature is invalid")

  const td = await verifyTdxQuote(b64(bundle.evidence.quote), { fetch: fetcher, now })
  must(td.reportData === hex(transcript) + "00".repeat(16), "quote does not bind this handshake")
  must(td.mrtd === pins.mrtd && td.rtmr[1] === pins.rtmr1 && td.rtmr[2] === pins.rtmr2, "node image measurements are not the pinned ones")

  const sharedSecret = xwing.decapsulate(ciphertext, keys.secretKey) as Bytes
  const requestSecret = await hkdfKey((await sessionSecrets(sharedSecret, transcript)).requestSecret)
  keys.secretKey.fill(0)
  sharedSecret.fill(0)

  return async function tunnelFetch(path: string, request: TunnelRequest = {}): Promise<Response> {
    const headers = Object.entries(request.headers ?? {}).map(([name, value]) => [name.toLowerCase(), value])
    if (!headers.some(([name]) => name === "host")) headers.unshift(["host", new URL(baseUrl).host])
    const body = typeof request.body === "string" ? utf8(request.body) : request.body
    const plaintext = cborEncode({ method: request.method ?? "GET", path, headers, ...(body?.length ? { body } : {}) })
    const requestId = crypto.getRandomValues(new Uint8Array(16))
    const timestamp = Math.floor(Date.now() / 1000)
    const sealed = await fetcher(endpoint("tunnel"), {
      method: "POST",
      headers: { "x-c8s-session": b64url(sessionId), "content-type": "application/octet-stream" },
      body: await sealRequest(requestSecret, sessionId, plaintext, requestId, timestamp),
    })
    // Anything but a sealed 200 is unauthenticated: it says nothing about whether the request ran.
    must(sealed.status === 200 && sealed.body && sealed.headers.get("content-type")?.startsWith("application/octet-stream"),
      `tunnel: unsealed HTTP ${sealed.status}`)
    return openResponse(requestSecret, sessionId, requestId, timestamp, sealed.body)
  }
}
