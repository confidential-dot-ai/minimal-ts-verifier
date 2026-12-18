// Verify an Intel TDX quote (v4, ECDSA-P256 attestation key) as `c8s verify`
// does, with collateral from Intel PCS and WebCrypto alone. Layouts follow
// Intel's TDX DCAP quote format (v4), PCS API v4 and the QVL's TCB evaluation.

type Bytes = Uint8Array<ArrayBuffer>
type Fetch = typeof fetch
type Hash = "SHA-256" | "SHA-384"

function ensure(ok: unknown, message: string): asserts ok {
  if (!ok) throw new Error(`c8s: ${message}`)
}

const toHex = (bytes: Iterable<number>) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")
const fromBase64 = (text: string): Bytes => Uint8Array.from(atob(text), (char) => char.charCodeAt(0))
const utf8Decode = (bytes: Bytes) => new TextDecoder("utf-8", { fatal: true }).decode(bytes)
const readUint = (bytes: Uint8Array, littleEndian = false) => (littleEndian ? bytes.toReversed() : bytes).reduce((value, byte) => value * 256 + byte, 0)

function fromHex(hex: string): Bytes {
  ensure(/^([0-9a-fA-F]{2})*$/.test(hex), "malformed hex")
  return Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16))
}

// ---- DER and X.509 (RFC 5280), only as far as Intel's certificates and CRLs need ----

type Der = { tag: number; body: Bytes; encoded: Bytes }

/** The DER elements that make up all of `input`. */
function derList(input: Bytes): Der[] {
  const elements: Der[] = []
  for (let at = 0; at < input.length; ) {
    const tag = input[at]
    let length = input[at + 1]
    let header = 2
    if (length & 0x80) {
      // X.690 10.1: a long form only for 128 bytes or more, without leading zeros; 0x80 alone is BER's indefinite length.
      header += length & 0x7f
      const lengthBytes = input.subarray(at + 2, at + header)
      length = readUint(lengthBytes)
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

/** UTCTime (years 1950-2049, RFC 5280 4.1.2.5.1) or GeneralizedTime, in ms. */
function derTime({ tag, body }: Der): number {
  const text = utf8Decode(body)
  const full = tag === 0x17 ? (text < "50" ? "20" : "19") + text : tag === 0x18 ? text : ""
  ensure(/^\d{14}Z$/.test(full), "bad DER time")
  // An impossible date such as month 13 parses to NaN, which fails every validity check.
  return Date.parse(full.replace(/(....)(..)(..)(..)(..)/, "$1-$2-$3T$4:$5:"))
}

const ECDSA_HASHES: Record<string, Hash> = { "2a8648ce3d040302": "SHA-256", "2a8648ce3d040303": "SHA-384" }

/** The hash of an ECDSA AlgorithmIdentifier, which has no parameters. */
function ecdsaHash(algorithm: Der): Hash {
  const [oid, ...parameters] = derList(algorithm.body)
  const hash = parameters.length === 0 ? ECDSA_HASHES[toHex(oid?.body ?? [])] : undefined
  ensure(hash, "signature algorithm is not ECDSA with SHA-256 or SHA-384")
  return hash
}

/** The value of a non-negative DER INTEGER, without leading zero bytes. */
function unsignedInteger({ tag, body }: Der): Bytes {
  ensure(tag === 0x02 && body.length > 0 && body[0] < 0x80, "bad DER INTEGER")
  const start = body.findIndex((byte) => byte !== 0)
  return body.subarray(start < 0 ? body.length : start)
}

/** Verify a P-256 ECDSA signature: `der` as in X.509 and CRLs, `raw` (r || s) as in quotes and Intel's JSON. */
async function verifyP256(spki: Bytes, hash: Hash, signature: Bytes, format: "der" | "raw", data: Bytes): Promise<boolean> {
  let raw = signature
  if (format === "der") {
    const integers = sequence(signature)
    ensure(integers.length === 2, "bad ECDSA signature")
    raw = new Uint8Array(64)
    integers.forEach((integer, i) => {
      const value = unsignedInteger(integer)
      ensure(value.length <= 32, "bad ECDSA signature")
      raw.set(value, 32 * (i + 1) - value.length)
    })
  }
  const key = await crypto.subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"])
  return raw.length === 64 && crypto.subtle.verify({ name: "ECDSA", hash }, key, raw, data)
}

type Certificate = ReturnType<typeof parseCertificate>
type Issuer = Pick<Certificate, "subject" | "spki">

function parseCertificate(der: Bytes) {
  const [tbs, algorithm, signature, ...rest] = sequence(der)
  ensure(tbs?.tag === 0x30 && signature?.tag === 0x03 && signature.body[0] === 0 && rest.length === 0, "malformed certificate")
  const fields = derList(tbs.body)
  // The version is an optional [0]; the extensions are [3].
  const [serial, innerAlgorithm, issuer, validity, subject, spki, ...optional] = fields.slice(fields[0]?.tag === 0xa0 ? 1 : 0)
  ensure(toHex(innerAlgorithm?.encoded ?? []) === toHex(algorithm.encoded) && validity?.tag === 0x30 && spki?.tag === 0x30, "malformed certificate")
  const [notBefore, notAfter] = derList(validity.body).map(derTime)
  const extensions = new Map<string, Bytes>()
  const extensionList = optional.find((field) => field.tag === 0xa3)
  for (const extension of extensionList ? sequence(extensionList.body) : []) {
    const [oid, ...value] = derList(extension.body) // extnID, critical (optional), extnValue
    ensure(!extensions.has(toHex(oid.body)), `certificate repeats extension ${toHex(oid.body)}`)
    extensions.set(toHex(oid.body), value[value.length - 1].body)
  }
  return {
    signed: tbs.encoded,
    hash: ecdsaHash(algorithm),
    signature: signature.body.subarray(1),
    serial: toHex(serial.body),
    issuer: toHex(issuer.encoded),
    subject: toHex(subject.encoded),
    commonName: commonName(subject),
    spki: spki.encoded,
    notBefore,
    notAfter,
    extensions,
  }
}

function commonName(name: Der): string | undefined {
  for (const attribute of derList(name.body).flatMap((set) => derList(set.body))) {
    const [type, value] = derList(attribute.body)
    if (toHex(type.body) === "550403") return utf8Decode(value.body)
  }
}

// ---- Intel PCS collateral ----

const PCS = "https://api.trustedservices.intel.com"
const ROOT_CRL = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"
const P256_SPKI_PREFIX = fromHex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
// Intel SGX Root CA (CN=Intel SGX Root CA, O=Intel Corporation, L=Santa Clara, ST=CA, C=US): P-256 key and DER subject.
const ROOT_KEY = "C6nEwMDIYZOj/iPWsCzaEKi71OiOSLRFhWGjbnBVJfVnkY4u3IjkDYYL0MxO4mqsyYjlBalTVYxFP2sJBK5zlA=="
const ROOT_SUBJECT =
  "MGgxGjAYBgNVBAMMEUludGVsIFNHWCBSb290IENBMRowGAYDVQQKDBFJbnRlbCBDb3Jwb3JhdGlvbjEUMBIGA1UEBwwLU2FudGEgQ2xhcmExCzAJBgNVBAgMAkNBMQswCQYDVQQGEwJVUw=="
const INTEL_SGX_ROOT_CA: Issuer = { spki: Uint8Array.from([...P256_SPKI_PREFIX, ...fromBase64(ROOT_KEY)]), subject: toHex(fromBase64(ROOT_SUBJECT)) }

/** A chain Intel serves, leaf first, verified up to the pinned root. */
async function intelChain(pem: string, now: number): Promise<Certificate[]> {
  const chain = [...pem.matchAll(/-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----/g)]
    .map((match) => parseCertificate(fromBase64(match[1].replace(/\s/g, ""))))
    .filter((cert) => cert.subject !== INTEL_SGX_ROOT_CA.subject || toHex(cert.spki) !== toHex(INTEL_SGX_ROOT_CA.spki))
  ensure(chain.length >= 1, "no Intel certificate chain")
  for (const [i, cert] of chain.entries()) {
    const issuer = chain[i + 1] ?? INTEL_SGX_ROOT_CA
    ensure(cert.issuer === issuer.subject, "certificate issuer does not match")
    ensure(await verifyP256(issuer.spki, cert.hash, cert.signature, "der", cert.signed), "certificate signature is invalid")
    ensure(cert.notBefore <= now && now <= cert.notAfter, "certificate is not valid now")
  }
  return chain
}

/** The serial numbers a current CRL of `issuer` revokes (RFC 5280 5.1). */
async function revokedSerials(fetcher: Fetch, url: string, issuer: Issuer, now: number): Promise<Set<string>> {
  const response = await fetcher(url)
  ensure(response.ok, `collateral ${url}: HTTP ${response.status}`)
  const [tbs, algorithm, signature, ...rest] = sequence(await response.bytes())
  ensure(tbs?.tag === 0x30 && signature?.tag === 0x03 && signature.body[0] === 0 && rest.length === 0, "malformed CRL")
  ensure(await verifyP256(issuer.spki, ecdsaHash(algorithm), signature.body.subarray(1), "der", tbs.encoded), "CRL signature is invalid")
  // TBSCertList: version (optional), signature, issuer, thisUpdate, nextUpdate, revokedCertificates (optional), [0] extensions.
  const fields = derList(tbs.body)
  const [innerAlgorithm, name, ...afterIssuer] = fields.slice(fields[0]?.tag === 0x02 ? 1 : 0)
  ensure(toHex(innerAlgorithm?.encoded ?? []) === toHex(algorithm.encoded), "CRL signature algorithms differ")
  ensure(toHex(name?.encoded ?? []) === issuer.subject, "CRL issuer does not match")
  const [thisUpdate, nextUpdate] = afterIssuer.filter((field) => field.tag === 0x17 || field.tag === 0x18).map(derTime)
  ensure(thisUpdate <= now && now <= nextUpdate, "CRL is not current")
  const revoked = afterIssuer.find((field) => field.tag === 0x30)
  return new Set(revoked ? derList(revoked.body).map((entry) => toHex(derList(entry.body)[0].body)) : [])
}

// The parts of Intel's signed TCB info (v3) and QE identity (v2) that are read here.
type TcbLevel<Tcb> = { tcb: Tcb; tcbStatus: string }
type IsvSvnLevels = TcbLevel<{ isvsvn: number }>[]
type PlatformLevels = TcbLevel<{ sgxtcbcomponents: { svn: number }[]; tdxtcbcomponents: { svn: number }[]; pcesvn: number }>[]
type IntelDocument = { id: string; version: number; issueDate: string; nextUpdate: string }
type TdxModule = { mrsigner: string; attributes: string; attributesMask: string }
type TdxModuleIdentity = TdxModule & { id: string; tcbLevels: IsvSvnLevels }
type TcbInfo = IntelDocument & { fmspc: string; pceId: string; tdxModule: TdxModule; tdxModuleIdentities?: TdxModuleIdentity[]; tcbLevels: PlatformLevels }
type QeIdentity = IntelDocument & TdxModule & { miscselect: string; miscselectMask: string; isvprodid: number; tcbLevels: IsvSvnLevels }

// ---- The quote ----

/** A verified TD's measurements and report data, lowercase hex. */
export interface TdReport {
  mrtd: string
  rtmr: string[]
  reportData: string
  mrConfigId: string
}

// Intel SGX PCK certificate extension (SGX PCK Certificate and CRL Profile).
const OID_SGX = "2a864886f84d010d01"

/** The FMSPC, PCE ID and TCB the PCK certificate states for the platform. */
function pckPlatform(pck: Certificate) {
  const fieldsByOid = (body: Bytes) => new Map(sequence(body).map((entry) => [toHex(derList(entry.body)[0].body), derList(entry.body)[1]] as const))
  const sgx = fieldsByOid(pck.extensions.get(OID_SGX) ?? new Uint8Array([0x30, 0]))
  const tcb = fieldsByOid(sgx.get(`${OID_SGX}02`)?.encoded ?? new Uint8Array([0x30, 0]))
  // TCB components 1-16 are the CPU SVN, 17 is the PCE SVN.
  const svns = Array.from({ length: 17 }, (_, i) => {
    const svn = tcb.get(`${OID_SGX}02${toHex([i + 1])}`)
    ensure(svn, "PCK certificate lacks a TCB component")
    return readUint(unsignedInteger(svn))
  })
  return { fmspc: toHex(sgx.get(`${OID_SGX}04`)?.body ?? []), pceId: toHex(sgx.get(`${OID_SGX}03`)?.body ?? []), cpuSvn: svns.slice(0, 16), pceSvn: svns[16] }
}

/**
 * Verify a TDX v4 quote as `c8s verify` does: signatures up to the Intel SGX root, the QE identity, PCK and root CRLs,
 * a non-debug TD and an UpToDate TCB, with collateral from Intel PCS through `options.fetch`. Pins no measurement itself.
 */
export async function verifyTdxQuote(quote: Bytes, options: { fetch?: Fetch; now?: number } = {}): Promise<TdReport> {
  const { fetch: fetcher = fetch, now = Date.now() } = options
  const reader = (bytes: Bytes) => {
    let at = 0
    const take = (length: number) => {
      ensure(at + length <= bytes.length, "truncated quote")
      at += length
      return bytes.subarray(at - length, at)
    }
    return { take, uint: (size: 2 | 4) => readUint(take(size), true), rest: () => take(bytes.length - at) }
  }

  // Header (48 bytes): version 4, attestation key type 2 (ECDSA-P256), TEE type 0x81 (TDX).
  const outer = reader(quote)
  const header = reader(outer.take(48))
  ensure(header.uint(2) === 4 && header.uint(2) === 2 && header.uint(4) === 0x81, "not an ECDSA-P256 TDX v4 quote")
  const tdReport = outer.take(584)
  const signatureData = reader(outer.take(outer.uint(4)))
  // Quotes come zero-padded after the signature data; anything else there is refused.
  ensure(
    outer.rest().every((byte) => byte === 0),
    "bytes after the quote signature data",
  )
  const signature = signatureData.take(64)
  const attestationKey = signatureData.take(64)
  ensure(signatureData.uint(2) === 6, "quote lacks QE report certification data")
  const qeData = reader(signatureData.take(signatureData.uint(4)))
  ensure(signatureData.rest().length === 0, "bytes after the QE report certification data")
  const qeReport = qeData.take(384)
  const qeSignature = qeData.take(64)
  const qeAuthData = qeData.take(qeData.uint(2))
  ensure(qeData.uint(2) === 5, "quote lacks a PCK certificate chain")
  const pckChain = utf8Decode(qeData.take(qeData.uint(4))).replace(/\0+$/, "")
  ensure(qeData.rest().length === 0, "bytes after the PCK certificate chain")

  const [pck, pckIssuer] = await intelChain(pckChain, now)
  ensure(pckIssuer, "quote lacks the PCK issuer certificate")
  // The PCK key signs the QE report; the QE report data binds the attestation key: SHA-256(key || auth data) || 32 zero bytes.
  ensure(await verifyP256(pck.spki, "SHA-256", qeSignature, "raw", qeReport), "QE report signature is invalid")
  const binding = new Uint8Array(await crypto.subtle.digest("SHA-256", Uint8Array.from([...attestationKey, ...qeAuthData])))
  ensure(toHex(qeReport.subarray(320)) === toHex(binding) + "00".repeat(32), "QE report does not bind the attestation key")
  const attestationSpki = Uint8Array.from([...P256_SPKI_PREFIX, ...attestationKey])
  ensure(await verifyP256(attestationSpki, "SHA-256", signature, "raw", quote.subarray(0, 48 + 584)), "quote signature is invalid")
  // TD_ATTRIBUTES (TD report bytes 120-127), bit 0: DEBUG.
  ensure((tdReport[120] & 1) === 0, "TD runs with the debug attribute")

  const rootRevoked = await revokedSerials(fetcher, ROOT_CRL, INTEL_SGX_ROOT_CA, now)
  ensure(!rootRevoked.has(pckIssuer.serial), "PCK issuer certificate is revoked")
  const ca = { "Intel SGX PCK Platform CA": "platform", "Intel SGX PCK Processor CA": "processor" }[pckIssuer.commonName ?? ""]
  ensure(ca, "PCK certificate issuer is not an Intel PCK CA")
  const pckRevoked = await revokedSerials(fetcher, `${PCS}/sgx/certification/v4/pckcrl?ca=${ca}&encoding=der`, pckIssuer, now)
  ensure(!pckRevoked.has(pck.serial), "PCK certificate is revoked")

  const platform = pckPlatform(pck)
  // The Intel-signed member `name` of a PCS answer `{"<name>":<body>,"signature":"<hex>"}`. Intel signs the body's
  // exact bytes, so the body is sliced out by position: the bytes verified are the bytes parsed.
  const signedCollateral = async <T extends IntelDocument>(path: string, chainHeader: string, name: string): Promise<T> => {
    const url = `${PCS}/tdx/certification/v4/${path}`
    const response = await fetcher(url)
    ensure(response.ok, `collateral ${url}: HTTP ${response.status}`)
    const [signer] = await intelChain(decodeURIComponent(response.headers.get(chainHeader) ?? ""), now)
    ensure(signer.commonName === "Intel SGX TCB Signing", "collateral signer is not the TCB signing certificate")
    ensure(!rootRevoked.has(signer.serial), "TCB signing certificate is revoked")
    const text = (await response.text()).trimEnd()
    const document = JSON.parse(text)
    const prefix = `{"${name}":`
    const suffix = `,"signature":"${document?.signature}"}`
    ensure(Object.keys(document ?? {}).join() === `${name},signature` && text.startsWith(prefix) && text.endsWith(suffix), `collateral is not a signed ${name}`)
    const body = text.slice(prefix.length, -suffix.length)
    ensure(await verifyP256(signer.spki, "SHA-256", fromHex(document.signature), "raw", new TextEncoder().encode(body)), `${name} signature is invalid`)
    const signed: T = JSON.parse(body)
    ensure(Date.parse(signed.issueDate) <= now && now <= Date.parse(signed.nextUpdate), `${name} is not current`)
    return signed
  }
  const tcb = await signedCollateral<TcbInfo>(`tcb?fmspc=${platform.fmspc}`, "TCB-Info-Issuer-Chain", "tcbInfo")
  const qeIdentity = await signedCollateral<QeIdentity>("qe/identity", "SGX-Enclave-Identity-Issuer-Chain", "enclaveIdentity")
  const masked = (value: Bytes, mask: string) => {
    const maskBytes = fromHex(mask)
    ensure(maskBytes.length === value.length, "collateral mask has the wrong length")
    return toHex(value.map((byte, i) => byte & maskBytes[i]))
  }
  const lower = (value: unknown) => String(value).toLowerCase()
  // Intel lists TCB levels from highest to lowest; the first one the platform meets gives its status.
  const requireUpToDate = <Tcb>(what: string, levels: TcbLevel<Tcb>[] | undefined, meets: (tcb: Tcb) => boolean) => {
    const found = levels?.find((level) => meets(level.tcb))?.tcbStatus
    ensure(found === "UpToDate", `${what} TCB status is ${found ?? "unknown"}, not UpToDate`)
  }

  // QE report: MISCSELECT 16-19, ATTRIBUTES 48-63, MRSIGNER 128-159, ISVPRODID 256, ISVSVN 258.
  ensure(qeIdentity.id === "TD_QE" && qeIdentity.version === 2, "unexpected QE identity")
  ensure(masked(qeReport.subarray(16, 20), qeIdentity.miscselectMask) === lower(qeIdentity.miscselect), "QE MISCSELECT is not Intel's")
  ensure(masked(qeReport.subarray(48, 64), qeIdentity.attributesMask) === lower(qeIdentity.attributes), "QE attributes are not Intel's")
  ensure(toHex(qeReport.subarray(128, 160)) === lower(qeIdentity.mrsigner), "QE MRSIGNER is not Intel's")
  ensure(readUint(qeReport.subarray(256, 258), true) === qeIdentity.isvprodid, "QE ISVPRODID is not the TD QE's")

  // TEE_TCB_SVN (TD report bytes 0-15): byte 1 is the TDX module's major version. From
  // version 1 on, the module is judged by its tdxModuleIdentities entry and bytes 0-1
  // are left out of the platform levels (Intel QVL).
  const teeTcbSvn = tdReport.subarray(0, 16)
  const moduleIdentity = teeTcbSvn[1] ? tcb.tdxModuleIdentities?.find((m) => lower(m.id) === `tdx_${toHex([teeTcbSvn[1]])}`) : undefined
  const tdxModule = teeTcbSvn[1] ? moduleIdentity : tcb.tdxModule
  ensure(tcb.id === "TDX" && tcb.version === 3, "unexpected TCB info")
  ensure(lower(tcb.fmspc) === platform.fmspc && lower(tcb.pceId) === platform.pceId, "TCB info is for another platform")
  ensure(tdxModule, "TDX module TCB status is unknown, not UpToDate")
  // MRSIGNERSEAM is TD report bytes 64-111, SEAMATTRIBUTES 112-119.
  ensure(toHex(tdReport.subarray(64, 112)) === lower(tdxModule.mrsigner), "TDX module MRSIGNER is not Intel's")
  ensure(masked(tdReport.subarray(112, 120), tdxModule.attributesMask) === lower(tdxModule.attributes), "TDX module attributes are not Intel's")

  const meets = (level: { svn: number }[], actual: ArrayLike<number>, from = 0) => level.length === 16 && level.every((c, i) => i < from || actual[i] >= c.svn)
  const tdxFrom = moduleIdentity ? 2 : 0
  requireUpToDate(
    "platform",
    tcb.tcbLevels,
    (t) => meets(t.sgxtcbcomponents, platform.cpuSvn) && platform.pceSvn >= t.pcesvn && meets(t.tdxtcbcomponents, teeTcbSvn, tdxFrom),
  )
  const qeSvn = readUint(qeReport.subarray(258, 260), true)
  requireUpToDate("QE", qeIdentity.tcbLevels, (t) => qeSvn >= t.isvsvn)
  if (moduleIdentity) requireUpToDate("TDX module", moduleIdentity.tcbLevels, (t) => teeTcbSvn[0] >= t.isvsvn)

  // TD report: MRTD 136, MRCONFIGID 184, RTMR0-3 328-519, REPORTDATA 520-583.
  const field = (start: number, length = 48) => toHex(tdReport.subarray(start, start + length))
  return { mrtd: field(136), mrConfigId: field(184), rtmr: [0, 1, 2, 3].map((i) => field(328 + 48 * i)), reportData: field(520, 64) }
}
