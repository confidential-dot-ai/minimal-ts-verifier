// Runs test/worker/harness.ts in workerd, the Cloudflare Workers runtime, and
// requires every check to pass. Set LIVE_PCS=1 to include the Intel PCS check.

import assert from "node:assert/strict"
import { execFileSync, spawn } from "node:child_process"
import { mkdtempSync, readFileSync } from "node:fs"
import { createServer } from "node:http"
import type { AddressInfo } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { setTimeout as sleep } from "node:timers/promises"

const data = (name: string) => readFileSync(new URL(`./data/${name}`, import.meta.url))
const json = (name: string) => JSON.parse(data(name).toString())
const WORKER_PORT = 8799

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

test("attestation.ts in the Workers runtime", async (t) => {
  const tunnel = json("tunnel_v2_vectors.json")
  // An origin for the Worker's own fetch(): echoes a body, and streams a sealed response in pieces.
  const origin = createServer(async (request, response) => {
    if (request.url === "/echo") {
      const chunks: Buffer[] = []
      for await (const chunk of request) chunks.push(chunk)
      response.end(Buffer.concat(chunks).toString("hex"))
      return
    }
    const sealed = Buffer.from(tunnel.response_body_hex, "hex")
    response.writeHead(200, { "content-type": "application/octet-stream" })
    for (let i = 0; i < sealed.length; i += 11) {
      response.write(sealed.subarray(i, i + 11))
      await sleep(2)
    }
    response.end()
  })
  await new Promise<void>((listening) => origin.listen(0, "127.0.0.1", listening))
  const wrangler = spawn(
    "npx",
    ["wrangler", "dev", "--config", "test/worker/wrangler.jsonc", "--port", String(WORKER_PORT), "--ip", "127.0.0.1", "--show-interactive-dev-session=false"],
    { stdio: "ignore", detached: true, env: { ...process.env, WRANGLER_SEND_METRICS: "false", CI: "1" } },
  )
  t.after(() => {
    origin.close()
    process.kill(-wrangler.pid!, "SIGTERM")
  })

  const input = {
    handshake: json("attest_pq_handshake_vectors.json"),
    tunnel,
    routerKey: json("router_key_vectors.json"),
    quote: data("quote.bin").toString("base64"),
    mrtd: "9309eaae9c151e766de0f97b1d1aaeb76b8c8c366080803943fb566521c8f0cf00a142d8b7b0683ed1d42c5a27198ba1",
    pcs: json("pcs.json"),
    outOfDate: { quote: json("tdx-evidence.json").evidence.quote, pcs: json("tdx-pcs-collateral.json") },
    mesh: mintMesh(),
    origin: `http://127.0.0.1:${(origin.address() as AddressInfo).port}`,
  }
  let response: Response | undefined
  for (let attempt = 0; attempt < 120 && !response; attempt++) {
    response = await fetch(`http://127.0.0.1:${WORKER_PORT}/`, { method: "POST", body: JSON.stringify(input) }).catch(() => undefined)
    if (!response) await sleep(500)
  }
  assert.ok(response, "wrangler dev did not start")
  assert.equal(response.status, 200, await response.clone().text())
  const results = (await response.json()) as Record<string, string>
  assert.ok(Object.keys(results).length >= 15)
  const live = /Intel PCS|attest\(\) runs/
  for (const [name, result] of Object.entries(results)) {
    await t.test(name, { skip: live.test(name) && !process.env.LIVE_PCS && "set LIVE_PCS=1" }, () => assert.equal(result, "ok"))
  }
})
