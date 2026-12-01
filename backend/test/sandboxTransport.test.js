"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const https = require("node:https");
const http = require("node:http");
const { execFileSync } = require("node:child_process");
const { X509Certificate } = require("node:crypto");
const { detonate, getJobReceipt, getReadiness } = require("../src/stages/sandboxClient");

// Fresh synthetic PKI only. No committed private key, real service, or sample.
const directory = fs.mkdtempSync(path.join(os.tmpdir(), "cfd-tls-test-"));
const openssl = process.env.OPENSSL_BIN || (process.platform === "win32" ? "C:\\Program Files\\Git\\usr\\bin\\openssl.exe" : "openssl");
function run(...args) { execFileSync(openssl, args, { cwd: directory, stdio: "pipe", windowsHide: true, timeout: 20000 }); }
function file(name) { return path.join(directory, name); }
function pem(name) { return fs.readFileSync(file(name)); }
run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=CFD synthetic test CA", "-keyout", "ca.key", "-out", "ca.crt");
run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=CFD unrelated synthetic CA", "-keyout", "other-ca.key", "-out", "other-ca.crt");
function certificate(name, subject, usage, san) {
  run("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + subject, "-keyout", name + ".key", "-out", name + ".csr");
  fs.writeFileSync(file(name + ".ext"), `basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=${usage}\n${san ? "subjectAltName=DNS:" + san + "\n" : ""}`);
  run("x509", "-req", "-in", name + ".csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2", "-extfile", name + ".ext", "-out", name + ".crt");
}
certificate("server", "cfd-lab.internal", "serverAuth", "cfd-lab.internal");
certificate("wrong-server", "unrelated.internal", "serverAuth", "unrelated.internal");
certificate("app", "cfd-app", "clientAuth");
certificate("other-client", "unrelated-client", "clientAuth");
certificate("same-subject", "cfd-app", "clientAuth");
const approvedSerial = new X509Certificate(pem("app.crt")).serialNumber;
fs.writeFileSync(file("sample.bin"), "inert synthetic test input");
const token = "synthetic-test-token-not-a-real-secret-4398";
const jobId = "11111111-1111-4111-8111-111111111111";
const sha256 = "ab".repeat(32);
const acceptanceSha256 = "cd".repeat(32);
const tlsFiles = { caFile: file("ca.crt"), certFile: file("app.crt"), keyFile: file("app.key"), serverName: "cfd-lab.internal" };
const options = { token, jobId, sha256, requireReady: true, tls: tlsFiles, acceptanceSha256, capacity: 1 };
function readyState(patch = {}) {
  return { status: "ready", ready: true, execution_enabled: true, capacity: 1,
    acceptance: { sha256: acceptanceSha256, accepted_at: new Date(Date.now() - 60000).toISOString(),
      expires_at: new Date(Date.now() + 3600000).toISOString() }, ...patch };
}

test.after(() => {
  assert.equal(path.dirname(directory), os.tmpdir());
  assert.ok(path.basename(directory).startsWith("cfd-tls-test-"));
  fs.rmSync(directory, { recursive: true, force: true });
});

async function serverFor(t, { serverName = "server", readiness, handle } = {}) {
  const seen = [];
  const server = https.createServer({ key: pem(serverName + ".key"), cert: pem(serverName + ".crt"),
    ca: pem("ca.crt"), requestCert: true, rejectUnauthorized: true, minVersion: "TLSv1.3" }, async (request, response) => {
    seen.push(request.url);
    const peer = request.socket.getPeerCertificate();
    if (peer.subject.CN !== "cfd-app" || peer.serialNumber !== approvedSerial || request.headers.authorization !== `Bearer ${token}`) {
      response.writeHead(403).end(); return;
    }
    if (handle && await handle(request, response)) return;
    let body = "";
    for await (const chunk of request) body += chunk;
    response.setHeader("Content-Type", "application/json");
    if (request.url === "/health") response.end(JSON.stringify(readiness || readyState()));
    else if (request.url === "/detonate") {
      assert.equal(request.headers["x-cfd-acceptance-sha256"], acceptanceSha256);
      assert.match(body, new RegExp(jobId));
      assert.match(body, new RegExp(sha256));
      response.end(JSON.stringify({ job_id: jobId, sha256, cleanup: { status: "complete" } }));
    } else if (request.url === `/jobs/${jobId}`) response.end(JSON.stringify({ job_id: jobId, sha256, cleanup: { status: "complete" } }));
    else response.writeHead(404).end();
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise(resolve => { server.closeAllConnections(); server.close(resolve); }));
  return { url: `https://127.0.0.1:${server.address().port}`, seen };
}

test("real mTLS authenticates readiness, multipart execution and cleanup receipts", async t => {
  const { url, seen } = await serverFor(t);
  const result = await detonate(url + "/detonate", file("sample.bin"), options);
  assert.equal(result.job_id, jobId);
  // Reconciliation does not require an unexpired execution acceptance pin.
  const proof = await getJobReceipt(url, jobId, { token, tls: tlsFiles });
  assert.equal(proof.cleanup.status, "complete");
  assert.deepEqual(seen, ["/health", "/detonate", `/jobs/${jobId}`]);
});

test("operator readiness is authenticated, bounded and cannot upload or expose upstream fields", async t => {
  const { url, seen } = await serverFor(t, { readiness: readyState({ queue: { paused: false, active: 0 }, private_detail: "must-not-return" }) });
  const result = await getReadiness(url, options);
  assert.equal(result.ready, true);
  assert.deepEqual(result.queue, { paused: false, active: 0 });
  assert.equal(result.private_detail, undefined);
  assert.equal(result.acceptance.sha256, acceptanceSha256);
  assert.deepEqual(seen, ["/health"]);
});

test("operator readiness rejects wrong, missing or expired acceptance without dispatch", async t => {
  for (const acceptance of [undefined, { ...readyState().acceptance, sha256: "ef".repeat(32) },
    { ...readyState().acceptance, expires_at: new Date(Date.now() - 1000).toISOString() }]) {
    const { url, seen } = await serverFor(t, { readiness: readyState({ acceptance }) });
    await assert.rejects(getReadiness(url, options), { code: "SANDBOX_NOT_READY" });
    assert.deepEqual(seen, ["/health"]);
  }
});

test("wrong server certificate fails before any HTTP request or execution", async t => {
  const { url, seen } = await serverFor(t, { serverName: "wrong-server" });
  await assert.rejects(detonate(url + "/detonate", file("sample.bin"), options), { code: "SANDBOX_NOT_READY", beforeDispatch: true });
  assert.deepEqual(seen, []);
});

test("untrusted CA and missing client key never fall back to ordinary HTTPS", async t => {
  const { url, seen } = await serverFor(t);
  await assert.rejects(detonate(url + "/detonate", file("sample.bin"), { ...options,
    tls: { ...tlsFiles, caFile: file("other-ca.crt") } }), { code: "SANDBOX_NOT_READY", beforeDispatch: true });
  await assert.rejects(detonate(url + "/detonate", file("sample.bin"), { ...options,
    tls: { ...tlsFiles, keyFile: file("absent.key") } }), { code: "SANDBOX_TLS_CONFIG_INVALID", beforeDispatch: true });
  assert.deepEqual(seen, []);
});

test("another valid CA-signed client identity cannot dispatch a job", async t => {
  const { url, seen } = await serverFor(t);
  await assert.rejects(detonate(url + "/detonate", file("sample.bin"), { ...options,
    tls: { ...tlsFiles, certFile: file("other-client.crt"), keyFile: file("other-client.key") } }), { code: "SANDBOX_NOT_READY", beforeDispatch: true });
  assert.deepEqual(seen, ["/health"]);
});

test("same subject with an unapproved serial and wrong bearer token are refused", async t => {
  const { url, seen } = await serverFor(t);
  await assert.rejects(detonate(url + "/detonate", file("sample.bin"), { ...options,
    tls: { ...tlsFiles, certFile: file("same-subject.crt"), keyFile: file("same-subject.key") } }), { code: "SANDBOX_NOT_READY", beforeDispatch: true });
  await assert.rejects(detonate(url + "/detonate", file("sample.bin"), { ...options,
    token: "wrong-but-valid-length-synthetic-token-4398" }), { code: "SANDBOX_NOT_READY", beforeDispatch: true });
  await assert.rejects(detonate(url + "/detonate", file("sample.bin"), { ...options,
    token: "" }), { code: "SANDBOX_AUTH_REQUIRED", beforeDispatch: true });
  assert.deepEqual(seen, ["/health", "/health"]);
});

test("plaintext URLs and redirects never receive a fallback upload or token", async t => {
  let leaked = 0;
  const plain = http.createServer((request, response) => { leaked++; response.end("{}"); });
  await new Promise(resolve => plain.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise(resolve => plain.close(resolve)));
  const target = `http://127.0.0.1:${plain.address().port}/detonate`;
  await assert.rejects(detonate(target, file("sample.bin"), options), { code: "SANDBOX_TLS_REQUIRED", beforeDispatch: true });
  const { url } = await serverFor(t, { handle: async (request, response) => {
    response.writeHead(307, { Location: target }).end(); return true;
  } });
  await assert.rejects(detonate(url + "/detonate", file("sample.bin"), options), { code: "SANDBOX_NOT_READY", beforeDispatch: true });
  assert.equal(leaked, 0);
});

test("legacy or incomplete readiness cannot be treated as execution acceptance", async t => {
  const { url, seen } = await serverFor(t, { readiness: { status: "ready" } });
  await assert.rejects(detonate(url + "/detonate", file("sample.bin"), options), { code: "SANDBOX_NOT_READY", beforeDispatch: true });
  assert.deepEqual(seen, ["/health"]);
});

test("wrong, missing, expired or out-of-window acceptance never receives an upload", async t => {
  const valid = readyState(), now = Date.now();
  const cases = [
    { ...valid, acceptance: undefined },
    { ...valid, acceptance: { ...valid.acceptance, sha256: "ef".repeat(32) } },
    { ...valid, acceptance: { ...valid.acceptance, accepted_at: "invalid" } },
    { ...valid, acceptance: { ...valid.acceptance, expires_at: new Date(now - 1000).toISOString() } },
    { ...valid, acceptance: { ...valid.acceptance, accepted_at: new Date(now + 60000).toISOString() } },
    { ...valid, acceptance: { ...valid.acceptance, expires_at: new Date(now + 86400000).toISOString() } },
    ...[0, 2, 6, 1.5, "1", null].map(capacity => ({ ...valid, capacity })),
  ];
  for (const readiness of cases) {
    const { url, seen } = await serverFor(t, { readiness });
    await assert.rejects(detonate(url + "/detonate", file("sample.bin"), options),
      { code: "SANDBOX_NOT_READY", beforeDispatch: true });
    assert.deepEqual(seen, ["/health"]);
  }
});

test("missing operator pin or invalid configured capacity fails before connecting", async t => {
  const { url, seen } = await serverFor(t);
  for (const patch of [{ acceptanceSha256: "" }, { acceptanceSha256: "not-a-digest" },
    ...[null, 0, 6, 1.5, Infinity, "1"].map(capacity => ({ capacity }))]) {
    await assert.rejects(detonate(url + "/detonate", file("sample.bin"), { ...options, ...patch }),
      { code: "SANDBOX_ACCEPTANCE_CONFIG_INVALID", beforeDispatch: true });
  }
  assert.deepEqual(seen, []);
});

test("only exact authenticated acceptance-rotation rejection proves no dispatch", async t => {
  for (const [status, detail, expectedCode, beforeDispatch] of [
    [409, { detail: { code: "SANDBOX_ACCEPTANCE_CHANGED" } }, "SANDBOX_ACCEPTANCE_CHANGED", true],
    [503, { detail: { code: "SANDBOX_ACCEPTANCE_CHANGED" } }, "BAD_STATUS", undefined],
    [409, { detail: { code: "UNRECOGNIZED_ERROR" } }, "BAD_STATUS", undefined],
    [409, { detail: { code: "SANDBOX_ACCEPTANCE_CHANGED" }, padding: "x".repeat(2000) }, "BAD_STATUS", undefined],
  ]) {
    const { url, seen } = await serverFor(t, { handle: async (request, response) => {
      if (request.url !== "/detonate") return false;
      // Deliver a complete intentional HTTP error after discarding this inert
      // fixture body, so unrelated early-close transport races do not replace
      // the protocol shape under test. Controller tests cover pre-upload gating.
      await new Promise(resolve => { request.on("end", resolve); request.resume(); });
      response.writeHead(status, { "Content-Type": "application/json" }).end(JSON.stringify(detail)); return true;
    } });
    await assert.rejects(detonate(url + "/detonate", file("sample.bin"), options), error => {
      assert.equal(error.code, expectedCode, `HTTP ${status}, detail ${detail.detail.code}, bytes ${JSON.stringify(detail).length}`);
      assert.equal(error.beforeDispatch, beforeDispatch); return true;
    });
    assert.deepEqual(seen, ["/health", "/detonate"]);
  }
});

test("production execution cannot turn off the acceptance check through an option", async t => {
  const previous = process.env.NODE_ENV;
  const { url, seen } = await serverFor(t, { readiness: readyState({ acceptance: undefined }) });
  try {
    process.env.NODE_ENV = "production";
    await assert.rejects(detonate(url + "/detonate", file("sample.bin"), { ...options, requireReady: false }),
      { code: "SANDBOX_NOT_READY", beforeDispatch: true });
    assert.deepEqual(seen, ["/health"]);
  } finally {
    if (previous === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = previous;
  }
});

test("enabled deployment preflight requires valid mTLS, pinned evidence and bounded capacity", () => {
  const { validate } = require("../../deploy/preflight");
  const env = { NODE_ENV: "production", PUBLIC_ORIGIN: "https://app.coinflipdefense.com", COOKIE_SECURE: "true",
    ALLOW_REGISTRATION: "false", TRUSTED_PROXIES: "172.29.60.2/32", CORS_ORIGINS: "", DATABASE_PATH: "/data/db/group.db",
    UPLOAD_DIR: "/data/uploads", STATIC_ANALYZER_SOCKET: "/run/cfd-parser/analyzer.sock", JOB_CONCURRENCY: "1",
    QUEUE_NAMESPACE: "b".repeat(32), DEPLOYED_SHA: "a".repeat(40), GOOGLE_CLIENT_ID: "synthetic", GOOGLE_CLIENT_SECRET: "synthetic",
    SANDBOX_ENABLED: "true", SANDBOX_URL: "https://10.77.20.10:8892", SANDBOX_TOKEN: token,
    SANDBOX_ACCEPTANCE_SHA256: acceptanceSha256, SANDBOX_CAPACITY: "1", SANDBOX_TLS_SERVER_NAME: tlsFiles.serverName,
    SANDBOX_TLS_CA_FILE: tlsFiles.caFile, SANDBOX_TLS_CERT_FILE: tlsFiles.certFile, SANDBOX_TLS_KEY_FILE: tlsFiles.keyFile };
  assert.deepEqual(validate(env), []);
  for (const patch of [{ SANDBOX_ACCEPTANCE_SHA256: "" }, { SANDBOX_CAPACITY: "6" }, { SANDBOX_CAPACITY: "1junk" },
    { JOB_CONCURRENCY: "2" }, { SANDBOX_URL: "http://10.77.20.10:8892" }, { SANDBOX_URL: "https://other.invalid:8892" },
    { SANDBOX_TOKEN: "" }, { SANDBOX_TLS_SERVER_NAME: "other.invalid" }, { SANDBOX_TLS_KEY_FILE: file("absent.key") },
    { SANDBOX_TLS_KEY_FILE: file("server.key") }, { SANDBOX_TLS_CA_FILE: file("sample.bin") }]) {
    const errors = validate({ ...env, ...patch });
    assert.ok(errors.length, "Preflight accepted invalid fields: " + Object.keys(patch).join(","));
    assert.ok(!errors.join(" ").includes(token));
  }
});

test("oversized readiness and ambiguous execution timeout retain fail-closed semantics", async t => {
  const oversized = await serverFor(t, { handle: async (request, response) => {
    response.end(JSON.stringify({ status: "ready", padding: "x".repeat(20000) })); return true;
  } });
  await assert.rejects(detonate(oversized.url + "/detonate", file("sample.bin"), options), { code: "SANDBOX_NOT_READY", beforeDispatch: true });
  const stalled = await serverFor(t, { handle: async (request) => request.url === "/detonate" });
  await assert.rejects(detonate(stalled.url + "/detonate", file("sample.bin"), { ...options, timeoutMs: 100 }), error => {
    assert.equal(error.code, "TIMEOUT");
    assert.notEqual(error.beforeDispatch, true); // pipeline must quarantine
    return true;
  });
});
