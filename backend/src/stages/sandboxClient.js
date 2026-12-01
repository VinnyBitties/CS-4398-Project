"use strict";

// Private disposable-controller client. Production requires mutual TLS and an
// application bearer token. Never retry over plaintext or follow redirects.
// The controller owns durable global capacity; this serializer is local only.
const fs = require("node:fs");
const path = require("node:path");
const http = require("node:http");
const https = require("node:https");
const tls = require("node:tls");
const { randomBytes, X509Certificate, createPrivateKey } = require("node:crypto");
const { Readable } = require("node:stream");
const { StageHttpError } = require("./httpStage");
const { requireAcceptanceSettings, acceptedReadiness } = require("./sandboxReadiness");
const { readOperationalLease, matchControllerReadiness, waitError } = require("./readinessLease");

let tail = Promise.resolve();
function serialize(fn) {
  const run = tail.then(fn, fn);
  tail = run.catch(() => {});
  return run;
}

function configuration(url, options) {
  const secure = options.requireMtls === true || options.requireReady === true || process.env.NODE_ENV === "production";
  let target;
  try { target = new URL(url); } catch (_) { throw new StageHttpError("Invalid sandbox endpoint", "BAD_URL"); }
  if (!["http:", "https:"].includes(target.protocol) || target.username || target.password || target.search || target.hash) {
    throw new StageHttpError("Invalid sandbox endpoint", "BAD_URL");
  }
  const connection = {};
  if (secure) {
    if (target.protocol !== "https:") throw new StageHttpError("Sandbox mutual TLS is required", "SANDBOX_TLS_REQUIRED");
    if (!/^[!-~]{32,256}$/.test(options.token || "")) throw new StageHttpError("Private sandbox authentication is required", "SANDBOX_AUTH_REQUIRED");
    const settings = options.tls || {
      caFile: process.env.SANDBOX_TLS_CA_FILE,
      certFile: process.env.SANDBOX_TLS_CERT_FILE,
      keyFile: process.env.SANDBOX_TLS_KEY_FILE,
      serverName: process.env.SANDBOX_TLS_SERVER_NAME,
    };
    if (typeof settings.serverName !== "string" || !/^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/i.test(settings.serverName)) {
      throw new StageHttpError("Sandbox TLS server identity is not configured", "SANDBOX_TLS_CONFIG_INVALID");
    }
    try {
      for (const [property, filename] of [["ca", settings.caFile], ["cert", settings.certFile], ["key", settings.keyFile]]) {
        if (typeof filename !== "string" || !path.isAbsolute(filename)) throw new Error();
        const stat = fs.lstatSync(filename);
        if (stat.isSymbolicLink() || !stat.isFile() || stat.size < 1 || stat.size > 128 * 1024) throw new Error();
        connection[property] = fs.readFileSync(filename);
      }
      const authority = new X509Certificate(connection.ca), client = new X509Certificate(connection.cert);
      const now = Date.now();
      if (!authority.ca || client.ca || !client.keyUsage?.includes("1.3.6.1.5.5.7.3.2") ||
          !client.checkPrivateKey(createPrivateKey(connection.key)) ||
          ![authority, client].every(cert => Date.parse(cert.validFrom) <= now && now < Date.parse(cert.validTo))) throw new Error();
      tls.createSecureContext({ ...connection, minVersion: "TLSv1.3" });
    } catch (_) { throw new StageHttpError("Sandbox TLS credential files are missing or invalid", "SANDBOX_TLS_CONFIG_INVALID"); }
    Object.assign(connection, { servername: settings.serverName, rejectUnauthorized: true,
      checkServerIdentity: tls.checkServerIdentity, minVersion: "TLSv1.3" });
  }
  return { target, connection };
}

function requestJson(target, { connection, token, method = "GET", body, headers = {}, timeoutMs = 5000, maxBytes = 16384,
  acceptanceGuard = false }) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let upload;
    let timer;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (upload) upload.destroy();
      if (error) reject(error); else resolve(value);
    };
    const request = (target.protocol === "https:" ? https : http).request(target, {
      ...connection, method, agent: false,
      headers: { ...headers, ...(token ? { Authorization: `Bearer ${token}` } : {}), Accept: "application/json" },
    }, (response) => {
      if (response.statusCode < 200 || response.statusCode >= 300) {
        const rejected = (safeCode = null) => {
          const error = safeCode ? waitError(safeCode) :
            new StageHttpError("Sandbox returned a non-2xx status", "BAD_STATUS", { statusCode: response.statusCode });
          finish(error); response.destroy(); request.destroy();
        };
        if (acceptanceGuard && [409, 429, 503].includes(response.statusCode)) {
          // Only this authenticated, bounded, exact controller response proves
          // its acceptance check rejected the request before reading a sample.
          let size = 0; const chunks = [];
          response.on("data", chunk => {
            size += chunk.length;
            if (size > 1024) rejected(); else chunks.push(chunk);
          });
          response.on("error", () => rejected());
          response.on("end", () => {
            let safeCode = null;
            try {
              const value = JSON.parse(Buffer.concat(chunks).toString("utf8"));
              const allowed = { 409: ["SANDBOX_ACCEPTANCE_CHANGED", "SANDBOX_READINESS_CHANGED"],
                429: ["SANDBOX_CAPACITY_OCCUPIED"], 503: ["SANDBOX_NOT_READY"] };
              if (Object.keys(value).join(",") === "detail" && Object.keys(value.detail).join(",") === "code"
                  && allowed[response.statusCode].includes(value.detail.code)) safeCode = value.detail.code;
            } catch (_) { /* All unknown error shapes remain ambiguous. */ }
            rejected(safeCode);
          });
        } else rejected();
        return;
      }
      const chunks = [];
      let size = 0;
      response.on("data", (chunk) => {
        size += chunk.length;
        if (size > maxBytes) {
          finish(new StageHttpError("Sandbox response exceeded evidence size limit", "RESPONSE_TOO_LARGE"));
          response.destroy(); request.destroy();
        } else chunks.push(chunk);
      });
      response.on("error", () => finish(new StageHttpError("Sandbox response was interrupted", "CONNECTION_FAILED")));
      response.on("end", () => {
        try { finish(null, JSON.parse(Buffer.concat(chunks).toString("utf8"))); }
        catch (_) { finish(new StageHttpError("Sandbox response was not valid JSON", "BAD_JSON")); }
      });
    });
    request.on("error", () => finish(new StageHttpError("Failed to reach authenticated sandbox service", "CONNECTION_FAILED")));
    timer = setTimeout(() => {
      finish(new StageHttpError("Sandbox request timed out", "TIMEOUT", { timeoutMs }));
      request.destroy();
    }, timeoutMs);
    if (body) {
      upload = body;
      upload.on("error", () => {
        finish(new StageHttpError("Sample stream failed", "INPUT_NOT_FOUND"));
        request.destroy();
      });
      upload.pipe(request);
    } else request.end();
  });
}

async function detonateNow(url, filePath, options) {
  const requireReady = options.requireReady === true || process.env.NODE_ENV === "production";
  const qualified = requireReady && Boolean(options.qualificationSha256);
  let config;
  try {
    config = configuration(url, options);
    if (requireReady && !qualified) requireAcceptanceSettings(options);
  }
  catch (error) { error.beforeDispatch = true; throw error; }
  if (config.target.pathname !== "/detonate") {
    const error = new StageHttpError("Sandbox execution route must be /detonate", "BAD_URL");
    error.beforeDispatch = true;
    throw error;
  }
  let readiness = null;
  if (requireReady) {
    try {
      const state = await requestJson(new URL("/health", config.target), { connection: config.connection, token: options.token });
      if (qualified) {
        readiness = readOperationalLease(options);
        matchControllerReadiness(state, readiness, options.capacity);
        if (options.observeReadiness) await options.observeReadiness(readiness);
      } else if (!acceptedReadiness(state, options)) throw waitError("SANDBOX_NOT_READY");
    } catch (error) {
      if (error.safeWait || error.code === "LEASE_LOST") throw error;
      throw waitError("SANDBOX_NOT_READY");
    }
  }
  let stat;
  try {
    stat = fs.statSync(filePath);
    if (!stat.isFile() || stat.size < 1 || stat.size > 25 * 1024 * 1024) throw new Error();
    fs.accessSync(filePath, fs.constants.R_OK);
  }
  catch (_) {
    const error = new StageHttpError("Sample file is not readable", "INPUT_NOT_FOUND");
    error.beforeDispatch = true;
    throw error;
  }
  const duration = options.detonationSeconds ?? 15;
  const validJob = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(options.jobId || "");
  const validSha = /^[a-f0-9]{64}$/.test(options.sha256 || "");
  if (!Number.isInteger(duration) || duration < 1 || duration > 120 ||
      (options.jobId && !validJob) || (options.sha256 && !validSha) || (requireReady && (!validJob || !validSha))) {
    const error = new StageHttpError("Sandbox submission identity or duration is invalid", "BAD_INPUT");
    error.beforeDispatch = true;
    throw error;
  }
  // The durable, fenced intent precedes any request body. Recovery reads this
  // exact job; an ambiguous network failure never authorizes another execution.
  if (options.onDispatchIntent) await options.onDispatchIntent(readiness ? {
    qualification_sha256: readiness.qualification_sha256, lease_sha256: readiness.lease_sha256,
    generation: readiness.generation, boot_id: readiness.boot_ids.lab,
  } : null);
  const boundary = "cfd-" + randomBytes(24).toString("hex");
  const filename = String(options.filename || path.basename(filePath)).replace(/[^a-zA-Z0-9_.-]/g, "_").slice(0, 180) || "sample.bin";
  const fields = { timeout: String(duration), ...(options.jobId ? { job_id: options.jobId } : {}), ...(options.sha256 ? { sha256: options.sha256 } : {}) };
  const prefix = Buffer.from(Object.entries(fields).map(([key, value]) =>
    `--${boundary}\r\nContent-Disposition: form-data; name="${key}"\r\n\r\n${value}\r\n`).join("") +
    `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${filename}"\r\nContent-Type: application/octet-stream\r\n\r\n`);
  const suffix = Buffer.from(`\r\n--${boundary}--\r\n`);
  const body = Readable.from((async function* () {
    yield prefix;
    let size = 0;
    for await (const chunk of fs.createReadStream(filePath, { highWaterMark: 65536 })) {
      size += chunk.length;
      if (size > stat.size) throw new Error("Sample changed during transfer");
      yield chunk;
    }
    if (size !== stat.size) throw new Error("Sample changed during transfer");
    yield suffix;
  })());
  return requestJson(config.target, { connection: config.connection, token: options.token, method: "POST",
    headers: { "Content-Type": `multipart/form-data; boundary=${boundary}`, "Content-Length": prefix.length + stat.size + suffix.length,
      ...(qualified ? { "X-CFD-Qualification-SHA256": readiness.qualification_sha256,
        "X-CFD-Readiness-SHA256": readiness.lease_sha256, "X-CFD-Readiness-Generation": String(readiness.generation) }
        : requireReady ? { "X-CFD-Acceptance-SHA256": options.acceptanceSha256 } : {}) },
    body, timeoutMs: options.timeoutMs ?? 120000, acceptanceGuard: requireReady,
    maxBytes: 16 * 1024 * 1024 });
}

function detonate(url, filePath, options = {}) {
  return serialize(() => detonateNow(url, filePath, options));
}

async function getJobReceipt(url, jobId, options = {}) {
  if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(jobId || "")) {
    throw new StageHttpError("Invalid sandbox job identity", "BAD_JOB_ID");
  }
  const config = configuration(url, { ...options, requireMtls: true });
  return requestJson(new URL(`/jobs/${jobId}`, config.target), {
    connection: config.connection, token: options.token, timeoutMs: options.timeoutMs ?? 5000,
  });
}

async function getJobResult(url, jobId, options = {}) {
  if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(jobId || "")) throw new StageHttpError("Invalid sandbox job identity", "BAD_JOB_ID");
  const config = configuration(url, { ...options, requireMtls: true });
  return requestJson(new URL(`/jobs/${jobId}/result`, config.target), {
    connection: config.connection, token: options.token, timeoutMs: options.timeoutMs ?? 10000, maxBytes: 16 * 1024 * 1024,
  });
}

// Configuration-only preflight; returns no certificate/key material.
function validateConnection(url, options) { configuration(url, { ...options, requireMtls: true }); }

// Read-only operator check uses the same transport and acceptance contract as
// dispatch. It never creates a sample stream or follows an execution route.
async function getReadiness(url, options = {}) {
  if (!options.qualificationSha256) requireAcceptanceSettings(options);
  const config = configuration(url, { ...options, requireMtls: true });
  const state = await requestJson(new URL("/health", config.target), {
    connection: config.connection, token: options.token, timeoutMs: 5000, maxBytes: 16384,
  });
  if (options.qualificationSha256) {
    const lease = readOperationalLease(options); matchControllerReadiness(state, lease, options.capacity);
    if (options.observeReadiness) await options.observeReadiness(lease);
    return { status: "ready", ready: true, execution_enabled: true, capacity: state.capacity,
      readiness: state.readiness, queue: { paused: state.queue?.paused, active: state.queue?.active } };
  }
  if (!acceptedReadiness(state, options)) {
    throw new StageHttpError("Authenticated sandbox acceptance is unavailable", "SANDBOX_NOT_READY");
  }
  return { status: "ready", ready: true, execution_enabled: true, capacity: state.capacity,
    acceptance: { sha256: state.acceptance.sha256, accepted_at: state.acceptance.accepted_at,
      expires_at: state.acceptance.expires_at },
    queue: { paused: typeof state.queue?.paused === "boolean" ? state.queue.paused : null,
      active: Number.isSafeInteger(state.queue?.active) ? state.queue.active : null } };
}

module.exports = { detonate, getJobReceipt, getJobResult, validateConnection, getReadiness };
