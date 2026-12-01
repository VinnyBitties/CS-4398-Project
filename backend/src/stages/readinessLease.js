"use strict";
// Local read-only operational authority. Status text cannot authorize execution.
const fs = require("node:fs");
const crypto = require("node:crypto");
const { StageHttpError } = require("./httpStage");
const SHA = /^[a-f0-9]{64}$/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const ROOT = "/run/cfd-readiness";
const hash = bytes => crypto.createHash("sha256").update(bytes).digest("hex");
function canonical(value) {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value && typeof value === "object") return "{" + Object.keys(value).sort().map(k => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
  return JSON.stringify(value);
}
function waitError(code, details = null) {
  const error = new StageHttpError("Windows execution is waiting for verified operational readiness.", code, { safe_wait: true, ...(details || {}) });
  error.beforeDispatch = true; error.safeWait = true; return error;
}
function need(value, code) { if (!value) throw waitError(code); }
function keys(value, expected) {
  return value && typeof value === "object" && !Array.isArray(value) && Object.keys(value).sort().join() === [...expected].sort().join();
}
function base64(value, limit) {
  need(typeof value === "string" && value.length <= limit * 2 && /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value), "READINESS_ENVELOPE_INVALID");
  const bytes = Buffer.from(value, "base64");
  need(bytes.length <= limit && bytes.toString("base64") === value, "READINESS_ENVELOPE_INVALID"); return bytes;
}
function instant(value) {
  return typeof value === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)$/.test(value) ? Date.parse(value) : NaN;
}
function verifyEnvelope(raw, publicPem, options) {
  need(SHA.test(options?.qualificationSha256 || "") && SHA.test(options?.publicKeySha256 || ""), "READINESS_CONFIGURATION_INVALID");
  need(Buffer.isBuffer(raw) && raw.length <= 16384 && Buffer.isBuffer(publicPem) && publicPem.length <= 16384
    && hash(publicPem) === options.publicKeySha256, "READINESS_ISSUER_CHANGED");
  let envelope, payload, bytes;
  try {
    envelope = JSON.parse(raw.toString("utf8"));
    need(Buffer.from(canonical(envelope)).equals(raw), "READINESS_ENVELOPE_NONCANONICAL");
    need(keys(envelope, ["schema_version", "kind", "key_id", "payload_b64", "signature_b64"])
      && envelope.schema_version === 1 && envelope.kind === "cfd-signed-readiness-v1"
      && envelope.key_id === options.publicKeySha256, "READINESS_ISSUER_CHANGED");
    bytes = base64(envelope.payload_b64, 8192);
    const signature = base64(envelope.signature_b64, 64), key = crypto.createPublicKey(publicPem);
    need(signature.length === 64 && key.asymmetricKeyType === "ed25519" && crypto.verify(null, bytes, key, signature), "READINESS_SIGNATURE_INVALID");
    payload = JSON.parse(bytes.toString("utf8"));
    need(Buffer.from(canonical(payload)).equals(bytes), "READINESS_PAYLOAD_NONCANONICAL");
  } catch (error) { if (error.safeWait) throw error; throw waitError("READINESS_ENVELOPE_INVALID"); }
  need(keys(payload, ["schema_version", "kind", "qualification_sha256", "generation", "issued_at", "expires_at", "boot_ids", "issued_monotonic", "valid_for_seconds", "evidence", "checks"])
    && payload.schema_version === 1 && payload.kind === "cfd-operational-readiness-v1"
    && payload.qualification_sha256 === options.qualificationSha256
    && Number.isSafeInteger(payload.generation) && payload.generation > 0, "READINESS_QUALIFICATION_CHANGED");
  need(keys(payload.boot_ids, ["outer", "lab", "app"]) && keys(payload.issued_monotonic, ["outer", "lab", "app"])
    && ["outer", "lab", "app"].every(k => UUID.test(payload.boot_ids[k] || "") && Number.isSafeInteger(payload.issued_monotonic[k]) && payload.issued_monotonic[k] >= 0), "READINESS_BOOT_INVALID");
  need(keys(payload.evidence, ["outer_sha256", "validation_sha256", "recovery_sha256"])
    && Object.values(payload.evidence).every(x => SHA.test(x || "")), "READINESS_EVIDENCE_INVALID");
  need(keys(payload.checks, ["outer_containment", "benign_collection", "reset", "reconciled", "time_valid"])
    && Object.values(payload.checks).every(x => x === true), "READINESS_CHECKS_INCOMPLETE");
  need(Number.isSafeInteger(payload.valid_for_seconds) && payload.valid_for_seconds > 0 && payload.valid_for_seconds <= 43200, "READINESS_VALIDITY_INVALID");
  const issued = instant(payload.issued_at), expires = instant(payload.expires_at), now = options.now ?? Date.now();
  const signedNeed = (condition, code) => { if (!condition) throw waitError(code, { status: "safe_wait", generation: payload.generation,
    lease_sha256: hash(raw), expires_at: payload.expires_at }); };
  signedNeed(Number.isFinite(issued) && Number.isFinite(expires) && Number.isFinite(now)
    && issued <= now && now < expires && expires > issued && expires - issued <= payload.valid_for_seconds * 1000, "READINESS_EXPIRED_OR_CLOCK_INVALID");
  signedNeed(UUID.test(options.bootId || "") && payload.boot_ids.app === options.bootId, "READINESS_APP_BOOT_CHANGED");
  const elapsed = options.uptime - payload.issued_monotonic.app;
  signedNeed(Number.isFinite(options.uptime) && elapsed >= 0 && elapsed < payload.valid_for_seconds && Math.abs(elapsed - (now - issued) / 1000) <= 5, "READINESS_MONOTONIC_EXPIRED");
  return { qualification_sha256: payload.qualification_sha256, lease_sha256: hash(raw), generation: payload.generation,
    issued_at: payload.issued_at, expires_at: payload.expires_at, boot_ids: payload.boot_ids, envelope, payload };
}

function protectedRead(name) {
  need(["current.json", "issuer.pub", "status.json"].includes(name), "READINESS_PATH_INVALID");
  for (const filename of ["/", "/run", ROOT]) {
    const info = fs.lstatSync(filename);
    need(info.isDirectory() && !info.isSymbolicLink() && info.uid === 0 && !(info.mode & 0o022), "READINESS_PATH_UNPROTECTED");
  }
  const fd = fs.openSync(ROOT + "/" + name, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const info = fs.fstatSync(fd);
    need(info.isFile() && info.nlink === 1 && info.uid === 0 && !(info.mode & 0o022) && info.size <= 16384, "READINESS_FILE_UNPROTECTED");
    return fs.readFileSync(fd);
  } finally { fs.closeSync(fd); }
}
function readOperationalLease(options, io = {}) {
  try {
    const read = io.read || protectedRead;
    return verifyEnvelope(read("current.json"), read("issuer.pub"), { ...options,
      bootId: (io.bootId ? io.bootId() : fs.readFileSync("/proc/sys/kernel/random/boot_id", "utf8")).trim(),
      uptime: Number((io.uptime ? io.uptime() : fs.readFileSync("/proc/uptime", "utf8")).trim().split(/\s+/)[0]) });
  } catch (error) { if (error.safeWait) throw error; throw waitError("READINESS_PUBLICATION_UNAVAILABLE"); }
}
function matchControllerReadiness(state, lease, capacity) {
  const current = state?.readiness;
  need(Number.isInteger(capacity) && capacity >= 1 && capacity <= 5 && state?.status === "ready" && state.ready === true && state.execution_enabled === true && state.capacity === capacity
    && keys(current, ["qualification_sha256", "lease_sha256", "generation", "issued_at", "expires_at", "boot_id", "envelope"])
    && current.qualification_sha256 === lease.qualification_sha256 && current.lease_sha256 === lease.lease_sha256
    && current.generation === lease.generation && current.boot_id === lease.boot_ids.lab
    && current.issued_at === lease.issued_at && current.expires_at === lease.expires_at
    && canonical(current.envelope) === canonical(lease.envelope), "READINESS_PUBLICATION_MISMATCH");
  return lease;
}
function sanitizeRenewalStatus(raw) {
  if (!Buffer.isBuffer(raw) || raw.length > 4096) return null;
  try {
    const value = JSON.parse(raw.toString("utf8"));
    if (!keys(value, ["schema_version", "kind", "observed_at", "generation", "phase", "last_success", "expires_at", "next_attempt", "failure_code"]) ||
        value.schema_version !== 1 || value.kind !== "cfd-renewal-status-v1" || !Number.isSafeInteger(value.generation) || value.generation < 0 ||
        !["idle", "draining", "preparing", "validating", "publishing"].includes(value.phase) ||
        !["observed_at", "next_attempt"].every(k => Number.isFinite(instant(value[k]))) ||
        !["last_success", "expires_at"].every(k => value[k] === null || Number.isFinite(instant(value[k]))) ||
        !(value.failure_code === null || typeof value.failure_code === "string" && /^[A-Za-z][A-Za-z0-9_]{0,79}$/.test(value.failure_code))) return null;
    return { informational_only: true, observed_at: value.observed_at, generation: value.generation, phase: value.phase,
      last_success: value.last_success, expires_at: value.expires_at, next_attempt: value.next_attempt, failure_code: value.failure_code };
  } catch (_) { return null; }
}
function readRenewalStatus() {
  try { return sanitizeRenewalStatus(protectedRead("status.json")); } catch (_) { return null; }
}
module.exports = { canonical, verifyEnvelope, readOperationalLease, matchControllerReadiness, waitError, sanitizeRenewalStatus, readRenewalStatus };
