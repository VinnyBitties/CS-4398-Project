"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { canonical, verifyEnvelope, matchControllerReadiness } = require("../src/stages/readinessLease");
const { sanitizeRenewalStatus } = require("../src/stages/readinessLease");
const keys = crypto.generateKeyPairSync("ed25519");
const pem = Buffer.from(keys.publicKey.export({ type: "spki", format: "pem" }));
const sha = bytes => crypto.createHash("sha256").update(bytes).digest("hex");
const boot = "11111111-1111-4111-8111-111111111111", qualification = "a".repeat(64);
const now = Date.parse("2026-11-16T09:00:10Z");
function payload() { return { schema_version: 1, kind: "cfd-operational-readiness-v1", qualification_sha256: qualification,
  generation: 4, issued_at: "2026-11-16T09:00:00+00:00", expires_at: "2026-11-16T09:10:00+00:00",
  boot_ids: { outer: boot, lab: boot, app: boot }, issued_monotonic: { outer: 100, lab: 100, app: 100 }, valid_for_seconds: 600,
  evidence: { outer_sha256: "b".repeat(64), validation_sha256: "c".repeat(64), recovery_sha256: "d".repeat(64) },
  checks: { outer_containment: true, benign_collection: true, reset: true, reconciled: true, time_valid: true } }; }
function envelope(value = payload(), rawPayload = Buffer.from(canonical(value))) {
  return Buffer.from(canonical({ schema_version: 1, kind: "cfd-signed-readiness-v1", key_id: sha(pem),
    payload_b64: rawPayload.toString("base64"), signature_b64: crypto.sign(null, rawPayload, keys.privateKey).toString("base64") }));
}
function options() { return { qualificationSha256: qualification, publicKeySha256: sha(pem), now, bootId: boot, uptime: 110 }; }
function refused(fn) { assert.throws(fn, e => e.beforeDispatch === true && e.safeWait === true && e.details.safe_wait === true); }
test("signed canonical lease checks both wall and own-boot monotonic validity", () => {
  const raw = envelope(), lease = verifyEnvelope(raw, pem, options());
  assert.equal(lease.generation, 4); assert.equal(lease.lease_sha256, sha(raw));
});
test("tampered or untrusted signatures and changed immutable qualification are refused", () => {
  const raw = JSON.parse(envelope()); raw.signature_b64 = Buffer.alloc(64).toString("base64");
  refused(() => verifyEnvelope(Buffer.from(canonical(raw)), pem, options()));
  refused(() => verifyEnvelope(envelope(), pem, { ...options(), publicKeySha256: "f".repeat(64) }));
  refused(() => verifyEnvelope(envelope(), pem, { ...options(), qualificationSha256: "f".repeat(64) }));
});
test("noncanonical signed JSON, duplicate fields, newline and fractional monotonic are refused", () => {
  refused(() => verifyEnvelope(Buffer.concat([envelope(), Buffer.from("\n")]), pem, options()));
  refused(() => verifyEnvelope(envelope(payload(), Buffer.from(JSON.stringify(payload(), null, 2))), pem, options()));
  const duplicate = Buffer.from(canonical(payload()).replace('"generation":4', '"generation":3,"generation":4'));
  refused(() => verifyEnvelope(envelope(payload(), duplicate), pem, options()));
  const value = payload(); value.issued_monotonic.app = 100.5;
  refused(() => verifyEnvelope(envelope(value), pem, options()));
});
test("expiry, wall-clock rollback, app reboot, uptime rollback and TTL overflow fail closed", () => {
  for (const change of [{ now: now + 600000 }, { now: now - 20000 }, { now: now + 6000 }, { bootId: "22222222-2222-4222-8222-222222222222" }, { uptime: 99 }, { uptime: 700 }])
    refused(() => verifyEnvelope(envelope(), pem, { ...options(), ...change }));
  const value = payload(); value.valid_for_seconds = 43201;
  refused(() => verifyEnvelope(envelope(value), pem, options()));
});
test("missing evidence, failed required checks and extra schema fields never authorize execution", () => {
  for (const mutate of [v => { delete v.evidence.validation_sha256; }, v => { v.checks.reset = false; }, v => { v.extra = true; }, v => { v.generation = 0; }]) {
    const value = payload(); mutate(value); refused(() => verifyEnvelope(envelope(value), pem, options()));
  }
});
test("controller must expose exactly the same signed publication and capacity", () => {
  const lease = verifyEnvelope(envelope(), pem, options());
  const state = { status: "ready", ready: true, execution_enabled: true, capacity: 1,
    readiness: { qualification_sha256: qualification, lease_sha256: lease.lease_sha256, generation: 4,
      issued_at: lease.issued_at, expires_at: lease.expires_at, boot_id: boot, envelope: lease.envelope } };
  assert.equal(matchControllerReadiness(state, lease, 1), lease);
  for (const mutate of [v => { v.readiness.generation++; }, v => { v.readiness.lease_sha256 = "f".repeat(64); },
    v => { v.readiness.envelope.signature_b64 = "wrong"; }, v => { v.capacity = 2; }, v => { v.execution_enabled = false; }]) {
    const value = structuredClone(state); mutate(value); refused(() => matchControllerReadiness(value, lease, 1));
  }
});
test("unsigned renewal status is a bounded explanatory whitelist, never execution authority", () => {
  const value = { schema_version: 1, kind: "cfd-renewal-status-v1", observed_at: new Date(now).toISOString(), generation: 4,
    phase: "validating", last_success: null, expires_at: null, next_attempt: new Date(now + 60000).toISOString(), failure_code: "COLLECTION_FAILED" };
  const result = sanitizeRenewalStatus(Buffer.from(JSON.stringify(value)));
  assert.equal(result.informational_only, true); assert.equal(result.phase, "validating"); assert.equal(result.ready, undefined);
  for (const change of [{ token: "private" }, { failure_code: "upstream secret: value" }, { phase: "enabled" }, { generation: -1 }])
    assert.equal(sanitizeRenewalStatus(Buffer.from(JSON.stringify({ ...value, ...change }))), null);
  assert.equal(sanitizeRenewalStatus(Buffer.alloc(4097)), null);
});
