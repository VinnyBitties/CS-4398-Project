#!/usr/bin/env node
"use strict";

// Private local CLI: never mounted as an HTTP administration route.
const fs = require("node:fs");
const path = require("node:path");
const db = require("../src/db");
const config = require("../src/config");
const store = require("../src/store/sampleStore");
const { sandboxJobId } = require("../src/pipeline/stages");
const { getJobReceipt, getReadiness } = require("../src/stages/sandboxClient");
const { readOperationalLease } = require("../src/stages/readinessLease");
const readinessOptions = () => ({ token: config.sandboxToken, capacity: config.sandboxCapacity,
  acceptanceSha256: config.sandboxAcceptanceSha256, qualificationSha256: config.sandboxQualificationSha256,
  publicKeySha256: config.sandboxReadinessPublicKeySha256, observeReadiness: store.observeReadiness });
async function status() {
  const state = await store.queueState();
  const jobs = await db.all("SELECT id, status, heartbeat_at, cancel_requested, wait_code, wait_reason, next_attempt_at FROM jobs WHERE status IN ('queued', 'running') ORDER BY id LIMIT 100");
  let readiness, host = { boot_id: null, uptime_floor: null };
  try { host = { boot_id: fs.readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim(), uptime_floor: Math.floor(Number(fs.readFileSync("/proc/uptime", "utf8").split(/\s+/)[0])) }; } catch (_) { /* observation only */ }
  try {
    const lease = readOperationalLease(readinessOptions());
    readiness = { valid: true, qualification_sha256: lease.qualification_sha256, lease_sha256: lease.lease_sha256,
      generation: lease.generation, expires_at: lease.expires_at, error_code: null };
  } catch (error) { readiness = { valid: false, lease_sha256: null, generation: null, expires_at: null, error_code: error.code || "READINESS_UNAVAILABLE" }; }
  return { ...state, selected_limit: config.jobConcurrency, hard_ceiling: 5, sandbox_enabled: config.sandboxEnabled, jobs, host,
    artifact: { release_id: process.env.RELEASE_ID || process.env.DEPLOYED_SHA || "development",
      archive_sha256: process.env.RELEASE_ARCHIVE_SHA256 || null, uncommitted: process.env.RELEASE_UNCOMMITTED === "true" },
    readiness, generation_floor: await store.readinessFloor() };
}

async function locked(fn) {
  return db.transaction(async tx => {
    if (db.dialect === "postgres") await tx.get("SELECT pg_advisory_xact_lock(4398001)");
    return fn(tx);
  });
}

async function main() {
  await db.ready;
  const [command = "status", argument, confirmation] = process.argv.slice(2);
  if (command === "status") {
    console.log(JSON.stringify(await status()));
  } else if (["maintenance-pause", "maintenance-resume"].includes(command)) {
    if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(argument || "")) throw new Error("A canonical maintenance UUID is required.");
    if (command === "maintenance-resume") {
      if (!config.sandboxQualificationSha256) throw new Error("Operational qualification is not configured.");
      await getReadiness(config.sandboxUrl, readinessOptions());
    }
    await locked(async tx => {
      const state = await tx.get("SELECT * FROM scheduler_state WHERE id = 1");
      const own = state?.paused && state.pause_kind === "maintenance" && state.maintenance_id === argument;
      if (command === "maintenance-pause") {
        if (state?.paused && !own) throw new Error("An independent operator or safety pause is retained.");
        await tx.run("UPDATE scheduler_state SET paused = 1, pause_kind = 'maintenance', maintenance_id = ?, reason = 'Scheduled readiness renewal; uploads remain queued.' WHERE id = 1", [argument]);
      } else {
        if (!own) throw new Error("Only this maintenance transaction can resume its pause.");
        const active = await tx.get("SELECT COUNT(*) AS n FROM jobs WHERE status = 'running'");
        if (Number(active.n)) throw new Error("Active or uncertain jobs retain their slots; maintenance cannot resume.");
        await tx.run("UPDATE scheduler_state SET paused = 0, reason = NULL, pause_kind = NULL, maintenance_id = NULL WHERE id = 1");
      }
    });
    console.log(JSON.stringify(await status()));
  } else if (command === "readiness-adopt") {
    if (!config.sandboxQualificationSha256) throw new Error("Operational qualification is not configured.");
    await getReadiness(config.sandboxUrl, readinessOptions());
    console.log(JSON.stringify(await status()));
  } else if (command === "pause") {
    await locked(tx => tx.run("UPDATE scheduler_state SET paused = 1, pause_kind = 'operator', maintenance_id = NULL, reason = 'Operator paused dispatch' WHERE id = 1"));
    console.log("Dispatch paused; active jobs retain slots until cleanup. Use the private controller kill switch for active guests.");
  } else if (command === "resume") {
    await locked(async tx => {
      const running = await tx.get("SELECT COUNT(*) AS n FROM jobs WHERE status = 'running'");
      if (Number(running.n)) throw new Error("Running slots require cleanup reconciliation before resume.");
      await tx.run("UPDATE scheduler_state SET paused = 0, reason = NULL, pause_kind = NULL, maintenance_id = NULL, max_active = ? WHERE id = 1", [config.jobConcurrency]);
    });
    console.log("Dispatch resumed.");
  } else if (command === "reconcile") {
    if (!/^\d+$/.test(argument || "")) throw new Error("Usage: reconcile JOB_ID --backend-stopped (stop the backend first)");
    if (confirmation !== "--backend-stopped") throw new Error("Stop the backend before reconciliation; the flag records that operator check.");
    const job = await store.getJob(Number(argument));
    if (!job || job.status !== "running") throw new Error("Job does not hold an execution slot.");
    const sample = await store.getSampleRow(job.sample_id);
    const sandbox = await db.get("SELECT id FROM results WHERE sample_id = ? AND stage = 'sandbox' AND status IN ('running', 'complete', 'failed') LIMIT 1", [sample.id]);
    if (sandbox || config.sandboxEnabled) {
      if (!config.sandboxUrl || !config.sandboxToken) throw new Error("Controller identity and authentication required for cleanup proof.");
      const expected = sandboxJobId(job.id);
      const proof = await getJobReceipt(config.sandboxUrl, expected, { token: config.sandboxToken });
      if (proof.job_id !== expected || proof.sha256 !== sample.sha256 || proof.cleanup?.status !== "complete") throw new Error("Controller did not prove cleanup; slot remains held.");
    }
    await store.finishJob(job.id, "failed", "Operator reconciled after backend stop and applicable controller cleanup proof; never re-executed.");
    await db.run("UPDATE results SET status = 'failed', error_message = ? WHERE sample_id = ? AND status IN ('queued', 'running')", [JSON.stringify({ code: "INTERRUPTED", message: "Interrupted stage; no successful result was recovered." }), sample.id]);
    console.log(`Job ${job.id} marked interrupted; evidence retained. Resume remains a separate command.`);
  } else if (command === "retention") {
    const apply = argument === "--apply";
    const before = new Date(Date.now() - config.uploadRetentionDays * 86400000).toISOString();
    const rows = await db.all("SELECT id, stored_path FROM samples WHERE stored_path IS NOT NULL AND created_at < ? AND NOT EXISTS (SELECT 1 FROM jobs WHERE sample_id = samples.id AND status IN ('queued', 'running'))", [before]);
    const root = fs.realpathSync(config.uploadDir);
    let eligible = 0;
    for (const row of rows) {
      const filename = path.resolve(row.stored_path);
      const directory = path.dirname(filename);
      if (path.dirname(directory) !== root || path.basename(filename) !== "sample.bin" || !/^[a-f0-9-]{36}$/.test(path.basename(directory))) continue;
      if (fs.existsSync(directory) && (fs.lstatSync(directory).isSymbolicLink() || fs.realpathSync(directory) !== directory)) throw new Error("Unexpected upload directory link; retention refused.");
      if (fs.existsSync(filename) && fs.lstatSync(filename).isSymbolicLink()) throw new Error("Unexpected upload link; retention refused.");
      eligible++;
      if (!apply) continue;
      if (fs.existsSync(filename)) fs.unlinkSync(filename);
      if (fs.existsSync(directory)) fs.rmdirSync(directory);
      await db.run("UPDATE samples SET stored_path = NULL WHERE id = ?", [row.id]);
    }
    console.log(JSON.stringify({ eligible, applied: apply, retention_days: config.uploadRetentionDays, reports: "retained" }));
  } else throw new Error("Commands: status | pause | resume | reconcile JOB_ID --backend-stopped | retention [--apply]");
}

main().catch(error => { console.error(error.message); process.exitCode = 1; }).finally(() => db.close());
