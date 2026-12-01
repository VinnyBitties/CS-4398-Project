"use strict";

/**
 * All SQL for samples, per-stage results and jobs lives here, plus the one
 * function that turns those rows into the JSON shape the API returns
 * (docs/api-contract.md). Routes, the queue and the pipeline go through this
 * module rather than writing SQL of their own.
 *
 * Every function is async: the database may be a PostgreSQL server across
 * the network (see src/db.js).
 */

const db = require("../db");
const learnedSignatures = require("./signatureStore");

const { computeVerdict } = require("../pipeline/verdict");
const config = require("../config");
const fs = require("node:fs");
const path = require("node:path");
const { STAGES, TERMINAL, analysisRunId } = require("../pipeline/contract");

async function initializeResults(tx, sampleId, jobId, runKind = "pipeline") {
  const sample = await tx.get("SELECT submission_type FROM samples WHERE id = ?", [sampleId]);
  for (const stage of runKind === "llm" ? ["llm"] : STAGES) {
    const skipped = sample.submission_type === "link" && !["signature", "llm"].includes(stage);
    const reason = skipped ? { code: "NOT_APPLICABLE", message: "File analysis is not applicable to a URL-only submission." } : null;
    await tx.insert("INSERT INTO results (sample_id, job_id, stage, status, error_message, finished_at) VALUES (?, ?, ?, ?, ?, ?)",
      [sampleId, jobId, stage, skipped ? "skipped" : "queued", reason ? JSON.stringify(reason) : null, skipped ? db.now() : null]);
  }
}

function assertDiskReserve() {
  const locations = new Set([config.uploadDir]);
  if (config.databasePath !== ":memory:" && !config.databaseUrl) locations.add(path.dirname(config.databasePath));
  for (const location of locations) {
    const disk = fs.statfsSync(location);
    if (disk.bavail * disk.bsize < config.minFreeBytes) throw admissionError("The server disk reserve has been reached; submissions are paused.");
  }
}

async function lockQueue(tx) {
  // All queue/admission transactions share one PostgreSQL transaction lock.
  // SQLite's BEGIN IMMEDIATE supplies the equivalent cross-process writer lock.
  if (db.dialect === "postgres") await tx.get("SELECT pg_advisory_xact_lock(4398001)");
}

function admissionError(message) {
  return Object.assign(new Error(message), { code: "QUEUE_LIMIT", status: 429 });
}

function parseJson(value) {
  if (value === null || value === undefined) return null;
  if (typeof value === "object") return value; // PostgreSQL JSONB arrives parsed
  try {
    return JSON.parse(value);
  } catch (_) {
    return { message: value };
  }
}

// ---- samples -----------------------------------------------------------------

async function createSampleAndJob(insertSample, userId, fileSize = 0) {
  assertDiskReserve();
  return db.transaction(async (tx) => {
    await lockQueue(tx);
    const queued = await tx.get("SELECT COUNT(*) AS n FROM jobs WHERE status IN ('queued', 'running')");
    const mine = await tx.get("SELECT COUNT(*) AS n FROM jobs j JOIN samples s ON s.id = j.sample_id WHERE j.status IN ('queued', 'running') AND s.user_id IS NOT DISTINCT FROM ?", [userId]);
    const bytes = await tx.get("SELECT COALESCE(SUM(file_size), 0) AS n FROM samples WHERE stored_path IS NOT NULL");
    if (Number(queued.n) >= config.maxQueuedJobs) throw admissionError("The global queue is full; try again later.");
    if (Number(mine.n) >= config.maxUserJobs) throw admissionError("Your active submission limit has been reached.");
    if (Number(bytes.n) + fileSize > config.maxStoredBytes) throw admissionError("Upload storage quota reached.");
    const sampleId = await insertSample(tx);
    const jobId = await tx.insert("INSERT INTO jobs (sample_id, worker_id, recovery_version) VALUES (?, ?, 1)", [
      sampleId,
      require("../config").workerId,
    ]);
    await initializeResults(tx, sampleId, jobId);
    return { sampleId, jobId };
  });
}

// userId is the signed-in submitter, or null for a guest.
function createFileSample({ sha256, originalFilename, fileSize, storedPath, userId = null }) {
  return createSampleAndJob(async (tx) => {
    const sampleId = await tx.insert(
      `INSERT INTO samples (sha256, submission_type, original_filename, file_size, stored_path, user_id)
       VALUES (?, 'file', ?, ?, ?, ?)`,
      [sha256, originalFilename, fileSize, storedPath, userId]
    );
    // Bind the choice at admission so retries and old reports keep their original model.
    await tx.run(`INSERT INTO native_v3_preview_samples (sample_id)
      SELECT ? FROM native_v3_preview_accounts a
      JOIN provider_identities p ON p.issuer = a.issuer AND p.subject = a.subject AND p.user_id = a.user_id
      WHERE a.slot = 1 AND a.user_id = ?`, [sampleId, userId]);
    return sampleId;
  }, userId, fileSize);
}

function createLinkSample({ sha256, url, userId = null }) {
  return createSampleAndJob((tx) =>
    tx.insert(
      `INSERT INTO samples (sha256, submission_type, submitted_url, user_id)
       VALUES (?, 'link', ?, ?)`,
      [sha256, url, userId]
    ), userId
  );
}

function getSampleRow(id) {
  return db.get(`SELECT s.*, EXISTS (SELECT 1 FROM native_v3_preview_samples p WHERE p.sample_id = s.id) AS native_v3_preview
    FROM samples s WHERE s.id = ?`, [id]);
}

/** Whether `userId` (null = guest) may see this sample: only its own submitter. */
function canView(sampleRow, userId) {
  return Boolean(sampleRow) && (sampleRow.user_id ?? null) === (userId ?? null);
}

/**
 * The API representation of one submission. `status` is the job's state;
 * `signature_match` is null until the signature stage has finished.
 */
async function getSampleView(id) {
  const sample = await getSampleRow(id);
  if (!sample) return null;
  const [job, results] = await Promise.all([latestJobForSample(sample.id), resultsForSample(sample.id)]);
  const signature = results.filter(r => r.stage === "signature" && r.signature_match !== null).at(-1);
  const stageView = (r) => ({ stage: r.stage, status: r.status, job_id: r.job_id ?? null,
    signature_match: r.signature_match === null ? null : Boolean(r.signature_match), report: parseJson(r.report_json),
    error: parseJson(r.error_message), reason: parseJson(r.error_message)?.message || parseJson(r.report_json)?.reason || null,
    created_at: r.created_at, started_at: r.started_at || null, finished_at: r.finished_at || null });
  const current = STAGES.map(stage => {
    const row = results.filter(r => r.stage === stage).at(-1);
    return row ? stageView(row) : { stage, status: "unavailable", job_id: null, report: null,
      error: { code: "HISTORICAL_STAGE_NOT_RECORDED" }, reason: "This historical scan did not record this stage.",
      created_at: null, started_at: null, finished_at: null };
  });
  let queuePosition = null;
  if (job?.status === "queued") {
    const state = await db.get("SELECT paused FROM scheduler_state WHERE id = 1");
    if (!state?.paused) {
      const ahead = await db.get("SELECT COUNT(*) AS n FROM jobs WHERE worker_id = ? AND status = 'queued' AND cancel_requested = 0 AND id <= ?", [job.worker_id, job.id]);
      queuePosition = Number(ahead.n);
    }
  }
  const originalJob = job?.run_kind === "llm" ? await db.get("SELECT id FROM jobs WHERE sample_id = ? AND run_kind = 'pipeline' ORDER BY id DESC LIMIT 1", [sample.id]) : job;
  const state = job?.status === "queued" ? "queued" : job?.status === "running" ? "running" :
    current.every(r => r.status === "complete" || r.status === "skipped") ? "complete" : "partial";

  const view = {
    sample_id: sample.id,
    submission_type: sample.submission_type,
    status: job ? job.status : "completed", // rows from before the queue existed have no job
    analysis_status: state,
    sha256: sample.sha256,
    original_filename: sample.original_filename,
    submitted_url: sample.submitted_url,
    file_size: sample.file_size === null ? null : Number(sample.file_size),
    created_at: sample.created_at,
    signature_match: signature ? Boolean(signature.signature_match) : null,
    signature_learning: await learnedSignatures.summaryForSample(sample),
    job: job
      ? {
          job_id: job.id,
          status: job.status,
          attempts: job.attempts,
          execution_attempt: job.execution_attempt,
          waiting_reason: job.wait_reason || (job.status === "queued" ? (await queueState()).reason : null),
          waiting_code: job.wait_code || null,
          next_attempt_at: job.next_attempt_at || null,
          error: job.error_message,
          queued_at: job.created_at,
          started_at: job.started_at,
          finished_at: job.finished_at,
          cancel_requested: Boolean(job.cancel_requested),
          queue_position: queuePosition,
          queue_position_scope: queuePosition === null ? null : "this worker's queued jobs; excludes running jobs",
          elapsed_ms: job.started_at ? Math.max(0, Date.parse(job.finished_at || new Date().toISOString()) - Date.parse(job.started_at)) : 0,
          run_kind: job.run_kind,
          analysis_run_id: originalJob ? analysisRunId(originalJob.id) : null,
        }
      : null,
    stages: current,
    results: results.map(stageView),
  };
  // Null while queued/running. See src/pipeline/verdict.js for the rules.
  if (sample.native_v3_preview || config.unifiedMlMode === "native-v3") view.experimental_ml_display = "native-v3";
  view.verdict = computeVerdict(view);
  return view;
}

/** Scan history for one user, or for guests when userId is null. */
async function listSampleViews({ limit, offset, userId = null }) {
  // IS NOT DISTINCT FROM also matches NULL = NULL, so null lists guest scans.
  const [count, rows] = await Promise.all([
    db.get("SELECT CAST(COUNT(*) AS INTEGER) AS n FROM samples WHERE user_id IS NOT DISTINCT FROM ?", [userId]),
    db.all(
      "SELECT id FROM samples WHERE user_id IS NOT DISTINCT FROM ? ORDER BY id DESC LIMIT ? OFFSET ?",
      [userId, limit, offset]
    ),
  ]);
  return {
    total: Number(count.n),
    limit,
    offset,
    samples: await Promise.all(rows.map((row) => getSampleView(row.id))),
  };
}

// ---- jobs --------------------------------------------------------------------

function getJob(id) {
  return db.get("SELECT * FROM jobs WHERE id = ?", [id]);
}

function latestJobForSample(sampleId) {
  return db.get("SELECT * FROM jobs WHERE sample_id = ? ORDER BY id DESC LIMIT 1", [sampleId]);
}

async function claimNextJob(workerId, leaseOwner, concurrency, leaseMs) {
  if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 5) throw new Error("JOB_CONCURRENCY must be an integer from 1 to 5");
  return db.transaction(async (tx) => {
    await lockQueue(tx);
    const state = await tx.get("SELECT * FROM scheduler_state WHERE id = 1");
    if (state && state.paused) return null;
    if (state?.max_active == null) await tx.run("UPDATE scheduler_state SET max_active = ? WHERE id = 1", [concurrency]);
    const globalLimit = Math.min(concurrency, state?.max_active ?? concurrency, 5);
    const running = await tx.get("SELECT COUNT(*) AS n FROM jobs WHERE status = 'running'");
    if (Number(running.n) >= globalLimit) return null;
    const job = await tx.get("SELECT * FROM jobs WHERE status = 'queued' AND worker_id = ? AND cancel_requested = 0 AND (next_attempt_at IS NULL OR next_attempt_at <= ?) ORDER BY id LIMIT 1", [workerId, db.now()]);
    if (!job) return null;
    const now = db.now();
    const result = await tx.run("UPDATE jobs SET status = 'running', attempts = attempts + 1, started_at = COALESCE(started_at, ?), heartbeat_at = ?, lease_owner = ?, recovery_version = 1, wait_code = NULL, wait_reason = NULL WHERE id = ? AND status = 'queued'", [now, now, leaseOwner, job.id]);
    return result.changes === 1 ? { ...job, status: "running", recovery_version: 1, lease_owner: leaseOwner } : null;
  });
}

async function heartbeatJob(id, leaseOwner) {
  const { changes } = await db.run("UPDATE jobs SET heartbeat_at = ? WHERE id = ? AND lease_owner = ? AND status = 'running'", [db.now(), id, leaseOwner]);
  return changes === 1;
}

async function quarantineJob(id, message) {
  return db.transaction(async (tx) => {
    await lockQueue(tx);
    await tx.run("UPDATE jobs SET error_message = ? WHERE id = ? AND status = 'running'", [message, id]);
    await tx.run("UPDATE scheduler_state SET paused = 1, reason = ? WHERE id = 1", [`Job ${id}: ${message}`]);
  });
}

async function cancelJob(sampleId) {
  return db.transaction(async (tx) => {
    await lockQueue(tx);
    await tx.run("UPDATE jobs SET cancel_requested = 1 WHERE sample_id = ? AND status IN ('queued', 'running')", [sampleId]);
    await tx.run("UPDATE jobs SET status = 'failed', error_message = 'Cancelled before execution', finished_at = ? WHERE sample_id = ? AND status = 'queued'", [db.now(), sampleId]);
    await tx.run("UPDATE results SET status = 'skipped', error_message = ?, finished_at = ? WHERE sample_id = ? AND status IN ('queued', 'waiting_for_inputs') AND job_id IN (SELECT id FROM jobs WHERE sample_id = ? AND status = 'failed')",
      [JSON.stringify({ code: "CANCELLED", message: "Cancelled before execution." }), db.now(), sampleId, sampleId]);
  });
}

async function queueState() {
  const state = await db.get("SELECT * FROM scheduler_state WHERE id = 1");
  const counts = await db.all("SELECT status, COUNT(*) AS count FROM jobs GROUP BY status");
  return { paused: Boolean(state?.paused), reason: state?.reason || null, pause_kind: state?.pause_kind || null, maintenance_id: state?.maintenance_id || null, counts };
}

async function finishJob(id, status, errorMessage, leaseOwner = null) {
  return db.transaction(async (tx) => {
    const outcome = await tx.run("UPDATE jobs SET status = ?, error_message = ?, finished_at = ? WHERE id = ? AND status = 'running'" + (leaseOwner ? " AND lease_owner = ?" : ""),
      [status, errorMessage, db.now(), id, ...(leaseOwner ? [leaseOwner] : [])]);
    if (outcome.changes) {
      await tx.run("UPDATE results SET status = CASE WHEN status = 'running' THEN 'failed' ELSE 'skipped' END, error_message = ?, finished_at = ? WHERE job_id = ? AND status IN ('queued', 'waiting_for_inputs', 'running')",
        [JSON.stringify({ code: "PIPELINE_ENDED", message: errorMessage || "The job ended before this stage recorded a result." }), db.now(), id]);
    }
    return outcome;
  });
}

/**
 * At startup: jobs this backend was running when it stopped go back to
 * queued. Only this backend's own jobs; a teammate's backend sharing the
 * database may be running its jobs right now.
 */
async function requeueRunningJobs(workerId) {
  // Jobs from before jobs had an owner belong to whoever starts first. With a
  // local SQLite file that can only be this backend.
  if (db.dialect === "sqlite") {
    await db.run("UPDATE jobs SET worker_id = ? WHERE status = 'queued' OR worker_id IS NULL", [workerId]);
  }
  // Never infer that a guest stopped from a process restart or expired lease.
  // claimNextJob latches the scheduler pause for stale/unknown execution slots.
  return 0;
}

// ---- results -----------------------------------------------------------------

async function startResult(sampleId, stage, status = "running", jobId = null) {
  if (jobId !== null) {
    const existing = await db.get("SELECT id FROM results WHERE sample_id = ? AND job_id = ? AND stage = ? ORDER BY id DESC LIMIT 1", [sampleId, jobId, stage]);
    if (existing) return existing.id;
  }
  return db.insert("INSERT INTO results (sample_id, stage, status, job_id) VALUES (?, ?, ?, ?)", [sampleId, stage, status, jobId]);
}

async function retryLlm(sampleId) {
  assertDiskReserve();
  return db.transaction(async (tx) => {
    await lockQueue(tx);
    const active = await tx.get("SELECT id FROM jobs WHERE sample_id = ? AND status IN ('queued', 'running') LIMIT 1", [sampleId]);
    const tries = await tx.get("SELECT COUNT(*) AS n FROM jobs WHERE sample_id = ? AND run_kind = 'llm'", [sampleId]);
    if (active || Number(tries.n) >= 2) throw admissionError("Report generation is active or its two retries have been used.");
    const total = await tx.get("SELECT COUNT(*) AS n FROM jobs WHERE status IN ('queued', 'running')");
    if (Number(total.n) >= config.maxQueuedJobs) throw admissionError("The global queue is full.");
    const sample = await tx.get("SELECT user_id FROM samples WHERE id = ?", [sampleId]);
    const mine = await tx.get("SELECT COUNT(*) AS n FROM jobs j JOIN samples s ON s.id = j.sample_id WHERE j.status IN ('queued', 'running') AND s.user_id IS NOT DISTINCT FROM ?", [sample?.user_id ?? null]);
    if (Number(mine.n) >= config.maxUserJobs) throw admissionError("Your active submission limit has been reached.");
    const jobId = await tx.insert("INSERT INTO jobs (sample_id, worker_id, run_kind, recovery_version) VALUES (?, ?, 'llm', 1)", [sampleId, config.workerId]);
    await initializeResults(tx, sampleId, jobId, "llm");
    return { sampleId, jobId };
  });
}

async function finishResult(id, { status, signatureMatch = null, reportJson = null, errorMessage = null }, job = null, executor = db) {
  const result = await executor.run(
    "UPDATE results SET status = ?, signature_match = ?, report_json = ?, error_message = ?, started_at = CASE WHEN ? = 'running' AND started_at IS NULL THEN ? ELSE started_at END, finished_at = ? WHERE id = ?" + (job?.lease_owner ? " AND job_id IN (SELECT id FROM jobs WHERE id = ? AND status = 'running' AND lease_owner = ?)" : ""),
    [status, signatureMatch, reportJson, errorMessage, status, db.now(), TERMINAL.has(status) ? db.now() : null, id, ...(job?.lease_owner ? [job.id, job.lease_owner] : [])]
  );
  if (job?.lease_owner && result.changes !== 1) throw leaseLost();
  return result;
}

function deleteRunningResults(sampleId) {
  return db.run("DELETE FROM results WHERE sample_id = ? AND status = 'running'", [sampleId]);
}

function resultsForSample(sampleId) {
  return db.all("SELECT * FROM results WHERE sample_id = ? ORDER BY id", [sampleId]);
}

function leaseLost() { return Object.assign(new Error("Worker lease was revoked; no late write was accepted."), { code: "LEASE_LOST" }); }
async function owned(tx, job) {
  const row = await tx.get("SELECT * FROM jobs WHERE id = ? AND status = 'running' AND lease_owner = ?" + (db.dialect === "postgres" ? " FOR UPDATE" : ""), [job.id, job.lease_owner]);
  if (!row) throw leaseLost();
  return row;
}
async function resultForAttempt(sampleId, stage, job) {
  return db.transaction(async tx => {
    await owned(tx, job);
    const row = await tx.get("SELECT * FROM results WHERE job_id = ? AND stage = ? ORDER BY id DESC LIMIT 1", [job.id, stage]);
    if (row && !TERMINAL.has(row.status)) return row.id;
    return tx.insert("INSERT INTO results (sample_id, job_id, stage, status) VALUES (?, ?, ?, 'queued')", [sampleId, job.id, stage]);
  });
}
async function recordDispatchIntent(job, admission) {
  return db.transaction(async tx => {
    const row = await owned(tx, job);
    if (row.dispatch_intent_json) throw Object.assign(new Error("An earlier sandbox dispatch must be reconciled."), { code: "DISPATCH_ALREADY_RECORDED", quarantine: true });
    const sample = await tx.get("SELECT sha256 FROM samples WHERE id = ?", [job.sample_id]);
    const intent = { job_id: analysisRunId(job.id), sha256: sample.sha256, admission, recorded_at: db.now() };
    await tx.run("UPDATE jobs SET dispatch_intent_json = ? WHERE id = ?", [JSON.stringify(intent), job.id]);
  });
}
async function beginProviderAttempt(job, stage) {
  if (!["signature", "llm"].includes(stage)) throw new Error("Unsupported provider stage.");
  return db.transaction(async tx => {
    const row = await owned(tx, job), counts = parseJson(row.retry_counts_json) || {};
    const key = stage + "_unresolved_requests", count = Number(counts[key] || 0);
    if (count >= 3) throw Object.assign(new Error("Three provider requests were interrupted before their outcomes could be saved; evidence is retained."), { code: "PROVIDER_INTERRUPTED_LIMIT", beforeDispatch: true });
    const first = counts[stage + "_first_at"] || db.now();
    if (Date.now() >= Date.parse(first) + 86400000) throw Object.assign(new Error("The provider's 24-hour automatic retry window expired; saved analysis evidence remains available."), { code: "PROVIDER_RETRY_WINDOW_EXPIRED", beforeDispatch: true });
    counts[stage + "_first_at"] = first;
    counts[stage + "_requests_total"] = Number(counts[stage + "_requests_total"] || 0) + 1;
    counts[key] = count + 1;
    await tx.run("UPDATE jobs SET retry_counts_json = ? WHERE id = ?", [JSON.stringify(counts), job.id]);
    return true;
  });
}
async function finishProviderResult(job, stage, resultId, outcome, attempted) {
  return db.transaction(async tx => {
    const row = await owned(tx, job), counts = parseJson(row.retry_counts_json) || {};
    if (attempted) counts[stage + "_unresolved_requests"] = Math.max(0, Number(counts[stage + "_unresolved_requests"] || 0) - 1);
    await finishResult(resultId, outcome, job, tx);
    await tx.run("UPDATE jobs SET retry_counts_json = ? WHERE id = ?", [JSON.stringify(counts), job.id]);
  });
}
async function deferJob(job, stage, error, { provider = false, clearIntent = false, resultId, outcome } = {}) {
  return db.transaction(async tx => {
    await lockQueue(tx);
    const row = await owned(tx, job);
    if (resultId !== undefined && outcome) await finishResult(resultId, outcome, job, tx);
    const retries = parseJson(row.retry_counts_json) || {};
    const count = Number(retries[stage] || 0);
    if (provider) {
      retries[stage] = count + 1;
      retries[stage + "_unresolved_requests"] = Math.max(0, Number(retries[stage + "_unresolved_requests"] || 0) - 1);
    }
    const delay = provider ? Math.min(300000, 5000 * (2 ** Math.min(count, 16))) : 15000;
    await tx.run("UPDATE jobs SET status = 'queued', lease_owner = NULL, heartbeat_at = NULL, resume_stage = ?, wait_code = ?, wait_reason = ?, next_attempt_at = ?, retry_counts_json = ?, dispatch_intent_json = ? WHERE id = ?",
      [stage, error.code || "DEPENDENCY_WAIT", error.message || "Waiting for a dependency.", new Date(Date.now() + delay).toISOString(), JSON.stringify(retries), clearIntent ? null : row.dispatch_intent_json, job.id]);
    return true;
  });
}
async function holdRecovery(job, reason) {
  return db.transaction(async tx => {
    await owned(tx, job);
    await tx.run("UPDATE jobs SET wait_code = 'RECOVERY_PENDING', wait_reason = ?, next_attempt_at = ?, heartbeat_at = ? WHERE id = ?",
      [reason, new Date(Date.now() + 30000).toISOString(), db.now(), job.id]);
  });
}
async function claimRecoveryJob(workerId, leaseOwner, leaseMs) {
  return db.transaction(async tx => {
    await lockQueue(tx);
    const stale = new Date(Date.now() - leaseMs).toISOString();
    const job = await tx.get("SELECT * FROM jobs WHERE status = 'running' AND (worker_id = ? OR ? = 'sqlite') AND ((wait_code = 'RECOVERY_PENDING' AND next_attempt_at <= ?) OR ((wait_code IS NULL OR wait_code = 'RECOVERY_CHECKING') AND (heartbeat_at IS NULL OR heartbeat_at < ?))) ORDER BY id LIMIT 1", [workerId, db.dialect, db.now(), stale]);
    if (!job) return null;
    await tx.run("UPDATE jobs SET lease_owner = ?, heartbeat_at = ?, next_attempt_at = ?, wait_code = 'RECOVERY_CHECKING', wait_reason = 'Reconciling persisted controller execution and cleanup.' WHERE id = ?", [leaseOwner, db.now(), new Date(Date.now() + leaseMs).toISOString(), job.id]);
    return { ...job, lease_owner: leaseOwner };
  });
}
async function resumeRecoveredJob(job) {
  return db.transaction(async tx => {
    const row = await owned(tx, job);
    if (row.cancel_requested) {
      await tx.run("UPDATE jobs SET status = 'failed', finished_at = ?, wait_code = NULL, wait_reason = NULL, error_message = 'Cancelled after execution/cleanup reconciliation.' WHERE id = ?", [db.now(), job.id]);
      await tx.run("UPDATE results SET status = 'skipped', error_message = ?, finished_at = ? WHERE job_id = ? AND status IN ('queued','waiting_for_inputs','running')", [JSON.stringify({ code: "CANCELLED", message: "Cancelled after execution/cleanup reconciliation." }), db.now(), job.id]);
      return;
    }
    await tx.run("UPDATE jobs SET status = 'queued', lease_owner = NULL, heartbeat_at = NULL, wait_code = 'RECOVERED', wait_reason = 'Persisted evidence recovered; waiting for dispatch to resume.', next_attempt_at = NULL WHERE id = ?", [job.id]);
  });
}
async function retryExecutionAfterCleanup(job) {
  return db.transaction(async tx => {
    await lockQueue(tx);
    const row = await owned(tx, job);
    await tx.run("UPDATE jobs SET status = 'failed', finished_at = ?, wait_code = NULL, wait_reason = NULL, error_message = 'Controller proved terminal failure and complete cleanup.' WHERE id = ?", [db.now(), job.id]);
    await tx.run("UPDATE results SET status = 'failed', error_message = ?, finished_at = ? WHERE job_id = ? AND status IN ('running','queued','waiting_for_inputs')", [JSON.stringify({ code: "INTERRUPTED", message: "Controller proved this attempt failed and cleanup completed." }), db.now(), job.id]);
    if (row.cancel_requested || row.execution_attempt >= 2) return null;
    const id = await tx.insert("INSERT INTO jobs (sample_id, worker_id, recovery_version, execution_attempt, recovery_parent_id, wait_code, wait_reason) VALUES (?, ?, 1, ?, ?, 'EXECUTION_RETRY', 'Previous attempt cleanup verified; a fresh execution identity is queued.')", [row.sample_id, config.workerId, row.execution_attempt + 1, row.id]);
    await initializeResults(tx, row.sample_id, id);
    return id;
  });
}
async function observeReadiness(lease) {
  return db.transaction(async tx => {
    await lockQueue(tx);
    const old = await tx.get("SELECT * FROM readiness_generations WHERE qualification_sha256 = ?", [lease.qualification_sha256]);
    if (old && (Number(old.generation) > lease.generation || (Number(old.generation) === lease.generation && old.lease_sha256 !== lease.lease_sha256)))
      throw Object.assign(new Error("Readiness generation rollback or conflicting publication."), { code: "READINESS_ROLLBACK", safeWait: true, beforeDispatch: true });
    await tx.run("INSERT INTO readiness_generations (qualification_sha256, generation, lease_sha256, boot_id, observed_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (qualification_sha256) DO UPDATE SET generation = excluded.generation, lease_sha256 = excluded.lease_sha256, boot_id = excluded.boot_id, observed_at = excluded.observed_at",
      [lease.qualification_sha256, lease.generation, lease.lease_sha256, lease.boot_ids.app, db.now()]);
  });
}
function readinessFloor() { return db.get("SELECT * FROM readiness_generations WHERE qualification_sha256 = ?", [config.sandboxQualificationSha256]); }

module.exports = {
  resultForAttempt, recordDispatchIntent, beginProviderAttempt, finishProviderResult, deferJob, holdRecovery, claimRecoveryJob,
  resumeRecoveredJob, retryExecutionAfterCleanup, observeReadiness, readinessFloor, parseJson,
  createFileSample,
  createLinkSample,
  getSampleRow,
  getSampleView,
  canView,
  listSampleViews,
  getJob,
  finishJob,
  requeueRunningJobs,
  claimNextJob,
  heartbeatJob,
  quarantineJob,
  cancelJob,
  queueState,
  retryLlm,
  latestJobForSample,
  resultsForSample,
  startResult,
  finishResult,
  deleteRunningResults,
};
