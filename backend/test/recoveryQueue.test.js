"use strict";
require("./helpers/testDb");
const test = require("node:test");
const assert = require("node:assert/strict");
const db = require("../src/db");
const store = require("../src/store/sampleStore");
const config = require("../src/config");
const { randomUUID } = require("node:crypto");
const { runPipeline } = require("../src/pipeline/runPipeline");
const { recoverJob } = require("../src/queue/recoverJob");
const { analysisRunId } = require("../src/pipeline/contract");
const sha = "ab".repeat(32);
async function fresh() {
  await db.run("DELETE FROM results"); await db.run("DELETE FROM jobs"); await db.run("DELETE FROM samples");
  await db.run("UPDATE scheduler_state SET paused = 0, reason = NULL, max_active = 1, pause_kind = NULL, maintenance_id = NULL");
  const row = await store.createFileSample({ sha256: sha, originalFilename: "inert.txt", fileSize: 1, storedPath: "not-read" });
  return { ...row, job: await store.claimNextJob(config.workerId, randomUUID(), 1, 45000) };
}
function evidence(id) {
  return { job_id: id, collection: { status: "complete", job_id: id, sha256: sha, raw_sha256: "cd".repeat(32), events_total: 1,
    sysmon_event_ids: [1, 3, 8, 11, 12, 13, 22] }, cleanup: { status: "complete" },
    telemetry: { processes: [{ image: "inert" }], network: [], dns: [], file_drops: [], registry: [], remote_threads: [] } };
}
async function stale(job) {
  await db.run("UPDATE jobs SET heartbeat_at = '2000-01-01T00:00:00Z' WHERE id = ?", [job.id]);
  return store.claimRecoveryJob(config.workerId, randomUUID(), 45000);
}
test("paused bounded admission persists uploads; claims stay paused and capacity is one", async () => {
  await fresh();
  await db.run("UPDATE scheduler_state SET paused = 1, reason = 'renewal', pause_kind = 'maintenance' WHERE id = 1");
  const row = await store.createLinkSample({ sha256: sha, url: "https://example.invalid/" });
  assert.equal((await store.getJob(row.jobId)).status, "queued");
  assert.equal((await store.getSampleView(row.sampleId)).job.waiting_reason, "renewal");
  assert.equal(await store.claimNextJob(config.workerId, randomUUID(), 1, 45000), null);
});
test("fresh claim fences late result and dispatch intent after worker death", async () => {
  const { job, sampleId } = await fresh(), replacement = await stale(job);
  const result = (await store.resultsForSample(sampleId))[0];
  await assert.rejects(store.finishResult(result.id, { status: "complete" }, job), { code: "LEASE_LOST" });
  await assert.rejects(store.recordDispatchIntent(job, null), { code: "LEASE_LOST" });
  assert.equal(await recoverJob(replacement, () => { throw new Error("must not query"); }), "no_dispatch");
  assert.equal((await store.getJob(job.id)).status, "queued");
});
test("unknown interrupted POST retains slot, no second dispatch, even during maintenance", async () => {
  const { job } = await fresh(); await store.recordDispatchIntent(job, null);
  await db.run("UPDATE scheduler_state SET paused = 1, pause_kind = 'operator' WHERE id = 1");
  const recovery = await stale(job); let gets = 0;
  assert.equal(await recoverJob(recovery, async () => { gets++; throw new Error("404"); }), "held");
  assert.equal(gets, 1); assert.equal((await store.getJob(job.id)).status, "running");
  assert.equal((await store.queueState()).pause_kind, "operator");
});
test("completed controller evidence restores exact job and resumes reporting without detonation", async () => {
  const { job, sampleId } = await fresh();
  const admission = { qualification_sha256: "aa".repeat(32), lease_sha256: "bb".repeat(32), generation: 4, boot_id: randomUUID() };
  await store.recordDispatchIntent(job, admission);
  const id = analysisRunId(job.id), recovery = await stale(job);
  assert.equal(await recoverJob(recovery, async () => ({ job_id: id, sha256: sha, state: "completed", cleanup: { status: "complete" },
    recovery_epoch: 0, admission, result: evidence(id) })), "recovered");
  const next = await store.claimNextJob(config.workerId, randomUUID(), 1, 45000); let detonations = 0, reports = 0;
  await runPipeline(sampleId, [{ name: "sandbox", appliesTo: ["file"], run: async () => { detonations++; } },
    { name: "llm", appliesTo: ["file"], run: async (s, ctx) => { reports++; assert.equal(ctx.reports.sandbox.job_id, id); return { report: { saved: true } }; } }], { job: next });
  assert.equal(detonations, 0); assert.equal(reports, 1);
});
test("mismatched admission or incomplete cleanup cannot recover or retry", async () => {
  const { job } = await fresh(); await store.recordDispatchIntent(job, { generation: 1 });
  const recovery = await stale(job), id = analysisRunId(job.id);
  assert.equal(await recoverJob(recovery, async () => ({ job_id: id, sha256: sha, state: "completed", cleanup: { status: "complete" }, recovery_epoch: 0,
    admission: { generation: 2 }, result: evidence(id) })), "held");
  assert.equal((await store.getJob(job.id)).status, "running");
});
test("cancellation during worker outage terminates after safe recovery instead of stranding a queued row", async () => {
  const { job, sampleId } = await fresh();
  await store.cancelJob(sampleId);
  const replacement = await stale(job);
  assert.equal(await recoverJob(replacement, () => { throw new Error("no POST was recorded"); }), "no_dispatch");
  assert.equal((await store.getJob(job.id)).status, "failed");
  assert.equal(await store.claimNextJob(config.workerId, randomUUID(), 1, 45000), null);
});
test("terminal cleanup permits only one fresh execution identity, never old-ID replay", async () => {
  let { job } = await fresh(); const identities = [];
  for (let n = 0; n < 2; n++) {
    identities.push(analysisRunId(job.id)); await store.recordDispatchIntent(job, null);
    const recovery = await stale(job), id = analysisRunId(job.id);
    assert.equal(await recoverJob(recovery, async () => ({ job_id: id, sha256: sha, state: "failed", cleanup: { status: "complete" }, recovery_epoch: 1, admission: null, result: null })), "terminal_cleanup");
    job = await store.claimNextJob(config.workerId, randomUUID(), 1, 45000);
  }
  assert.equal(job, null); assert.notEqual(identities[0], identities[1]);
});
test("transient outage beyond three requests later resumes without repeating sandbox", async () => {
  const { job: first, sampleId } = await fresh(); let job = first, sandbox = 0, report = 0;
  const stages = [{ name: "sandbox", appliesTo: ["file"], run: async () => { sandbox++; return { report: evidence(analysisRunId(job.id)) }; } },
    { name: "llm", appliesTo: ["file"], run: async () => { report++; return report <= 5 ? { status: "failed", retryable: true, code: "GROQ_TIMEOUT", reason: "Provider timeout.", report: { explanation_status: "error" } } : { report: { explanation_status: "generated" } }; } }];
  for (let n = 0; n < 6; n++) {
    const result = await runPipeline(sampleId, stages, { job });
    assert.equal(result.deferred, n < 5);
    if (n < 5) { await db.run("UPDATE jobs SET next_attempt_at = NULL WHERE id = ?", [job.id]); job = await store.claimNextJob(config.workerId, randomUUID(), 1, 45000); }
  }
  assert.equal(sandbox, 1); assert.equal(report, 6);
  assert.equal((await store.resultsForSample(sampleId)).filter(r => r.stage === "llm" && r.status === "failed").length, 5);
});
test("readiness generation rejects rollback and same-generation differing publication", async () => {
  const qualification_sha256 = "ef".repeat(32), lease_sha256 = "12".repeat(32), boot_ids = { app: randomUUID() };
  await store.observeReadiness({ qualification_sha256, lease_sha256, generation: 2, boot_ids });
  for (const bad of [{ generation: 1, lease_sha256 }, { generation: 2, lease_sha256: "34".repeat(32) }])
    await assert.rejects(store.observeReadiness({ qualification_sha256, boot_ids, ...bad }), { code: "READINESS_ROLLBACK" });
  await store.observeReadiness({ qualification_sha256, lease_sha256, generation: 2, boot_ids });
});
test("provider invocation budget is consumed before a request and survives worker crashes", async () => {
  let { job, sampleId } = await fresh();
  for (let attempt = 0; attempt < 3; attempt++) {
    assert.equal(await store.beginProviderAttempt(job, "llm"), true);
    const replacement = await stale(job);
    assert.equal(await recoverJob(replacement), "no_dispatch");
    job = await store.claimNextJob(config.workerId, randomUUID(), 1, 45000);
  }
  let called = false;
  await runPipeline(sampleId, [{ name: "llm", appliesTo: ["file"], run: async () => { called = true; } }], { job });
  assert.equal(called, false);
  assert.equal((await store.getSampleView(sampleId)).stages.find(row => row.stage === "llm").error.code, "PROVIDER_INTERRUPTED_LIMIT");
});

test("provider retry window expires explicitly without another external request", async () => {
  const { job, sampleId } = await fresh();
  await db.run("UPDATE jobs SET retry_counts_json = ? WHERE id = ?", [JSON.stringify({ llm_first_at: "2000-01-01T00:00:00Z" }), job.id]);
  let called = false;
  await runPipeline(sampleId, [{ name: "llm", appliesTo: ["file"], run: async () => { called = true; } }], { job });
  assert.equal(called, false);
  assert.equal((await store.getSampleView(sampleId)).stages.find(row => row.stage === "llm").error.code, "PROVIDER_RETRY_WINDOW_EXPIRED");
});
