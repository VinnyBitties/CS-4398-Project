"use strict";
require("./helpers/testDb");
const test = require("node:test");
const assert = require("node:assert/strict");
const { checkSandboxResponse } = require("../src/adapters/sandboxToMl");
const { createSandboxStage, sandboxJobId, createLlmStage } = require("../src/pipeline/stages");
const { runPipeline } = require("../src/pipeline/runPipeline");
const store = require("../src/store/sampleStore");
const db = require("../src/db");
const config = require("../src/config");

const expected = { jobId: "12345678-1234-5234-9234-123456789abc", sha256: "ab".repeat(32) };
function evidence() {
  return { job_id: expected.jobId, collection: { status: "complete", job_id: expected.jobId, sha256: expected.sha256,
    raw_sha256: "cd".repeat(32), events_total: 1, sysmon_event_ids: [1, 3, 8, 11, 12, 13, 22] }, cleanup: { status: "complete" },
    telemetry: { processes: [{ image: "benign.exe" }], network: [], dns: [], file_drops: [], registry: [], remote_threads: [] } };
}

test("production telemetry requires matching job/hash, full coverage and successful cleanup", () => {
  checkSandboxResponse(evidence(), expected);
  for (const mutate of [r => { r.collection.sha256 = "00".repeat(32); }, r => { r.collection.status = "partial"; },
    r => { r.cleanup.status = "failed"; }, r => { r.collection.sysmon_event_ids = [1, 3]; },
    r => { delete r.telemetry.remote_threads; }, r => { r.telemetry.processes = []; }]) {
    const report = evidence(); mutate(report);
    assert.throws(() => checkSandboxResponse(report, expected));
  }
});

test("uncertain sandbox timeout quarantines the slot; pre-dispatch rejection does not", async () => {
  const sample = { id: 1, sha256: expected.sha256, stored_path: "not-opened.bin" };
  for (const beforeDispatch of [false, true]) {
    const stage = createSandboxStage({ url: "http://private.invalid", requireProof: true,
      detonateFn: async () => { throw Object.assign(new Error("controlled timeout"), { beforeDispatch }); } });
    await assert.rejects(stage.run(sample, { job: { id: 1 } }), error => Boolean(error.quarantine) === !beforeDispatch);
  }
  assert.equal(sandboxJobId(1), sandboxJobId(1));
  assert.notEqual(sandboxJobId(1), sandboxJobId(2));
});

test("Groq failure retains preceding results and explicitly persists a partial report", async () => {
  const { sampleId } = await store.createLinkSample({ sha256: "ef".repeat(32), url: "https://example.invalid/" });
  const first = { name: "signature", appliesTo: ["link"], run: async () => ({ report: { matched: false } }) };
  const llm = createLlmStage({ runFn: async () => ({ explanation: null, explanation_status: "error", explanation_error: "GROQ_RATE_LIMIT" }) });
  await runPipeline(sampleId, [first, llm]);
  const result = await store.getSampleView(sampleId);
  assert.equal(result.results[0].status, "complete");
  assert.equal(result.stages.find(row => row.stage === "llm").status, "failed");
  assert.equal(result.stages.find(row => row.stage === "llm").report.explanation_error, "GROQ_RATE_LIMIT");
});

test("a revoked lease rejects late results and prevents the next stage", async () => {
  const { sampleId, jobId } = await store.createLinkSample({ sha256: "12".repeat(32), url: "https://example.invalid/revocation" });
  await db.run("UPDATE jobs SET status = 'running', lease_owner = 'test-owner' WHERE id = ?", [jobId]);
  const first = { name: "signature", appliesTo: ["link"], run: async () => {
    await db.run("UPDATE jobs SET status = 'failed' WHERE id = ?", [jobId]);
    return { report: { matched: false } };
  } };
  let called = false;
  const next = { name: "sandbox", appliesTo: ["link"], run: async () => { called = true; } };
  await assert.rejects(runPipeline(sampleId, [first, next], { job: { id: jobId, lease_owner: "test-owner" } }), error => error.code === "LEASE_LOST");
  assert.equal(called, false);
  assert.ok((await store.getSampleView(sampleId)).results.every(result => result.status !== "complete"));
});

test("disk reserve blocks URL and report-retry admission too", async () => {
  const original = config.minFreeBytes;
  config.minFreeBytes = Number.MAX_SAFE_INTEGER;
  try {
    await assert.rejects(store.createLinkSample({ sha256: "34".repeat(32), url: "https://example.invalid/quota" }), error => error.code === "QUEUE_LIMIT");
    await assert.rejects(store.retryLlm(1), error => error.code === "QUEUE_LIMIT");
  } finally { config.minFreeBytes = original; }
});
