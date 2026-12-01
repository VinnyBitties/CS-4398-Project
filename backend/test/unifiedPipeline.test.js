"use strict";
require("./helpers/testDb");
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const store = require("../src/store/sampleStore");
const db = require("../src/db");
const { runPipeline } = require("../src/pipeline/runPipeline");
const { stages, createUnifiedMlStage, createLlmStage, sandboxJobId } = require("../src/pipeline/stages");
const { STAGES } = require("../src/pipeline/contract");
const { buildLlmInput } = require("../src/adapters/llmInput");

async function sample() {
  return store.createFileSample({ sha256: "ab".repeat(32), originalFilename: "inert-fixture.exe", fileSize: 1024,
    storedPath: path.join(__dirname, "fixtures", "sample.bin") });
}
function inputStages() {
  return [
    { name: "static_analysis", appliesTo: ["file"], run: async (sample, ctx) => {
      const report = JSON.parse(fs.readFileSync(path.join(__dirname, "../../malware_detection/examples/inert-report.json")));
      return { report: { ...report, sha256: sample.sha256, evidence_binding: { sha256: sample.sha256, run_id: sandboxJobId(ctx.job.id) } } };
    } },
    { name: "sandbox", appliesTo: ["file"], run: async (sample, ctx) => {
      const run = sandboxJobId(ctx.job.id), guid = "33333333-3333-4333-8333-333333333333";
      return { report: { job_id: run, evidence_binding: { sha256: sample.sha256, run_id: run }, cleanup: { status: "complete" },
        collection: { status: "complete", job_id: run, sha256: sample.sha256, collector_version: "cfd-sysmon-v1",
          raw_sha256: "cd".repeat(32), sysmon_event_ids: [1, 3, 8, 11, 12, 13, 22], sample_process_guid: guid, attribution_schema: "cfd-process-guid-v1",
          started_at: "2026-11-15T12:00:00Z", finished_at: "2026-11-15T12:00:15Z" },
        telemetry: { processes: [{ attribution: "verified_sample_launch", process_guid: guid, parent_process_guid: "00000000-0000-0000-0000-000000000000", timestamp: "2026-11-15T12:00:00Z" }],
          network: [], dns: [], file_drops: [], registry: [], remote_threads: [] } } };
    } },
  ];
}
async function result(sampleId, name = "unified_ml") { return (await store.getSampleView(sampleId)).stages.find(r => r.stage === name); }

test("experimental inference persists as partial and never reaches the verdict provider", async () => {
  const { sampleId, jobId } = await sample();
  await db.run("UPDATE jobs SET status = 'running', started_at = ? WHERE id = ?", [db.now(), jobId]);
  const stage = createUnifiedMlStage({ mode: "experimental", modelSha256: "ef".repeat(32), runFn: async ({ input, args, providerCredentials }) => {
    assert.ok(args.includes("experimental")); assert.equal(providerCredentials, false);
    return { status: "partial", mode: "experimental", inference_status: "complete", measurement_transfer: "unvalidated", model_quality: "experimental",
      validated_ml_status: "unavailable", security_verdict_eligible: false, verdict: null, score: null,
      sha256: input.sha256, run_id: input.run_id, artifact_sha256: "ef".repeat(32), input_completeness: { complete: true },
      model_version: "experimental-test", feature_vector: [1, 2, 3, 4, 1], experimental_result: { prediction: 1, score: .999123, threshold: .5 },
      limitations: ["Experimental model — limited training data and unverified labels."], reason: "Experimental inference only" };
  } });
  await runPipeline(sampleId, [...inputStages(), stage]);
  await store.finishJob(jobId, "completed", null);
  const view = await store.getSampleView(sampleId), ml = await result(sampleId);
  assert.equal(ml.status, "partial"); assert.equal(view.analysis_status, "partial"); assert.equal(ml.report.inference_status, "complete");
  const payload = buildLlmInput(view, { unified_ml: ml.report }, { unified_ml: "partial" }).report;
  assert.equal(payload.analysis_complete, false); assert.equal(payload.ml_analysis.score, null);
  assert.equal(payload.ml_analysis.verdict, null); assert.equal(JSON.stringify(payload).includes("0.999123"), false);
});

test("native v3 preserves an unavailable result when the saved sandbox stage is missing", async () => {
  const { sampleId } = await sample();
  await runPipeline(sampleId, [inputStages()[0], createUnifiedMlStage({ mode: "native-v3", runFn: assert.fail })]);
  const row = await result(sampleId);
  assert.equal(row.status, "unavailable");
  assert.deepEqual(row.report.input_completeness.missing, ["sandbox"]);
  assert.match(row.reason, /sandbox/);
  assert.equal(row.report.score, null);
  assert.equal(row.report.security_verdict_eligible, false);
});

test("configured analysis stages, with all states persisted before dispatch", async () => {
  assert.deepEqual(stages.map(stage => stage.name), STAGES);
  const { sampleId, jobId } = await sample();
  const view = await store.getSampleView(sampleId);
  assert.deepEqual(view.stages.map(stage => stage.stage), STAGES);
  assert.ok(view.stages.every(stage => stage.status === "queued" && stage.job_id === jobId));
  assert.equal(view.job.analysis_run_id, sandboxJobId(jobId));
  assert.equal(view.job.elapsed_ms, 0);
  assert.ok(view.job.queue_position > 0);
});

test("missing telemetry never invokes the classifier or supplies a verdict", async () => {
  const { sampleId } = await sample();
  let called = false;
  const missing = { name: "sandbox", appliesTo: ["file"], run: async () => ({ status: "unavailable", report: { reason: "No accepted Windows collection." } }) };
  await runPipeline(sampleId, [inputStages()[0], missing, createUnifiedMlStage({ runFn: async () => { called = true; } })]);
  const row = await result(sampleId);
  assert.equal(row.status, "unavailable"); assert.equal(row.report.reason_code, "INPUTS_INCOMPLETE");
  assert.equal(row.report.verdict, null); assert.equal(row.report.score, null); assert.equal(called, false);
});

test("same SHA from a different run is rejected before inference", async () => {
  const { sampleId } = await sample();
  const sources = inputStages(), original = sources[1].run;
  sources[1].run = async (...args) => { const out = await original(...args); out.report.evidence_binding.run_id = sandboxJobId(999999); return out; };
  await runPipeline(sampleId, [...sources, createUnifiedMlStage({ runFn: async () => assert.fail("Cross-run evidence reached model") })]);
  assert.equal((await result(sampleId)).report.reason_code, "IDENTITY_MISMATCH");
});

test("real combined entrypoint reports a missing model without inventing score", async () => {
  const { sampleId } = await sample();
  await runPipeline(sampleId, [...inputStages(), createUnifiedMlStage({ modelPath: "", modelSha256: "" })]);
  const row = await result(sampleId);
  assert.equal(row.status, "unavailable"); assert.equal(row.report.reason_code, "MODEL_MISSING");
  assert.equal(row.report.input_completeness.complete, true); assert.equal(row.report.score, null);
  assert.ok(row.started_at); assert.ok(row.finished_at);
});

test("model outage fails only its stage and preserves static/sandbox observations", async () => {
  const { sampleId } = await sample();
  await runPipeline(sampleId, [...inputStages(), createUnifiedMlStage({ runFn: async () => { throw Object.assign(new Error("Model subprocess unavailable"), { code: "LAUNCH_FAILED" }); } })]);
  assert.equal((await result(sampleId)).status, "failed");
  assert.equal((await result(sampleId, "static_analysis")).status, "complete");
  assert.equal((await result(sampleId, "sandbox")).status, "complete");
});

test("waiting state is persisted while inputs run and report retry preserves original evidence", async () => {
  const { sampleId, jobId } = await sample();
  const sources = inputStages(), original = sources[0].run;
  sources[0].run = async (...args) => { assert.equal((await result(sampleId)).status, "waiting_for_inputs"); return original(...args); };
  await db.run("UPDATE jobs SET status = 'running', started_at = ? WHERE id = ?", [db.now(), jobId]);
  await runPipeline(sampleId, [...sources, createUnifiedMlStage({ modelPath: "", modelSha256: "" }),
    createLlmStage({ runFn: async () => ({ explanation_status: "error", explanation_error: "GROQ_TIMEOUT" }) })]);
  await store.finishJob(jobId, "completed", null);
  const previous = await store.getSampleView(sampleId);
  assert.equal(previous.analysis_status, "partial");
  const retry = await store.retryLlm(sampleId);
  let sawInput;
  await runPipeline(sampleId, [createLlmStage({ runFn: async ({ input }) => { sawInput = input; return { explanation_status: "generated", explanation: { summary: "Partial evidence." } }; } })]);
  const after = await store.getSampleView(sampleId);
  assert.equal(after.job.analysis_run_id, sandboxJobId(jobId));
  assert.equal(after.results.filter(row => row.stage === "static_analysis").length, 1);
  assert.equal(after.results.filter(row => row.stage === "llm").length, 2);
  assert.equal(after.stages.find(row => row.stage === "llm").job_id, retry.jobId);
  assert.equal(sawInput.report.analysis_complete, false);
  assert.ok(sawInput.report.static_analysis.sha256);
});

test("historical separate classifiers remain history and never become combined evidence", async () => {
  const { sampleId } = await sample();
  const id = await store.startResult(sampleId, "behavioral_ml");
  await store.finishResult(id, { status: "complete", reportJson: JSON.stringify({ risk_score: 0.01 }) });
  const view = await store.getSampleView(sampleId);
  assert.ok(view.results.some(row => row.stage === "behavioral_ml"));
  assert.equal(view.stages.some(row => row.stage === "behavioral_ml"), false);
  const payload = buildLlmInput({ submission_type: "file" }, { behavioral_ml: { risk_score: 0.01 }, static_ml: { score: 0.1 } });
  assert.deepEqual(payload.report.ml_analysis, {});
});
