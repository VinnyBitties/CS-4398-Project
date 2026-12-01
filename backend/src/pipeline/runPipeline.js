"use strict";
const store = require("../store/sampleStore");
const { stages: defaultStages } = require("./stages");
const { learnFromScan } = require("../signatures/learn");
const { TERMINAL } = require("./contract");

// Completed evidence is immutable across dependency retries. Every write made
// by a queue worker is fenced by its unique claim lease in the same SQL update.
async function runPipeline(sampleId, stages = defaultStages, options = {}) {
  const sample = await store.getSampleRow(sampleId);
  if (!sample) throw new Error(`Sample ${sampleId} does not exist`);
  const job = options.job || await store.latestJobForSample(sampleId);
  const ctx = { reports: {}, stageStates: {}, job };
  const resultIds = {};
  const rows = (await store.resultsForSample(sampleId)).filter(r => r.job_id === job?.id);
  if (job?.run_kind === "llm") {
    for (const result of (await store.getSampleView(sampleId)).stages) {
      if (result.stage !== "llm") { ctx.stageStates[result.stage] = result.status; if (result.report) ctx.reports[result.stage] = result.report; }
    }
    stages = stages.filter(stage => stage.name === "llm");
  }
  for (const stage of stages.filter(stage => stage.appliesTo.includes(sample.submission_type))) {
    const previous = rows.filter(r => r.stage === stage.name).at(-1);
    if (previous && !TERMINAL.has(previous.status) && (stage.dependencies?.length || stage.name === "llm"))
      await store.finishResult(previous.id, { status: "waiting_for_inputs", errorMessage: JSON.stringify({ code: "WAITING_FOR_INPUTS", message: "Waiting for preceding persisted analysis stages." }) }, job);
  }
  for (const stage of stages.filter(stage => stage.appliesTo.includes(sample.submission_type))) {
    const previous = rows.filter(r => r.stage === stage.name).at(-1);
    if (previous && TERMINAL.has(previous.status) && stage.name !== job?.resume_stage) {
      resultIds[stage.name] = previous.id;
      ctx.stageStates[stage.name] = previous.status;
      ctx.reports[stage.name] = store.parseJson(previous.report_json);
      continue;
    }
    // A successful stage is never repeated, including when a stale retry marker
    // survives a crash after its result commit.
    if (previous?.status === "complete") {
      ctx.stageStates[stage.name] = "complete"; ctx.reports[stage.name] = store.parseJson(previous.report_json); continue;
    }
    if (stage.shouldRun && !stage.shouldRun(sample, ctx)) {
      if (previous) await store.finishResult(previous.id, { status: "skipped" }, job);
      continue;
    }
    const current = job && await store.getJob(job.id);
    if (job?.lease_owner && (current?.status !== "running" || current.lease_owner !== job.lease_owner))
      throw Object.assign(new Error("Execution lease no longer belongs to this worker."), { code: "LEASE_LOST" });
    if (current?.cancel_requested) throw Object.assign(new Error("Cancelled; no further stage dispatched."), { code: "CANCELLED" });
    const resultId = job?.lease_owner ? await store.resultForAttempt(sample.id, stage.name, job) : await store.startResult(sample.id, stage.name, "queued", job?.id ?? null);
    await store.finishResult(resultId, { status: "running" }, job);
    let outcome, retry = null, quarantine = null, providerStarted = false;
    const providerStage = Boolean(job?.lease_owner && ["signature", "llm"].includes(stage.name));
    try {
      if (providerStage) providerStarted = await store.beginProviderAttempt(job, stage.name);
      const out = await stage.run(sample, ctx) || {};
      outcome = { status: out.status || "complete", signatureMatch: typeof out.signatureMatch === "boolean" ? Number(out.signatureMatch) : null,
        reportJson: out.report === undefined ? null : JSON.stringify(out.report),
        errorMessage: out.reason ? JSON.stringify({ code: out.code || "STAGE_UNAVAILABLE", message: out.reason }) : null };
      ctx.reports[stage.name] = out.report ?? null;
      if (out.retryable) retry = { code: out.code || "PROVIDER_RETRY", message: out.reason || "Provider temporarily unavailable.", provider: true };
    } catch (error) {
      if (error.code === "LEASE_LOST") throw error;
      outcome = { status: error.safeWait ? "waiting_for_inputs" : error.beforeDispatch ? "unavailable" : "failed",
        errorMessage: JSON.stringify({ code: error.code || "STAGE_ERROR", message: error.message, details: error.details || null }) };
      if (error.safeWait) retry = { ...error, message: error.message, provider: false, clearIntent: true };
      if (stage.name === "llm" && error.code === "TIMEOUT") retry = { code: "GROQ_STAGE_TIMEOUT", message: "Report provider exceeded its bounded request deadline.", provider: true };
      if (error.quarantine) quarantine = error;
    }
    const deferred = retry && job?.lease_owner ? await store.deferJob(job, stage.name, retry, { ...retry, resultId, outcome }) : null;
    if (deferred === null) {
      if (providerStage) await store.finishProviderResult(job, stage.name, resultId, outcome, providerStarted);
      else await store.finishResult(resultId, outcome, job);
    }
    if (outcome.status === "complete") resultIds[stage.name] = resultId;
    ctx.stageStates[stage.name] = outcome.status;
    if (quarantine) throw quarantine;
    if (deferred) return { deferred: true };
  }
  try {
    await learnFromScan(sample, ctx.reports, resultIds);
  } catch (cause) {
    throw new Error("SIGNATURE_RECORDING_FAILED: Analysis results were retained, but the signature candidate could not be saved.", { cause });
  }
  return { deferred: false };
}
module.exports = { runPipeline };
