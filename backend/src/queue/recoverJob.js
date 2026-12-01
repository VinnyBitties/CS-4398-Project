"use strict";
const config = require("../config");
const store = require("../store/sampleStore");
const { getJobResult } = require("../stages/sandboxClient");
const { checkSandboxResponse } = require("../adapters/sandboxToMl");
const { analysisRunId } = require("../pipeline/contract");
const { canonical } = require("../stages/readinessLease");

// Recovery performs GET only. A missing/unknown controller record is not proof
// that an interrupted POST did not start a guest.
async function recoverJob(job, lookup = getJobResult) {
  try {
    const sample = await store.getSampleRow(job.sample_id);
    const rows = (await store.resultsForSample(sample.id)).filter(r => r.job_id === job.id);
    const sandbox = rows.filter(r => r.stage === "sandbox").at(-1);
    if (sandbox?.status === "complete") {
      checkSandboxResponse(store.parseJson(sandbox.report_json), { jobId: analysisRunId(job.id), sha256: sample.sha256 });
      await store.resumeRecoveredJob(job); return "recovered";
    }
    const intent = store.parseJson(job.dispatch_intent_json);
    if (!intent && job.recovery_version === 1) {
      await store.resumeRecoveredJob(job); return "no_dispatch";
    }
    const id = analysisRunId(job.id);
    if (intent && (intent.job_id !== id || intent.sha256 !== sample.sha256)) throw new Error("Persisted dispatch identity mismatch.");
    const proof = await lookup(config.sandboxUrl, id, { token: config.sandboxToken });
    if (proof?.job_id !== id || proof.sha256 !== sample.sha256 || proof.cleanup?.status !== "complete" ||
        !Number.isSafeInteger(proof.recovery_epoch) || proof.recovery_epoch < 0)
      throw new Error("Controller has not proven matching terminal cleanup.");
    if (intent?.admission && canonical(proof.admission) !== canonical(intent.admission))
      throw new Error("Controller admission differs from the persisted dispatch lease.");
    if (proof.state === "completed" && proof.result) {
      checkSandboxResponse(proof.result, { jobId: id, sha256: sample.sha256 });
      const resultId = await store.resultForAttempt(sample.id, "sandbox", job);
      await store.finishResult(resultId, { status: "complete", reportJson: JSON.stringify({ ...proof.result,
        evidence_binding: { sha256: sample.sha256, run_id: id } }) }, job);
      await store.resumeRecoveredJob(job); return "recovered";
    }
    if (["failed", "cancelled"].includes(proof.state) && proof.result === null) {
      await store.retryExecutionAfterCleanup(job); return "terminal_cleanup";
    }
    throw new Error("Controller terminal result is not available.");
  } catch (error) {
    if (error.code === "LEASE_LOST") return "fenced";
    // Never expose provider bodies/credentials in persisted recovery reasons.
    await store.holdRecovery(job, "Waiting for authenticated controller result and complete cleanup; no execution retry has been sent.");
    return "held";
  }
}
module.exports = { recoverJob };
