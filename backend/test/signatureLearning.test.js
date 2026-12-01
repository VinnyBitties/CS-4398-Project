"use strict";
const { resetDb } = require("./helpers/testDb");
process.env.SIGNATURE_REVIEWER_USERNAMES = "FixtureReviewer";
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const request = require("supertest");
const db = require("../src/db");
const samples = require("../src/store/sampleStore");
const signatures = require("../src/store/signatureStore");
const users = require("../src/store/userStore");
const { hashPassword } = require("../src/auth/passwords");
const { evidenceFor } = require("../src/signatures/learn");
const { runPipeline } = require("../src/pipeline/runPipeline");
const { signatureStage } = require("../src/pipeline/stages");
const { createQueue } = require("../src/queue/jobQueue");
const { createApp } = require("../src/app");
const app = createApp();
let reviewer, owner, other, reviewerAgent, ownerAgent, otherAgent;

// Inert, constructed evidence for tests; no VM or executable is run.
function reports() {
  return { signature: { matched: false }, sandbox: {
    summary: { process_count: 2, network_count: 0, dns_count: 1, file_drops_count: 0, registry_count: 0 },
    telemetry: { processes: [{ image: '<img src=x onerror="window.injected=true">' }], network: [], dns: [{ query: "fixture.test" }], file_drops: [], registry: [] },
  }, behavioral_ml: {
    malicious: true, risk_score: .369, risk_level: "low", threshold: .26, classifier_probability: .3691,
    prediction_source: "trained_model", anomaly_source: "trained_model", anomaly_prediction: "anomaly", anomaly_score: -.1,
    models: { classifier: { loaded: true, version: "fixture-rf" }, anomaly: { loaded: true, version: "fixture-if" } },
    features: { num_processes_created: 2 }, evidence: ["Controlled test evidence"],
  } };
}
function fixtureStages(data = reports()) {
  return [signatureStage, ...["sandbox", "behavioral_ml"].map(name => ({ name, appliesTo: ["file"], run: async () => ({ report: data[name] }) }))];
}
async function sample(hash = crypto.randomBytes(32).toString("hex"), userId = owner?.id ?? null, filename = "review-fixture.exe") {
  return samples.createFileSample({ sha256: hash, originalFilename: filename, fileSize: 4, storedPath: "/inert-test-fixture", userId });
}
async function detected(userId, hash) {
  const { sampleId } = await sample(hash, userId);
  await runPipeline(sampleId, fixtureStages());
  const view = await samples.getSampleView(sampleId);
  return { sampleId, view, candidate: await signatures.detail(view.signature_learning.candidate_id) };
}
test.before(async () => {
  await resetDb();
  const password = await hashPassword("fixture-password");
  reviewer = await users.createUser("FixtureReviewer", password);
  owner = await users.createUser("fixtureOwner", password); other = await users.createUser("fixtureOther", password);
  async function login(username) { const agent = request.agent(app); const response = await agent.post("/api/auth/login").send({ username, password: "fixture-password" }); assert.equal(response.status, 200); return agent; }
  reviewerAgent = await login("fixturereviewer"); ownerAgent = await login(owner.username); otherAgent = await login(other.username);
});
test.after(() => db.close());

test("qualifying decisions use actual threshold and support heuristic and anomaly-only results", () => {
  const input = { submission_type: "file", sha256: "a".repeat(64) };
  let r = reports();
  assert.deepEqual(evidenceFor(input, r).triggers, ["classifier_threat", "trained_anomaly"]);
  r.behavioral_ml.prediction_source = "heuristic"; r.behavioral_ml.anomaly_prediction = "known";
  assert.deepEqual(evidenceFor(input, r).triggers, ["heuristic_threat"]);
  r = reports(); r.behavioral_ml.malicious = false; delete r.behavioral_ml.risk_score; delete r.behavioral_ml.threshold;
  assert.deepEqual(evidenceFor(input, r).triggers, ["trained_anomaly"]);
  assert.equal(evidenceFor(input, r).telemetry_attribution, "unverified");
  r = reports();
  r.sandbox = require("../src/adapters/sandboxToMl").toMlReport(r.sandbox).report;
  assert.deepEqual(evidenceFor(input, r).triggers, ["classifier_threat", "trained_anomaly"]);
});

test("bad, synthetic, known, non-file and non-triggering evidence never creates a candidate", () => {
  const input = { submission_type: "file", sha256: "a".repeat(64) };
  for (const change of [
    r => { delete r.signature; }, r => { r.signature.matched = true; }, r => { delete r.sandbox; }, r => { delete r.behavioral_ml; },
    r => { r.sandbox.telemetry.parse_error = "No logs"; }, r => { r.sandbox.execution_succeeded = false; },
    r => { r.sandbox.telemetry.processes = "not an event array"; },
    r => { r.sandbox.metadata = { synthetic: true }; }, r => { r.behavioral_ml.synthetic = true; },
    r => { for (const key in r.sandbox.summary) r.sandbox.summary[key] = 0; for (const key in r.sandbox.telemetry) r.sandbox.telemetry[key] = []; },
    r => { r.behavioral_ml.malicious = false; r.behavioral_ml.anomaly_prediction = "known"; },
    r => { r.behavioral_ml.risk_score = "0.9"; r.behavioral_ml.anomaly_score = null; },
    r => { r.behavioral_ml.classifier_probability = .1; r.behavioral_ml.anomaly_source = null; },
  ]) { const r = reports(); change(r); assert.equal(evidenceFor(input, r), null); }
  assert.equal(evidenceFor({ ...input, submission_type: "link" }, reports()), null);
});

test("failed or missing ML and sandbox stages never persist findings", async () => {
  for (const missing of ["sandbox", "behavioral_ml"]) {
    const { sampleId } = await sample();
    const stages = fixtureStages().map(stage => stage.name === missing ? {
      ...stage, run: async () => { throw new Error("Controlled fixture stage failure"); },
    } : stage);
    await runPipeline(sampleId, stages);
    assert.equal((await samples.getSampleView(sampleId)).signature_learning, null);
  }
});

test("candidate and occurrence creation roll back together on a write failure", async () => {
  const { sampleId } = await sample(), row = await samples.getSampleRow(sampleId);
  const circular = {}; circular.self = circular;
  await assert.rejects(signatures.recordOccurrence(row, circular), /circular/i);
  assert.equal(await db.get("SELECT id FROM signature_candidates WHERE sha256 = ?", [row.sha256]), null);
});

test("pipeline captures pending evidence once per scan, including concurrent duplicate hashes", async () => {
  const first = await detected(null);
  assert.equal(first.view.signature_match, false);
  assert.equal(first.view.signature_learning.status, "pending");
  assert.equal(first.view.signature_learning.contributed, true);
  await runPipeline(first.sampleId, fixtureStages());
  const row = await samples.getSampleRow(first.sampleId);
  const second = await sample(row.sha256, null, "renamed-fixture.exe");
  const third = await sample(row.sha256, null);
  await Promise.all([runPipeline(second.sampleId, fixtureStages()), runPipeline(third.sampleId, fixtureStages())]);
  const detail = await signatures.detail(first.candidate.id);
  assert.equal(detail.occurrence_count, 3);
  assert.equal((await signatures.list({ limit: 100, offset: 0 })).candidates.filter(c => c.sha256 === row.sha256).length, 1);
  assert.deepEqual(detail.occurrences.at(-1).evidence, first.candidate.occurrences[0].evidence, "retry must not rewrite evidence");
});

test("reviewer API enforces auth, privacy, reserved usernames, pagination and explanations", async () => {
  const { sampleId, candidate } = await detected(owner.id);
  assert.equal((await request(app).get("/api/signature-candidates")).status, 401);
  assert.equal((await ownerAgent.get("/api/signature-candidates")).status, 403);
  assert.equal((await otherAgent.get(`/api/samples/${sampleId}`)).status, 404);
  assert.equal((await reviewerAgent.get(`/api/samples/${sampleId}`)).status, 404, "review access does not broaden sample API permissions");
  const read = await reviewerAgent.get(`/api/signature-candidates/${candidate.id}`);
  assert.equal(read.status, 200); assert.equal(read.body.occurrences[0].sample_id, sampleId);
  const mine = await ownerAgent.get(`/api/samples/${sampleId}`);
  assert.deepEqual(Object.keys(mine.body.signature_learning).sort(), ["candidate_id", "contributed", "status"]);
  assert.equal((await reviewerAgent.get("/api/auth/me")).body.user.can_review_signatures, true);
  assert.equal((await ownerAgent.get("/api/auth/me")).body.user.can_review_signatures, false);
  assert.equal((await request(app).post("/api/auth/register").send({ username: "fixturereviewer", password: "fixture-password" })).status, 403);
  assert.equal((await reviewerAgent.get("/api/signature-candidates?status=bogus")).status, 400);
  assert.equal((await reviewerAgent.get("/api/signature-candidates?limit=1&offset=0")).body.candidates.length, 1);
  assert.equal((await reviewerAgent.post(`/api/signature-candidates/${candidate.id}/review`).send({ action: "confirm", reason: "  ", expected_version: candidate.version })).status, 400);
  assert.equal((await reviewerAgent.post(`/api/signature-candidates/${candidate.id}/review`).type("form").send({ action: "confirm" })).status, 415);
  assert.equal((await ownerAgent.post(`/api/signature-candidates/${candidate.id}/review`).send({ action: "confirm", reason: "bad", expected_version: candidate.version })).status, 403);
});

test("confirmation matches renamed identical files; revocation, rejection and reopening preserve history", async () => {
  const first = await detected(owner.id), id = first.candidate.id, hash = first.candidate.sha256;
  let c = await signatures.review(id, { action: "confirm", reason: "Controlled fixture confirmed", expected_version: first.candidate.version }, reviewer);
  const next = await sample(hash, other.id, "different-name.exe");
  await runPipeline(next.sampleId, fixtureStages());
  const repeat = await samples.getSampleView(next.sampleId);
  assert.equal(repeat.signature_match, true);
  assert.deepEqual(repeat.results.filter(r => r.report).map(r => r.stage).sort(), ["behavioral_ml", "sandbox", "signature"]);
  assert.equal(repeat.signature_learning.contributed, false);
  assert.equal((await signatures.detail(id)).occurrence_count, 1);
  const changed = await sample();
  assert.equal((await signatureStage.run(await samples.getSampleRow(changed.sampleId))).report.matched, false);
  await assert.rejects(signatures.review(id, { action: "revoke", reason: "stale", expected_version: first.candidate.version }, reviewer), e => e.status === 409);
  c = await signatures.review(id, { action: "revoke", reason: "False positive", expected_version: c.version }, reviewer);
  assert.equal(await signatures.matchHash(hash), null);
  const after = await detected(other.id, hash);
  assert.equal(after.candidate.status, "revoked");
  c = await signatures.review(id, { action: "reopen", reason: "New evidence", expected_version: after.candidate.version }, reviewer);
  c = await signatures.review(id, { action: "reject", reason: "Benign test fixture", expected_version: c.version }, reviewer);
  await detected(other.id, hash);
  assert.equal((await signatures.detail(id)).status, "rejected");
  assert.equal(c.reviews.length, 4);
  assert.equal((await samples.getSampleView(next.sampleId)).signature_match, true, "historical match stays intact");
  assert.equal((await samples.getSampleView(first.sampleId)).signature_match, false);
});

test("concurrent reviewers cannot overwrite one another", async () => {
  const { candidate } = await detected(owner.id);
  const result = await Promise.allSettled(["confirm", "reject"].map(action => signatures.review(candidate.id, { action, reason: "Concurrent fixture decision", expected_version: candidate.version }, reviewer)));
  assert.equal(result.filter(r => r.status === "fulfilled").length, 1);
  assert.equal(result.find(r => r.status === "rejected").reason.status, 409);
  assert.equal((await signatures.detail(candidate.id)).reviews.length, 1);
});

test("recording failure fails the job without discarding successful stages", async () => {
  const { sampleId, jobId } = await sample();
  const original = signatures.recordOccurrence;
  signatures.recordOccurrence = async () => { throw new Error("Simulated database failure"); };
  const queue = createQueue({ concurrency: 1, runner: id => runPipeline(id, fixtureStages()) });
  try {
    // Other direct-pipeline fixtures have queued job rows; isolate this worker's job.
    await db.run("UPDATE jobs SET worker_id = 'not-this-worker' WHERE id <> ?", [jobId]);
    await queue.start(); await queue.waitFor(jobId, 5000);
    const view = await samples.getSampleView(sampleId);
    assert.equal(view.status, "failed"); assert.match(view.job.error, /SIGNATURE_RECORDING_FAILED/);
    assert.deepEqual(view.results.filter(r => r.report).map(r => r.stage).sort(), ["behavioral_ml", "sandbox", "signature"]);
    assert.equal(view.results.find(r => r.stage === "sandbox").status, "complete");
    assert.equal(view.signature_learning, null);
  } finally { queue.stop(); signatures.recordOccurrence = original; }
});
