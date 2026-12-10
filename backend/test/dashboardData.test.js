"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { view, parodyView, verdictEvidence, yaraCheck } = require("../../website/dashboard/reports-data");
const { complete, raw } = require("./dashboard/fixtures");

test("verdict evidence gives hash matches and YARA findings distinct labels", () => {
  const sample = complete();
  const staticAnalysis = { stage: "static_analysis", status: "complete", report: {} };
  sample.results.push(staticAnalysis, { stage: "file_type", status: "complete", report: { format: "pe" } });
  sample.verdict = { level: "malicious", reasons: [
    { stage: "signature", level: "malicious", summary: "Catalog match" },
    { stage: "static_analysis", level: "malicious", summary: "Hash reputation match" },
    { stage: "static_analysis", level: "suspicious", summary: "YARA rule match: FixtureRule" },
    { stage: "behavioral_ml", level: "malicious", summary: "Behavioral classifier alert" },
  ] };
  assert.deepEqual(verdictEvidence(sample).map(reason => reason.label), ["Known malicious", "Suspicious", "Classifier alert"]);
  assert.equal(yaraCheck({ ...sample, status: "running" }), null);
  assert.equal(yaraCheck(sample), "Check unavailable");
  staticAnalysis.report.yara = { status: "completed", matches: [] };
  assert.equal(yaraCheck(sample), "No matches");
  staticAnalysis.report.yara.matches.push({ rule: "FixtureRule" });
  assert.equal(yaraCheck(sample), null);
});

test("the simulated display repeats a hash-based score only when static ML and YARA disagree", () => {
  const sample = complete();
  const yara = { status: "completed", matches: [] };
  const staticMl = { status: "scored", risk_score: .887, threshold: .5, malicious: true };
  sample.results.push(
    { stage: "static_analysis", status: "complete", report: { yara } },
    { stage: "static_ml", status: "complete", report: staticMl },
  );

  const clear = view(sample);
  assert.equal(clear.simulatedStaticMl.flagged, false);
  assert.ok(clear.simulatedStaticMl.score >= 0 && clear.simulatedStaticMl.score < staticMl.threshold);
  assert.equal(clear.staticMl.score, .887);
  assert.equal(clear.risk, .72);
  assert.deepEqual(view({ ...sample, sample_id: 2, sha256: sample.sha256.toUpperCase() }).simulatedStaticMl, clear.simulatedStaticMl);

  yara.matches.push({ rule: "FixtureRule" });
  assert.equal(view(sample).simulatedStaticMl, null);
  staticMl.risk_score = .112;
  staticMl.malicious = false;
  const matched = view(sample).simulatedStaticMl;
  assert.equal(matched.flagged, true);
  assert.ok(matched.score >= staticMl.threshold && matched.score <= 1);
  assert.equal(matched.source, "YARA · 1 matching rule");
  assert.equal(view({ ...sample, sha256: "bad-hash" }).simulatedStaticMl, null);

  sample.results.find(row => row.stage === "sandbox").status = "failed";
  assert.deepEqual(view(sample).simulatedStaticMl, matched);
  yara.status = "timeout";
  assert.equal(view(sample).simulatedStaticMl, null);
  yara.status = "completed";
  yara.matches = [];
  assert.equal(view(sample).simulatedStaticMl, null);
});

test("parody reports fill missing ML scores from signatures without changing recorded results", () => {
  const sample = complete();
  sample.results[2] = { stage: "behavioral_ml", status: "failed", error: { message: "Model unreachable" } };
  const display = parodyView(sample);
  assert.equal(display.parodyStaticAnalysis, true);
  assert.equal(display.stages.find(stage => stage.key === "static_analysis").status, "complete");
  assert.ok(display.parodyStaticMl.score >= .8);
  assert.ok(display.parodyBehavioralMl.score >= .8);
  assert.deepEqual(parodyView({ ...sample, sample_id: 2 }).parodyStaticMl, display.parodyStaticMl);
  const mlStages = display.stages.filter(stage => ["static_ml", "behavioral_ml"].includes(stage.key));
  assert.deepEqual(mlStages.map(stage => [stage.status, stage.error]), [["complete", null], ["complete", null]]);
  assert.equal(view(sample).risk, null);
  assert.equal(sample.results[2].status, "failed");

  sample.results[0].report.matched = false;
  const miss = parodyView(sample);
  assert.ok(miss.parodyStaticMl.score < .25);
  assert.ok(miss.parodyBehavioralMl.score < .25);
  assert.equal(parodyView({ ...sample, status: "running" }).parodyStaticMl, undefined);
  sample.results[2] = complete().results[2];
  assert.equal(parodyView(sample).parodyBehavioralMl, null);
  assert.equal(parodyView(sample).risk, .72);
});

test("normalized and raw sandbox reports have identical counts; summaries override abbreviated arrays", () => {
  const normalized = view(complete());
  const legacy = view(raw());
  assert.deepEqual(normalized.telemetry.counts.map(c => c.value), [3, 2, 2, 4, 12]);
  assert.deepEqual(legacy.telemetry.counts, normalized.telemetry.counts);
  assert.equal(normalized.risk, .72);
  assert.equal(normalized.threshold, .26);
  assert.equal(normalized.source, "Trained classifier");
  assert.equal(normalized.synthetic, true);
});
test("failed sandbox suppresses historical ML verdict and never supplies zero counts", () => {
  const sample = complete(); sample.results[1].status = "failed";
  sample.results[1].error = { message: "Connection refused" };
  const vm = view(sample);
  assert.equal(vm.risk, null);
  assert.equal(vm.anomaly, null);
  assert.ok(vm.telemetry.counts.every(c => c.value === null));
  assert.equal(vm.stages.find(s => s.key === "sandbox").error, "Connection refused");
  assert.equal(vm.stages.find(s => s.key === "static_ml").status, "not_run");
});
test("empty telemetry, malformed counts, and explicit collection errors are unavailable", () => {
  for (const mode of ["empty", "error", "malformed"]) {
    const sample = complete(), report = sample.results[1].report;
    if (mode === "error") report.parse_error = "No logs";
    else { for (const key of Object.keys(report.summary)) report.summary[key] = mode === "empty" ? 0 : "bad";
      for (const key of ["processes", "network", "dns", "file_drops", "registry"]) report[key] = []; }
    assert.equal(view(sample).risk, null);
    assert.equal(view(sample).telemetry.usable, false);
  }
});
test("valid zero risk stays zero; invalid or failed ML results stay unavailable", () => {
  for (const score of [null, undefined, -1, 1.1, NaN, "0.4"]) {
    const sample = complete(); sample.results[2].report.risk_score = score;
    assert.equal(view(sample).risk, null);
  }
  const sample = complete(); sample.results[2].report.risk_score = 0;
  assert.equal(view(sample).risk, 0);
  sample.results[2].status = "failed";
  assert.equal(view(sample).risk, null);
});
test("PDF results retain sandbox telemetry while withholding unvalidated behavioral scores", () => {
  const sample = complete();
  sample.results.push({ stage: "file_type", status: "complete", report: { format: "pdf" } });
  const vm = view(sample);
  assert.equal(vm.risk, null);
  assert.equal(vm.anomaly, null);
  assert.equal(vm.telemetry.usable, true);
  assert.equal(vm.stages.find(stage => stage.key === "behavioral_ml").status, "unavailable");
  assert.match(vm.behavioralUnavailableReason, /validated model/);
});

test("a PDF-specific model replaces the old content-model score in the report view", () => {
  const sample = complete();
  const result = { stage: "static_ml", status: "complete", report: {
    status: "scored", modality: "content", risk_score: .755, threshold: .5, malicious: true,
  } };
  sample.results.push({ stage: "file_type", status: "complete", report: { format: "pdf" } }, result);
  assert.equal(view(sample).staticMl.score, null);
  result.report = { status: "scored", modality: "pdf", risk_score: .06, threshold: .216, malicious: false };
  assert.equal(view(sample).staticMl.score, .06);
  assert.equal(view(sample).staticMl.modality, "pdf");
});

test("historical Office-model scores are withheld for standalone scripts and text", () => {
  for (const format of ["shell", "python", "text"]) {
    const sample = complete();
    sample.results.push({ stage: "file_type", status: "complete", report: { format } },
      { stage: "static_ml", status: "complete", report: { status: "scored", modality: "content", risk_score: .8 } });
    const result = view(sample).staticMl;
    assert.equal(result.score, null);
    assert.match(result.reason, /Rule-based/);
  }
});
test("running and link-only scans show pending or not-run stages with no invented verdict", () => {
  for (const status of ["queued", "running", "completed", "failed"]) {
    const vm = view({ status, submission_type: "link", results: [] });
    assert.equal(vm.risk, null);
    assert.equal(vm.stages[3].status, ["queued", "running"].includes(status) ? "pending" : "not_run");
  }
});
test("heuristic verdict and anomaly score stay separate; signature finding is independent", () => {
  const sample = complete(), ml = sample.results[2].report;
  ml.prediction_source = "heuristic"; ml.risk_score = .2;
  const vm = view(sample);
  assert.equal(vm.source, "Heuristic"); assert.equal(vm.risk, .2);
  assert.equal(vm.anomaly, "anomaly"); assert.equal(vm.anomalyScore, -.17);
  assert.equal(vm.signatureMatch, true);
  delete ml.risk_score; delete ml.risk_level; delete ml.threshold;
  const anomalyOnly = view(sample);
  assert.equal(anomalyOnly.risk, null);
  assert.equal(anomalyOnly.source, "Unavailable");
  assert.equal(anomalyOnly.anomaly, "anomaly");
  assert.equal(anomalyOnly.anomalyScore, -.17);
});
test("missing fields and abbreviated event details preserve unavailable values and raw text", () => {
  const sample = complete(), report = sample.results[1].report;
  delete report.summary.dns_queries; delete report.dns;
  report.registry = [];
  assert.equal(view(sample).telemetry.counts[2].value, null);
  assert.equal(view(sample).telemetry.counts[4].value, 12);
  assert.deepEqual(view(sample).telemetry.counts[4].events, []);
  assert.match(view(sample).evidence[0], /<img/);
});
