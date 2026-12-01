"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { buildLlmInput } = require("../src/adapters/llmInput");

test("completed Windows evidence retains cleanup while experimental verdict stays excluded", () => {
  const { report } = buildLlmInput({ submission_type: "file", sha256: "a".repeat(64) }, {
    sandbox: { telemetry: {}, collection: { status: "complete" }, cleanup: { status: "complete", private_detail: "omitted" } },
    unified_ml: { mode: "experimental", experimental_result: { prediction: 1, score: .9 } },
  });
  assert.equal(report.dynamic_analysis.collection.status, "complete");
  assert.deepEqual(report.dynamic_analysis.cleanup, { status: "complete" });
  assert.equal(report.analysis_complete, false);
  assert.equal(report.ml_analysis.status, "unavailable");
  assert.equal(report.ml_analysis.experimental_result, undefined);
});

test("unknown and failed cleanup never become completed cleanup", () => {
  for (const cleanup of [undefined, null, { status: "failed" }]) {
    const { report } = buildLlmInput({}, { sandbox: { telemetry: {}, collection: null, cleanup } });
    assert.equal(report.dynamic_analysis.collection, null);
    assert.equal(report.dynamic_analysis.cleanup.status, cleanup?.status || null);
    assert.notEqual(report.dynamic_analysis.cleanup.status, "complete");
  }
});
