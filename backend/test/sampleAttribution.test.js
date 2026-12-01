"use strict";
const test = require("node:test"), assert = require("node:assert/strict"), crypto = require("node:crypto");
const { buildLlmInput } = require("../src/adapters/llmInput");
function fixture(child = false) {
  const sha = "a".repeat(64), job = crypto.randomUUID(), root = crypto.randomUUID(), parent = crypto.randomUUID();
  const t = "2026-11-18T00:00:01Z", processes = [];
  for (let i=0;i<30;i++) processes.push({ process_guid: crypto.randomUUID(), parent_process_guid: parent,
    timestamp: t, image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" });
  const bg = processes[0].process_guid;
  processes.push({ process_guid: root, parent_process_guid: parent, timestamp: t, attribution: "verified_sample_launch", image: "C:\\sample.exe" });
  if (child) processes.push({ process_guid: crypto.randomUUID(), parent_process_guid: root, timestamp: "2026-11-18T00:00:02Z", image: "C:\\powershell.exe" });
  return { sample: { sha256: sha, submission_type: "file" }, sandbox: { job_id: job,
    collection: { job_id: job, sha256: sha, status: "complete", attribution_schema: "cfd-process-guid-v1",
      sample_process_guid: root, started_at: "2026-11-18T00:00:00Z", finished_at: "2026-11-18T00:00:40Z" }, cleanup: { status: "complete" },
    telemetry: { processes, network: [], dns: [{ process_guid: bg, timestamp: t, query: "background.example" }],
      file_drops: [], registry: [{ process_guid: bg, timestamp: t, target_object: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" }], remote_threads: [] } } };
}
test("background PowerShell/Run activity stays outside sample evidence and indicators before trimming", () => {
  const f=fixture();const out=buildLlmInput(f.sample,{sandbox:f.sandbox});const d=out.report.dynamic_analysis;
  assert.equal(d.attribution.status,"complete");assert.equal(d.summary.process_count,1);assert.equal(d.summary.registry_count,0);
  assert.equal(d.environment_summary.process_count,30);assert.equal(d.environment_summary.registry_count,1);
  assert.equal(d.telemetry.processes.length,1);assert.equal(out.indicators.length,1);assert.equal(out.indicators[0].type,"hash");
});
test("a true child remains confirmed; missing GUID or wrong sample identity is unavailable, not zero", () => {
  const f=fixture(true);let d=buildLlmInput(f.sample,{sandbox:f.sandbox}).report.dynamic_analysis;
  assert.equal(d.summary.process_count,2);assert.ok(d.telemetry.processes.every(x=>x.attribution==="verified_sample_process_tree"));
  delete f.sandbox.telemetry.registry[0].process_guid;
  d=buildLlmInput(f.sample,{sandbox:f.sandbox}).report.dynamic_analysis;
  assert.equal(d.attribution.status,"unavailable");assert.equal(d.summary.registry_count,null);
  const g=fixture();g.sandbox.collection.sha256="b".repeat(64);
  assert.equal(buildLlmInput(g.sample,{sandbox:g.sandbox}).report.dynamic_analysis.attribution.status,"unavailable");
});
