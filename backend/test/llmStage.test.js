"use strict";

// The llm stage: building the LLM/Threat Intelligence input from earlier
// reports, the Python bridge, and the stage inside the pipeline.
//
// Most tests use a small stand-in for llm-threat-intelligence/ written to a
// temp folder, with the same two functions Jaden's component exposes. The
// last test runs the real component when ../../llm-threat-intelligence
// exists (it lives on the llm-threat-intelligence branch), and is skipped
// otherwise.

const { resetDb } = require("./helpers/testDb");

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const store = require("../src/store/sampleStore");
const { runPipeline } = require("../src/pipeline/runPipeline");
const { signatureStage, createLlmStage } = require("../src/pipeline/stages");
const { buildLlmInput, isPublicIp, MAX_EVENTS_PER_LIST } = require("../src/adapters/llmInput");
const { runPythonJson } = require("../src/stages/pythonStage");

test.before(resetDb);

const python = process.env.PYTHON_PATH || "python3";
const bridgePath = path.join(__dirname, "..", "scripts", "llm_bridge.py");
const realLlmDir = path.join(__dirname, "..", "..", "llm-threat-intelligence");
const fixture = path.join(__dirname, "fixtures", "sample.bin");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-llm-"));

function makeLlmDir(name, analyzerSource) {
  const dir = path.join(tmp, name);
  fs.mkdirSync(dir);
  fs.writeFileSync(
    path.join(dir, "threat_intel.py"),
    "def analyze_indicator(indicator, indicator_type):\n" +
      "    return {'indicator': indicator, 'type': indicator_type, 'status': 'received'}\n"
  );
  fs.writeFileSync(path.join(dir, "llm_analyzer.py"), analyzerSource);
  return dir;
}

const standInDir = makeLlmDir(
  "stand-in",
  "from threat_intel import analyze_indicator\n" +
    "def build_security_prompt(report):\n" +
    "    return '\\nFilename: ' + str(report.get('filename')) + '\\nDynamic: ' + str(report.get('dynamic_analysis')) + '\\n'\n"
);
// Same as the stand-in, plus the explanation function Jaden's component has.
const explainingDir = makeLlmDir(
  "explaining",
  "from threat_intel import analyze_indicator\n" +
    "def build_security_prompt(report):\n" +
    "    return 'Filename: ' + str(report.get('filename'))\n" +
    "def generate_llm_explanation(report):\n" +
    "    if report.get('filename') == 'boom.exe':\n" +
    "        raise RuntimeError('rate limited')\n" +
    "    return 'Explained ' + str(report.get('filename'))\n"
);
const brokenDir = makeLlmDir(
  "broken",
  "def build_security_prompt(report):\n    raise ValueError('cannot read this report')\n"
);

function sandboxReport(telemetry = {}, sha256 = "ab".repeat(32)) {
  const root = "11111111-1111-4111-8111-111111111111", parent = "22222222-2222-4222-8222-222222222222";
  const timestamp = "2026-11-18T00:00:01Z";
  const events = {
    processes: [{ image: "a.exe" }],
    network: [{ dest_ip: "203.0.113.5", dest_port: "443" },
      { dest_ip: "192.168.1.10", dest_port: "445" }, { dest_ip: "203.0.113.5", dest_port: "80" }],
    dns: [{ query: "c2.example.com" }, { query: "C2.example.com." }],
    file_drops: [], registry: [], remote_threads: [], ...telemetry,
  };
  events.processes = events.processes.map((event, i) => ({ ...event, timestamp,
    process_guid: i === 0 ? root : require("node:crypto").randomUUID(),
    parent_process_guid: i === 0 ? parent : root, ...(i === 0 ? { attribution: "verified_sample_launch" } : {}) }));
  for (const name of ["network", "dns", "file_drops", "registry"]) events[name] = events[name].map(event => ({ ...event, timestamp, process_guid: root }));
  return {
    job_id: "job-1",
    collection: { job_id: "job-1", sha256, status: "complete", attribution_schema: "cfd-process-guid-v1", sample_process_guid: root,
      started_at: "2026-11-18T00:00:00Z", finished_at: "2026-11-18T00:00:40Z" },
    cleanup: { status: "complete" },
    summary: { process_count: 1, network_count: 3, dns_count: 2 },
    telemetry: events,
  };
}

// ---- input ----------------------------------------------------------------

test("input: a file's hash and the public domains/IPs it contacted become indicators", () => {
  const sample = { submission_type: "file", sha256: "ab".repeat(32), original_filename: "a.exe" };
  const { report, indicators } = buildLlmInput(sample, {
    signature: { matched: false },
    static_analysis: { schema_version: "1.2.0" },
    sandbox: sandboxReport(),
    unified_ml: { verdict: "malicious", score: 0.7 },
  });

  assert.deepEqual(indicators, [
    { indicator: "ab".repeat(32), type: "hash" },
    { indicator: "c2.example.com", type: "domain" },
    { indicator: "203.0.113.5", type: "ip" },
  ]);
  assert.equal(report.filename, "a.exe");
  assert.equal(report.sha256, "ab".repeat(32));
  assert.deepEqual(report.static_analysis, { schema_version: "1.2.0" });
  assert.deepEqual(report.ml_analysis, { verdict: "malicious", score: 0.7 });
  assert.equal(report.dynamic_analysis.summary.dns_count, 2);
});

test("input: a link gives its URL and host; its sha256 is not a file hash", () => {
  const sample = { submission_type: "link", sha256: "cd".repeat(32), submitted_url: "http://malware.wicar.org/data/" };
  const { report, indicators } = buildLlmInput(sample, { signature: { matched: true } });
  assert.deepEqual(indicators, [
    { indicator: "http://malware.wicar.org/data/", type: "url" },
    { indicator: "malware.wicar.org", type: "domain" },
  ]);
  assert.equal(report.sha256, null);
  assert.equal(report.filename, "http://malware.wicar.org/data/");
  assert.deepEqual(report.static_analysis, {});
  assert.deepEqual(report.dynamic_analysis, {});
});

test("input: long telemetry lists are cut down and the cut is recorded", () => {
  const processes = Array.from({ length: MAX_EVENTS_PER_LIST + 7 }, (_, i) => ({ pid: String(i) }));
  const { report } = buildLlmInput({ submission_type: "file", sha256: "ef".repeat(32) }, {
    sandbox: sandboxReport({ processes }, "ef".repeat(32)),
  });
  assert.equal(report.dynamic_analysis.telemetry.processes.length, MAX_EVENTS_PER_LIST);
  assert.deepEqual(report.dynamic_analysis.telemetry.omitted_events, { processes: 7 });
});

test("input: private, loopback and link-local addresses are not looked up", () => {
  for (const ip of ["10.0.0.1", "127.0.0.1", "172.20.1.1", "192.168.0.5", "169.254.1.1", "0.0.0.0", "::1", "fe80::1", "fd00::1"]) {
    assert.equal(isPublicIp(ip), false, ip);
  }
  for (const ip of ["8.8.8.8", "203.0.113.5", "172.32.0.1", "2001:4860:4860::8888"]) {
    assert.equal(isPublicIp(ip), true, ip);
  }
  assert.equal(isPublicIp("not-an-ip"), false);
});

// ---- bridge ---------------------------------------------------------------

test("bridge: returns threat intel per indicator and the prompt", async () => {
  const out = await runPythonJson({
    pythonPath: python,
    scriptPath: bridgePath,
    args: [standInDir],
    input: { report: { filename: "a.exe" }, indicators: [{ indicator: "x.example", type: "domain" }] },
  });
  assert.equal(out.threat_intel[0].status, "not_queried");
  assert.equal(out.threat_intel_source, "persisted_hash_reputation");
  assert.match(out.prompt, /^Filename: a\.exe/);
  assert.equal(out.explanation, null);
  assert.equal(out.explanation_status, "not_generated");
});

// The child process inherits process.env, so set or clear the key around the call.
async function withGroqKey(value, fn) {
  const saved = process.env.GROQ_API_KEY;
  if (value === undefined) delete process.env.GROQ_API_KEY;
  else process.env.GROQ_API_KEY = value;
  try {
    return await fn();
  } finally {
    if (saved === undefined) delete process.env.GROQ_API_KEY;
    else process.env.GROQ_API_KEY = saved;
  }
}

function runExplaining(filename) {
  return runPythonJson({
    pythonPath: python,
    scriptPath: bridgePath,
    args: [explainingDir],
    input: { report: { filename }, indicators: [] },
  });
}

test("bridge: with GROQ_API_KEY set, the explanation is returned", async () => {
  const out = await withGroqKey("test-key", () => runExplaining("a.exe"));
  assert.equal(out.explanation, "Explained a.exe");
  assert.equal(out.explanation_status, "generated");
  assert.match(out.prompt, /a\.exe/);
});

test("bridge: without GROQ_API_KEY the explanation is skipped, not a failure", async () => {
  const out = await withGroqKey(undefined, () => runExplaining("a.exe"));
  assert.equal(out.explanation, null);
  assert.equal(out.explanation_status, "skipped");
  assert.match(out.explanation_error, /GROQ_API_KEY/);
  assert.match(out.prompt, /a\.exe/);
});

test("bridge: an LLM call that raises is recorded, and the rest is still returned", async () => {
  const out = await withGroqKey("test-key", () => runExplaining("boom.exe"));
  assert.equal(out.explanation, null);
  assert.equal(out.explanation_status, "error");
  assert.equal(out.explanation_error, "GROQ_ERROR");
  assert.match(out.prompt, /boom\.exe/);
});

test("bridge: a missing component folder is a clear error", async () => {
  await assert.rejects(
    runPythonJson({ pythonPath: python, scriptPath: bridgePath, args: [path.join(tmp, "nope")], input: {} }),
    (err) => {
      assert.equal(err.code, "NONZERO_EXIT");
      assert.equal(err.details.script_error.error, "LlmComponentNotFound");
      return true;
    }
  );
});

test("bridge: an exception in the component is reported, not swallowed", async () => {
  await assert.rejects(
    runPythonJson({ pythonPath: python, scriptPath: bridgePath, args: [brokenDir], input: { report: {} } }),
    (err) => {
      assert.equal(err.details.script_error.error, "ValueError");
      assert.match(err.message, /cannot read this report/);
      return true;
    }
  );
});

// ---- pipeline -------------------------------------------------------------

let n = 0;
async function newFileSample() {
  n += 1;
  const { sampleId } = await store.createFileSample({
    sha256: String(n).padStart(64, "b"),
    originalFilename: "a.exe",
    fileSize: 10,
    storedPath: fixture,
  });
  return sampleId;
}

async function resultsByStage(sampleId) {
  return Object.fromEntries((await store.getSampleView(sampleId)).results.map((r) => [r.stage, r]));
}

function llmStage(llmDir) {
  return createLlmStage({ pythonPath: python, bridgePath, llmDir, timeoutMs: 10000 });
}

test("pipeline: llm runs last and sees the earlier stages' reports", async () => {
  const fakeSandbox = { name: "sandbox", appliesTo: ["file"], run: async sample => ({ report: sandboxReport({}, sample.sha256) }) };
  const sampleId = await newFileSample();
  await runPipeline(sampleId, [signatureStage, fakeSandbox, llmStage(standInDir)]);

  const r = await resultsByStage(sampleId);
  assert.equal(r.llm.status, "unavailable");
  assert.deepEqual(r.llm.report.stages_used, ["signature", "sandbox"]);
  assert.deepEqual(
    r.llm.report.threat_intel.map((t) => t.type),
    ["hash", "domain", "ip"]
  );
  assert.equal(r.llm.report.indicators.length, 3);
  assert.match(r.llm.report.prompt, /c2\.example\.com/);
});

test("pipeline: links go through the llm stage too", async () => {
  const url = "http://malware.wicar.org/llm-test";
  const { sampleId } = await store.createLinkSample({ sha256: "c".repeat(64), url });
  await runPipeline(sampleId, [signatureStage, llmStage(standInDir)]);
  const r = await resultsByStage(sampleId);
  assert.equal(r.llm.status, "unavailable");
  assert.equal(r.llm.report.threat_intel[0].indicator, url);
});

test("pipeline: a broken llm component fails only the llm stage", async () => {
  const sampleId = await newFileSample();
  await runPipeline(sampleId, [signatureStage, llmStage(path.join(tmp, "missing"))]);
  const r = await resultsByStage(sampleId);
  assert.equal(r.signature.status, "unavailable");
  assert.equal(r.llm.status, "failed");
  assert.equal(r.llm.error.code, "NONZERO_EXIT");
});

// ---- the real component ---------------------------------------------------

// llm_analyzer.py imports the `groq` package at module load, so the real
// component can't even be imported without it. Skip (like the other
// optional-dependency tests) instead of failing when it isn't installed.
function realComponentSkip() {
  if (!fs.existsSync(path.join(realLlmDir, "llm_analyzer.py"))) return "llm-threat-intelligence/ not present";
  const probe = require("node:child_process").spawnSync(python, ["-c", "import groq"]);
  return probe.status === 0 ? false : "groq Python package not installed";
}

test(
  "real component: Jaden's llm_analyzer builds the prompt from our input",
  { skip: realComponentSkip() },
  async () => {
    const { report, indicators } = buildLlmInput(
      { submission_type: "file", sha256: "ab".repeat(32), original_filename: "a.exe" },
      { static_analysis: { schema_version: "1.2.0" }, sandbox: sandboxReport(), unified_ml: { status: "unavailable", score: null, verdict: null } }
    );
    // No key, so this never calls Groq from the test suite.
    const out = await withGroqKey(undefined, () =>
      runPythonJson({ pythonPath: python, scriptPath: bridgePath, args: [realLlmDir], input: { report, indicators } })
    );
    assert.equal(out.threat_intel.length, indicators.length);
    // threat_intel.py now validates each indicator against its demo list.
    assert.deepEqual(out.threat_intel.map((t) => t.indicator), indicators.map((i) => i.indicator));
    for (const t of out.threat_intel) {
      assert.ok(["unavailable", "not_queried"].includes(t.status), t.status);
    }
    assert.doesNotMatch(out.prompt, /a\.exe/);
    assert.doesNotMatch(out.prompt, /c2\.example\.com/);
    assert.match(out.prompt, /ml\.unified/);
    assert.equal(out.explanation_status, "skipped");
  }
);
