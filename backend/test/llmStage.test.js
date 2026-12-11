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

function sandboxReport(telemetry = {}) {
  return {
    job_id: "job-1",
    summary: { process_count: 1, network_count: 3, dns_count: 2 },
    telemetry: {
      processes: [{ image: "a.exe" }],
      network: [
        { dest_ip: "203.0.113.5", dest_port: "443" },
        { dest_ip: "192.168.1.10", dest_port: "445" },
        { dest_ip: "203.0.113.5", dest_port: "80" },
      ],
      dns: [{ query: "c2.example.com" }, { query: "C2.example.com." }],
      ...telemetry,
    },
  };
}

// ---- input ----------------------------------------------------------------

test("input: a file's hash and the public domains/IPs it contacted become indicators", () => {
  const sample = { submission_type: "file", sha256: "ab".repeat(32), original_filename: "a.exe" };
  const { report, indicators } = buildLlmInput(sample, {
    signature: { matched: false },
    static_analysis: { schema_version: "1.2.0" },
    sandbox: sandboxReport(),
    behavioral_ml: { malicious: true, risk_score: 0.7 },
  });

  assert.deepEqual(indicators, [
    { indicator: "ab".repeat(32), type: "hash" },
    { indicator: "c2.example.com", type: "domain" },
    { indicator: "203.0.113.5", type: "ip" },
  ]);
  assert.equal(report.filename, "a.exe");
  assert.equal(report.sha256, "ab".repeat(32));
  assert.deepEqual(report.static_analysis, { schema_version: "1.2.0" });
  assert.deepEqual(report.ml_analysis, { behavioral: { malicious: true, risk_score: 0.7 } });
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
    sandbox: sandboxReport({ processes }),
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
  assert.deepEqual(out.threat_intel, [{ indicator: "x.example", type: "domain", status: "received" }]);
  assert.match(out.prompt, /^Filename: a\.exe/);
  assert.equal(out.explanation, null);
  assert.equal(out.explanation_status, "not_generated");
});

// Keep subprocess tests isolated from credentials configured on the host.
async function withProviderKeys({ groq, openai, openaiFile }, fn) {
  const entries = [["GROQ_API_KEY", groq], ["OPENAI_API_KEY", openai], ["OPENAI_API_KEY_FILE", openaiFile]];
  const saved = entries.map(([key]) => [key, process.env[key]]);
  function setKeys(keys) {
    for (const [key, value] of keys) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
  setKeys(entries);
  try {
    return await fn();
  } finally {
    setKeys(saved);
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
  const out = await withProviderKeys({ groq: "test-key" }, () => runExplaining("a.exe"));
  assert.equal(out.explanation, "Explained a.exe");
  assert.equal(out.explanation_status, "generated");
  assert.match(out.prompt, /a\.exe/);
});

test("bridge: without GROQ_API_KEY the explanation is skipped, not a failure", async () => {
  const out = await withProviderKeys({}, () => runExplaining("a.exe"));
  assert.equal(out.explanation, null);
  assert.equal(out.explanation_status, "skipped");
  assert.match(out.explanation_error, /GROQ_API_KEY/);
  assert.match(out.prompt, /a\.exe/);
});

test("bridge: an LLM call that raises is recorded, and the rest is still returned", async () => {
  const out = await withProviderKeys({ groq: "test-key" }, () => runExplaining("boom.exe"));
  assert.equal(out.explanation, null);
  assert.equal(out.explanation_status, "error");
  assert.match(out.explanation_error, /RuntimeError: rate limited/);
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
  const fakeSandbox = { name: "sandbox", appliesTo: ["file"], run: async () => ({ report: sandboxReport() }) };
  const sampleId = await newFileSample();
  await runPipeline(sampleId, [signatureStage, fakeSandbox, llmStage(standInDir)]);

  const r = await resultsByStage(sampleId);
  assert.equal(r.llm.status, "complete");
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
  assert.equal(r.llm.status, "complete");
  assert.equal(r.llm.report.threat_intel[0].indicator, url);
});

test("pipeline: a broken llm component fails only the llm stage", async () => {
  const sampleId = await newFileSample();
  await runPipeline(sampleId, [signatureStage, llmStage(path.join(tmp, "missing"))]);
  const r = await resultsByStage(sampleId);
  assert.equal(r.signature.status, "complete");
  assert.equal(r.llm.status, "failed");
  assert.equal(r.llm.error.code, "NONZERO_EXIT");
});

// ---- the real component ---------------------------------------------------

function realComponentSkip() {
  return fs.existsSync(path.join(realLlmDir, "llm_analyzer.py")) ? false : "llm-threat-intelligence/ not present";
}

test(
  "real component: Jaden's llm_analyzer builds the prompt from our input",
  { skip: realComponentSkip() },
  async () => {
    const { report, indicators } = buildLlmInput(
      { submission_type: "file", sha256: "ab".repeat(32), original_filename: "a.exe" },
      { static_analysis: { schema_version: "1.2.0" }, sandbox: sandboxReport(), behavioral_ml: { risk_level: "high" } }
    );
    const out = await withProviderKeys({}, () =>
      runPythonJson({ pythonPath: python, scriptPath: bridgePath, args: [realLlmDir], input: { report, indicators } })
    );
    assert.equal(out.threat_intel.length, indicators.length);
    // threat_intel.py now validates each indicator against its demo list.
    assert.deepEqual(out.threat_intel.map((t) => t.indicator), indicators.map((i) => i.indicator));
    for (const t of out.threat_intel) {
      assert.ok(["suspicious", "not_found", "invalid", "unsupported"].includes(t.status), t.status);
    }
    const evidence = JSON.parse(out.prompt);
    assert.equal(evidence.sandbox.counts.dns_queries, 2);
    assert.equal(evidence.behavioral_ml.risk_level, "high");
    assert.doesNotMatch(out.prompt, /a\.exe|c2\.example\.com|192\.168\.1\.10/);
    assert.match(out.risk_summary, /Overall verdict is Unknown/);
    assert.doesNotMatch(out.risk_summary, /background activity/i);
    assert.equal(out.explanation_status, "skipped");
  }
);

test("real Groq integration sends bounded evidence and explains the pipeline verdict", { skip: realComponentSkip() }, async () => {
  const provider = path.join(tmp, "mock-groq");
  fs.mkdirSync(provider);
  for (const file of ["llm_analyzer.py", "threat_intel.py"]) fs.copyFileSync(path.join(realLlmDir, file), path.join(provider, file));
  fs.writeFileSync(path.join(provider, "groq.py"), String.raw`
import json
from types import SimpleNamespace
class APIConnectionError(Exception): pass
class APIStatusError(Exception): pass
class AuthenticationError(APIStatusError): pass
class RateLimitError(APIStatusError): pass
class Groq:
    def __init__(self, api_key, timeout, max_retries):
        assert api_key == 'test-key' and timeout == 15 and max_retries == 0
        self.chat = SimpleNamespace(completions=self)
    def __enter__(self): return self
    def __exit__(self, *exc): pass
    def create(self, **request):
        assert request['model'] == 'openai/gpt-oss-20b'
        assert request['response_format']['json_schema']['strict']
        assert request['messages'][0]['role'] == 'system'
        data = request['messages'][1]['content']
        assert 'a.exe' not in data and 'private-command' not in data and 'private.example' not in data
        report = json.loads(data)
        assert report['verdict'] == 'clean'
        assert report['signature']['matched'] is False and report['yara']['match_count'] == 0
        assert report['static_ml']['advisory_only'] and report['static_ml']['score'] == 0.89
        assert not {'stage_statuses', 'sandbox', 'content_analysis', 'behavioral_ml'}.intersection(report)
        output = {'explanation': 'The rule scan found no matches.', 'limitations': 'The static model score is advisory.'}
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(output)))])
`);
  const completeStage = (name, report) => ({ name, appliesTo: ["file"], run: async () => ({ report }) });
  const sampleId = await newFileSample();
  await withProviderKeys({ groq: "test-key" }, () => runPipeline(sampleId, [
    signatureStage,
    completeStage("file_type", { format: "pe" }),
    completeStage("static_analysis", { yara: { status: "completed", matches: [] }, strings: { sample: ["private-command", "private.example"] } }),
    completeStage("static_ml", { status: "scored", malicious: true, risk_score: .89, threshold: .5 }),
    { name: "sandbox", appliesTo: ["file"], run: async () => { throw new Error("Sandbox down"); } },
    llmStage(provider),
  ]));
  const { llm } = await resultsByStage(sampleId);
  assert.equal(llm.status, "complete");
  assert.equal(llm.report.explanation_status, "generated", llm.report.explanation_error);
  assert.equal(llm.report.explanation_provider, "groq");
  assert.match(llm.report.explanation, /^Overall verdict is Clean\..*static model score is advisory/s);
  assert.match(llm.report.risk_summary, /advisory/);
  assert.doesNotMatch(llm.report.risk_summary, /sandbox|not run|failed|unavailable/i);
});

test("OpenAI takes priority and sends a stateless, structured request with bounded evidence", { skip: realComponentSkip() }, async () => {
  const component = path.join(tmp, "mock-openai");
  fs.mkdirSync(component);
  for (const file of ["llm_analyzer.py", "threat_intel.py"]) fs.copyFileSync(path.join(realLlmDir, file), path.join(component, file));
  fs.writeFileSync(path.join(component, "groq.py"), "raise AssertionError('Groq should not be called')\n");
  fs.writeFileSync(path.join(component, "openai.py"), String.raw`
import json
from types import SimpleNamespace
class APIConnectionError(Exception): pass
class APIStatusError(Exception): pass
class AuthenticationError(APIStatusError): pass
class RateLimitError(APIStatusError):
    code = 'insufficient_quota'
class OpenAI:
    def __init__(self, api_key, timeout, max_retries):
        assert api_key in ('openai-test-key', 'quota-test-key', 'incomplete-stage-test-key') and timeout == 15 and max_retries == 0
        self.api_key = api_key
        self.responses = self
    def __enter__(self): return self
    def __exit__(self, *exc): pass
    def create(self, **request):
        assert request['model'] == 'gpt-6-luna' and request['store'] is False
        assert request['text']['format']['strict'] and request['text']['format']['type'] == 'json_schema'
        assert request['input'][0]['role'] == 'developer'
        data = request['input'][1]['content']
        assert 'receipt.pdf' not in data and 'private.example' not in data
        report = json.loads(data)
        assert report['verdict'] == 'suspicious'
        assert report['signature']['matched'] is False
        assert not {'stage_statuses', 'sandbox', 'content_analysis', 'behavioral_ml'}.intersection(report)
        if self.api_key == 'quota-test-key':
            raise RateLimitError('secret diagnostic: quota-test-key')
        limitations = ('Content analysis wasn’t performed.' if self.api_key == 'incomplete-stage-test-key'
                       else 'The sandbox report does not say whether its recorded activity came from the file.')
        output = {'explanation': 'The file warrants review.', 'limitations': limitations}
        return SimpleNamespace(status='completed', output_text=json.dumps(output))
`);
  function runBridge(keys) {
    return withProviderKeys({ ...keys, groq: "test-key" }, () => runPythonJson({
      pythonPath: python,
      scriptPath: bridgePath,
      args: [component],
      input: { report: {
        filename: "receipt.pdf", url: "https://private.example", overall_verdict: { level: "suspicious" },
        signature: { matched: false },
        stage_statuses: { sandbox: "failed", content_analysis: "not_run", behavioral_ml: "complete" },
        content_analysis: { risk_level: "high", findings: [{ id: "stale_finding" }] },
        ml_analysis: { behavioral: { status: "unavailable", reason: "pdf_not_supported" } },
      } },
    }));
  }
  const openaiFile = path.join(component, "test-key");
  fs.writeFileSync(openaiFile, "openai-test-key\n");
  const generated = await runBridge({ openaiFile, openai: "unused-test-key" });
  assert.equal(generated.explanation_status, "generated", generated.explanation_error);
  assert.equal(generated.explanation_provider, "openai");
  assert.match(generated.explanation, /^Overall verdict is Suspicious\..*file warrants review/s);
  assert.doesNotMatch(generated.explanation, /sandbox report/i);

  const unavailable = await runBridge({ openai: "quota-test-key" });
  assert.equal(unavailable.explanation_status, "error");
  assert.match(unavailable.explanation_error, /check the project's API billing/i);
  assert.doesNotMatch(unavailable.explanation_error, /quota-test-key/);
  assert.equal(unavailable.risk_summary, "Overall verdict is Suspicious.");

  const stageCommentary = await runBridge({ openai: "incomplete-stage-test-key" });
  assert.equal(stageCommentary.explanation_status, "error");
  assert.equal(stageCommentary.explanation, null);
  assert.doesNotMatch(stageCommentary.explanation_error, /content analysis|performed/i);
  assert.equal(stageCommentary.risk_summary, "Overall verdict is Suspicious.");
});
