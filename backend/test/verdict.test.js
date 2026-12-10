"use strict";

const { resetDb } = require("./helpers/testDb");
resetDb();

const path = require("node:path");
const test = require("node:test");
const assert = require("node:assert/strict");
const request = require("supertest");
const { computeVerdict } = require("../src/pipeline/verdict");
const { createApp } = require("../src/app");

const app = createApp();
const fixture = path.join(__dirname, "fixtures", "sample.bin");
const EICAR = ["X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"].join("");

const done = (...results) => ({ status: "completed", results });
const ok = (stage, report) => ({ stage, status: "complete", report });
const failed = (stage) => ({ stage, status: "failed", report: null });

// ---- rules -----------------------------------------------------------------

test("no verdict while the scan is queued or running", () => {
  assert.equal(computeVerdict({ status: "queued", results: [] }), null);
  assert.equal(computeVerdict({ status: "running", results: [ok("signature", { matched: true })] }), null);
});

test("a signature match is malicious", () => {
  const v = computeVerdict(done(ok("signature", { matched: true, checked: "sha256" })));
  assert.equal(v.level, "malicious");
  assert.equal(v.reasons[0].stage, "signature");
});

test("a signature miss alone is unknown, not clean", () => {
  const v = computeVerdict(done(ok("signature", { matched: false }), ok("static_analysis", { schema_version: "1.2.0" })));
  assert.equal(v.level, "unknown");
  assert.deepEqual(v.checked, ["signature", "static_analysis"]);
});

test("clean content analysis makes an unflagged file clean", () => {
  const v = computeVerdict(done(ok("signature", { matched: false }), ok("content_analysis", { risk_level: "none", findings: [] })));
  assert.equal(v.level, "clean");
  assert.deepEqual(v.reasons, []);
});

test("medium/high content findings are suspicious and named", () => {
  const v = computeVerdict(
    done(
      ok("signature", { matched: false }),
      ok("content_analysis", {
        risk_level: "high",
        findings: [
          { id: "download_and_execute", severity: "high", description: "Downloads and runs code" },
          { id: "ps_web_client", severity: "low", description: "Uses WebClient" },
        ],
      })
    )
  );
  assert.equal(v.level, "suspicious");
  assert.match(v.reasons[0].summary, /Downloads and runs code/);
  assert.doesNotMatch(v.reasons[0].summary, /WebClient/);
});

test("low content findings do not flag", () => {
  const v = computeVerdict(done(ok("content_analysis", { risk_level: "low", findings: [] })));
  assert.equal(v.level, "clean");
});

test("an extension mismatch is suspicious", () => {
  const v = computeVerdict(
    done(ok("file_type", { extension_mismatch: true, extension: ".pdf", description: "Windows executable" }))
  );
  assert.equal(v.level, "suspicious");
  assert.match(v.reasons[0].summary, /Windows executable.*\.pdf/);
});

test("hash reputation and YARA in the static report", () => {
  assert.equal(
    computeVerdict(done(ok("static_analysis", { hash_reputation: { status: "match", source: "feed" } }))).level,
    "malicious"
  );
  assert.equal(
    computeVerdict(done(ok("static_analysis", { yara: { status: "completed", matches: [{ rule: "Injector" }] } }))).level,
    "suspicious"
  );
  assert.equal(computeVerdict(done(ok("static_analysis", { yara: { status: "completed", matches: [] } }))).level, "clean");
  // YARA that couldn't run is not a check.
  assert.equal(computeVerdict(done(ok("static_analysis", { yara: { status: "missing_rules", matches: [] } }))).level, "unknown");
});

test("behavioral ML: trained classifier is malicious, heuristic is suspicious", () => {
  const trained = computeVerdict(
    done(ok("behavioral_ml", { malicious: true, prediction_source: "trained_model", risk_score: 0.91 }))
  );
  assert.equal(trained.level, "malicious");
  assert.match(trained.reasons[0].summary, /0\.91/);
  const heuristic = computeVerdict(done(ok("behavioral_ml", { malicious: true, prediction_source: "heuristic" })));
  assert.equal(heuristic.level, "suspicious");
  const highRisk = computeVerdict(done(ok("behavioral_ml", { malicious: false, risk_level: "high" })));
  assert.equal(highRisk.level, "suspicious");
  assert.equal(computeVerdict(done(ok("behavioral_ml", { malicious: false, risk_level: "low" }))).level, "clean");
});

test("advisory behavioral scores never set a scan verdict", () => {
  const advisory = ok("behavioral_ml", {
    advisory_only: true, malicious: true, prediction_source: "trained_model", risk_score: 0.91,
  });
  assert.equal(computeVerdict(done(advisory)).level, "unknown");
  assert.equal(computeVerdict(done(ok("content_analysis", { risk_level: "none" }), advisory)).level, "clean");
  assert.equal(computeVerdict(done(ok("signature", { matched: true }), advisory)).level, "malicious");
  const v = computeVerdict(done(ok("content_analysis", { risk_level: "none" }), advisory));
  assert.deepEqual(v.checked, ["content_analysis"]);
  assert.deepEqual(v.advisory, ["behavioral_ml"]);
  const only = computeVerdict(done(advisory));
  assert.deepEqual(only.checked, []);
  assert.match(only.reasons[0].summary, /advisory/i);
});

test("a sandbox skipped for an unrunnable file type is unavailable, not checked", () => {
  const v = computeVerdict(done(
    ok("file_type", { format: "shell", category: "script" }),
    ok("content_analysis", { risk_level: "high", findings: [{ id: "x", severity: "high", description: "Downloads and runs code" }] }),
    ok("sandbox", { status: "skipped", reason: "not_runnable_in_windows_sandbox", format: "shell" }),
    ok("behavioral_ml", { status: "unavailable", reason: "not_runnable_in_windows_sandbox" })
  ));
  assert.equal(v.level, "suspicious");
  assert.deepEqual(v.unavailable, ["sandbox", "behavioral_ml"]);
  assert.ok(!v.checked.includes("sandbox"));
});

test("the worst signal wins and reasons are sorted worst first", () => {
  const v = computeVerdict(
    done(
      ok("file_type", { extension_mismatch: true, extension: ".txt" }),
      ok("signature", { matched: true }),
      ok("content_analysis", { risk_level: "none" })
    )
  );
  assert.equal(v.level, "malicious");
  assert.deepEqual(v.reasons.map((r) => r.level), ["malicious", "suspicious"]);
});

test("the latest result per stage determines the verdict after a retry", () => {
  const verdict = computeVerdict(done(
    ok("static_analysis", { yara: { status: "completed", matches: [{ rule: "Old finding" }] } }),
    ok("static_analysis", { yara: { status: "completed", matches: [] } }),
  ));
  assert.equal(verdict.level, "clean");
  assert.deepEqual(verdict.checked, ["static_analysis"]);
});

test("historical PDF behavioral scores do not set the verdict", () => {
  const verdict = computeVerdict(done(
    ok("file_type", { format: "pdf" }),
    ok("content_analysis", { risk_level: "none", findings: [] }),
    ok("behavioral_ml", { malicious: true, prediction_source: "trained_model", risk_score: .631 }),
  ));
  assert.equal(verdict.level, "clean");
  assert.deepEqual(verdict.unavailable, ["behavioral_ml"]);
});

test("failed stages are listed as unavailable and ignored; llm is not counted", () => {
  const v = computeVerdict(
    done(ok("signature", { matched: false }), failed("sandbox"), failed("behavioral_ml"), ok("llm", { explanation: "x" }))
  );
  assert.equal(v.level, "unknown");
  assert.deepEqual(v.unavailable, ["sandbox", "behavioral_ml"]);
  assert.deepEqual(v.checked, ["signature"]);
});

test("a failed job still gets a verdict from what finished", () => {
  const v = computeVerdict({ status: "failed", results: [ok("signature", { matched: true })] });
  assert.equal(v.level, "malicious");
});

// ---- through the API -------------------------------------------------------

test("API: an EICAR upload comes back with a malicious verdict", async () => {
  const res = await request(app).post("/api/samples?wait=true").attach("file", Buffer.from(EICAR, "latin1"), "eicar.com");
  assert.equal(res.status, 201);
  assert.equal(res.body.verdict.level, "malicious");
  assert.equal(res.body.verdict.reasons[0].stage, "signature");
});

test("API: the verdict is null right after a queued upload, and set once it finishes", async () => {
  const res = await request(app).post("/api/samples").attach("file", fixture);
  assert.equal(res.status, 202);
  assert.equal(res.body.verdict, null);
  let view;
  for (let i = 0; i < 100; i++) {
    view = (await request(app).get(`/api/samples/${res.body.sample_id}`)).body;
    if (view.status === "completed" || view.status === "failed") break;
    await new Promise((r) => setTimeout(r, 50));
  }
  assert.ok(view.verdict, "verdict set after the scan finished");
  assert.ok(["unknown", "clean", "suspicious", "malicious"].includes(view.verdict.level));
});

test("API: history entries carry a verdict too", async () => {
  const res = await request(app).get("/api/samples?limit=5");
  assert.equal(res.status, 200);
  for (const s of res.body.samples) assert.ok("verdict" in s);
});
