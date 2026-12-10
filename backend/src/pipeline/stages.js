"use strict";

/**
 * The pipeline, as an ordered list of stages. A job runs every stage whose
 * `appliesTo` includes the sample's submission_type, in this order.
 *
 * To wire in a new stage (static ML, sandbox, behavioral ML, LLM), add an
 * object here -- nothing else in the queue, the routes or the database needs
 * to change:
 *
 *   {
 *     name: "sandbox",                    // stored in results.stage
 *     appliesTo: ["file", "link"],
 *     async run(sample, ctx) { ... }      // ctx.reports has earlier stages' reports
 *   }
 *
 * `run` returns { report, signatureMatch? }. Throwing marks only this stage
 * as failed (use an error with a `.code`, like AnalyzerError/StageHttpError);
 * later stages still run, because one team's stage being down should not
 * hide another's result.
 */

const config = require("../config");
const { runAnalyzer } = require("../analyzer/runAnalyzer");
const { getCatalog } = require("../signatures/catalog");
const learnedSignatures = require("../store/signatureStore");
const { detonate } = require("../stages/sandboxClient");
const { callStage } = require("../stages/httpStage");
const { toMlReport, checkSandboxResponse } = require("../adapters/sandboxToMl");
const { runPythonJson } = require("../stages/pythonStage");
const { buildLlmInput } = require("../adapters/llmInput");
const { computeVerdict } = require("./verdict");

const signatureStage = {
  name: "signature",
  appliesTo: ["file", "link"],
  async run(sample) {
    const catalog = getCatalog();
    const match =
      sample.submission_type === "link" ? catalog.matchUrl(sample.submitted_url) :
        (catalog.matchHash(sample.sha256) || await learnedSignatures.matchHash(sample.sha256));
    return {
      signatureMatch: Boolean(match),
      report: {
        matched: Boolean(match),
        checked: sample.submission_type === "link" ? "url" : "sha256",
        match: match || null,
      },
    };
  },
};

// Formats the PE analyzer (malware_detection/analyze.py) understands.
const PE_FORMATS = new Set(["pe", "dos", "dos_com"]);

// Identifies what an upload really is from its bytes (scripts/content_analyze.py
// detect): { category, format, description, extension, extension_mismatch,
// warnings[], risk_level, ... }. Runs first so later stages can route on it.
function createFileTypeStage({ pythonPath, scriptPath, timeoutMs, runFn = runPythonJson }) {
  return {
    name: "file_type",
    appliesTo: ["file"],
    async run(sample) {
      const report = await runFn({
        pythonPath,
        scriptPath,
        args: ["detect"],
        input: { path: sample.stored_path, filename: sample.original_filename || null },
        timeoutMs,
      });
      return { report };
    },
  };
}

// Static analysis for everything that is not a PE: Office macros and remote
// templates, PDF JavaScript, suspicious script/source patterns, archive
// contents (recursively), shortcuts, web pages (scripts/content_analyze.py
// analyze). Evidence with a severity per finding, not a verdict.
function createContentAnalysisStage({ pythonPath, scriptPath, timeoutMs, runFn = runPythonJson }) {
  return {
    name: "content_analysis",
    appliesTo: ["file"],
    shouldRun(sample, ctx) {
      const fileType = ctx.reports.file_type;
      return Boolean(fileType) && !PE_FORMATS.has(fileType.format);
    },
    async run(sample) {
      const report = await runFn({
        pythonPath,
        scriptPath,
        args: ["analyze"],
        input: { path: sample.stored_path, filename: sample.original_filename || null },
        timeoutMs,
      });
      return { report };
    },
  };
}

// Score the detected file type with its matching static model.
function createStaticMlStage({ pythonPath, scriptPath, timeoutMs, peModelPath, contentModelPath, pdfModelPath, scriptModelPaths = {}, runFn = runPythonJson }) {
  return {
    name: "static_ml",
    appliesTo: ["file"],
    async run(sample, ctx) {
      const report = await runFn({
        pythonPath, scriptPath,
        input: {
          file_type: ctx.reports.file_type || null,
          static_analysis: ctx.reports.static_analysis || null,
          content_analysis: ctx.reports.content_analysis || null,
          sample_path: sample.stored_path,
          pe_model_path: peModelPath || null,
          content_model_path: contentModelPath || null,
          pdf_model_path: pdfModelPath || null,
          script_model_path: scriptModelPaths[ctx.reports.file_type?.format] || null,
        },
        timeoutMs,
      });
      return { report };
    },
  };
}

// The static analyzer (malware_detection/analyze.py, or the mock) extracts PE
// features. It is the input the static ML stage will score, not a verdict.
// It runs for PEs, and for files nobody recognized (as before file types were
// detected); a PDF, script, archive etc. goes to content_analysis instead. If
// the file_type stage is off or failed, it runs for every file, as it used to.
const staticAnalysisStage = {
  name: "static_analysis",
  appliesTo: ["file"],
  shouldRun(sample, ctx) {
    const fileType = ctx.reports.file_type;
    return !fileType || PE_FORMATS.has(fileType.format) ||
      (fileType.category === "unknown" && !(fileType.format === "text" && fileType.extension === ".txt"));
  },
  async run(sample) {
    return { report: await runAnalyzer(sample.stored_path) };
  },
};

// File types the team's Windows sandbox VM can't run: Unix shell scripts,
// Linux/macOS/Android programs, uncompiled source code and plain text.
// Detonating them only records the VM's own background activity, which
// behavioral ML would then score as if it were the file's behavior.
const SANDBOX_UNRUNNABLE_FORMATS = new Set(["shell", "elf", "macho", "apk", "text"]);
const SANDBOX_UNRUNNABLE_REASON = "not_runnable_in_windows_sandbox";

function sandboxCanRun(fileType) {
  if (!fileType) return true;
  return !SANDBOX_UNRUNNABLE_FORMATS.has(fileType.format) && fileType.category !== "source";
}

// Detonates the uploaded file in the team's sandbox VM
// (dynamic_telemetry/api.py) and stores its raw response. Files only: the
// sandbox can't render links yet (Week 8 in the plan).
function createSandboxStage({ url, detonationSeconds, timeoutMs, detonateFn = detonate }) {
  return {
    name: "sandbox",
    appliesTo: ["file"],
    async run(sample, ctx = { reports: {} }) {
      const fileType = ctx.reports?.file_type;
      if (!sandboxCanRun(fileType)) {
        return { report: { status: "skipped", reason: SANDBOX_UNRUNNABLE_REASON, format: fileType.format } };
      }
      const response = await detonateFn(url, sample.stored_path, {
        filename: sample.original_filename || undefined,
        detonationSeconds,
        timeoutMs,
      });
      // Fail here, not in behavioral_ml, if the run produced no usable
      // telemetry (e.g. the Sysmon log never came back from the VM).
      checkSandboxResponse(response);
      return { report: response };
    },
  };
}

// Scores the sandbox telemetry with the ML team's service
// (ML/predict.py --serve), via the adapter in src/adapters/sandboxToMl.js.
function createBehavioralMlStage({ url, timeoutMs, advisoryOnly = false, callFn = callStage }) {
  return {
    name: "behavioral_ml",
    appliesTo: ["file"],
    async run(sample, ctx) {
      if (ctx.reports.file_type?.format === "pdf") {
        return { report: { status: "unavailable", reason: "pdf_behavioral_model_unvalidated" } };
      }
      const sandboxReport = ctx.reports.sandbox;
      if (sandboxReport?.status === "skipped") {
        return { report: { status: "unavailable", reason: sandboxReport.reason } };
      }
      if (!sandboxReport) {
        const err = new Error("No sandbox report to score (the sandbox stage did not complete)");
        err.code = "NO_SANDBOX_REPORT";
        throw err;
      }
      const { report: mlInput, notes } = toMlReport(sandboxReport);
      const result = await callFn(url, mlInput, { timeoutMs });
      return { report: { ...result, advisory_only: advisoryOnly, input_summary: mlInput.summary, adapter_notes: notes } };
    },
  };
}

// Runs last: hands every earlier report to the LLM/Threat Intelligence
// component (llm-threat-intelligence/) through scripts/llm_bridge.py, which
// returns threat-intel results for the sample's indicators and the prompt
// built from the evidence. Stages that failed or didn't run are passed as {}.
function createLlmStage({ pythonPath, bridgePath, llmDir, timeoutMs, runFn = runPythonJson }) {
  return {
    name: "llm",
    appliesTo: ["file", "link"],
    async run(sample, ctx) {
      const { report, indicators } = buildLlmInput(sample, ctx.reports);
      const results = ctx.results || [];
      report.overall_verdict = computeVerdict({ status: "completed", results });
      report.stage_statuses = Object.fromEntries(results.map(result => [result.stage, result.status]));
      const result = await runFn({
        pythonPath,
        scriptPath: bridgePath,
        args: [llmDir],
        input: { report, indicators },
        timeoutMs,
      });
      const stagesUsed = Object.keys(ctx.reports).filter((name) => ctx.reports[name] != null);
      return { report: { ...result, indicators, stages_used: stagesUsed } };
    },
  };
}

// Still to come: static_ml (FR03) after static_analysis.
const stages = [signatureStage];

// File type detection and content analysis are on unless
// CONTENT_ANALYZER_PATH is set to an empty value.
const contentOptions = config.contentAnalyzerPath && {
  pythonPath: config.pythonPath,
  scriptPath: config.contentAnalyzerPath,
  timeoutMs: config.contentAnalyzerTimeoutMs,
};
if (contentOptions) stages.push(createFileTypeStage(contentOptions));
stages.push(staticAnalysisStage);
if (contentOptions) stages.push(createContentAnalysisStage(contentOptions));
stages.push(createStaticMlStage({
  pythonPath: config.pythonPath,
  scriptPath: config.staticMlScriptPath,
  timeoutMs: config.staticMlTimeoutMs,
  peModelPath: config.staticPeModelPath,
  contentModelPath: config.staticContentModelPath,
  pdfModelPath: config.staticPdfModelPath,
  scriptModelPaths: config.staticScriptModelPaths,
}));

// The sandbox and behavioral ML stages use the team's sandbox VM by default
// (see config.js); SANDBOX_URL=off skips them, so the backend still runs (and
// its tests, which set it to off, still pass) without the sandbox VM.
if (config.sandboxUrl) {
  stages.push(
    createSandboxStage({
      url: new URL("/detonate", config.sandboxUrl).href,
      detonationSeconds: config.sandboxDetonationSeconds,
      timeoutMs: config.sandboxTimeoutMs,
    }),
    createBehavioralMlStage({
      url: config.behavioralMlUrl, timeoutMs: config.behavioralMlTimeoutMs,
      advisoryOnly: config.behavioralMlAdvisory,
    })
  );
}

// The LLM stage is off unless LLM_DIR points at llm-threat-intelligence/.
if (config.llmDir) {
  stages.push(
    createLlmStage({
      pythonPath: config.pythonPath,
      bridgePath: config.llmBridgePath,
      llmDir: config.llmDir,
      timeoutMs: config.llmTimeoutMs,
    })
  );
}

module.exports = {
  stages,
  signatureStage,
  staticAnalysisStage,
  createFileTypeStage,
  createContentAnalysisStage,
  createStaticMlStage,
  PE_FORMATS,
  createSandboxStage,
  createBehavioralMlStage,
  sandboxCanRun,
  SANDBOX_UNRUNNABLE_REASON,
  createLlmStage,
};
