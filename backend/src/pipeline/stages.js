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
const { runAnalyzer, runIsolatedAnalyzer } = require("../analyzer/runAnalyzer");
const { getCatalog } = require("../signatures/catalog");
const learnedSignatures = require("../store/signatureStore");
const { detonate } = require("../stages/sandboxClient");
const { checkSandboxResponse } = require("../adapters/sandboxToMl");
const { runPythonJson } = require("../stages/pythonStage");
const { buildLlmInput } = require("../adapters/llmInput");
const { analysisRunId } = require("./contract");
const store = require("../store/sampleStore");
const { lookupHash } = require("../stages/hashReputation");

const sandboxJobId = analysisRunId;

const signatureStage = {
  name: "signature",
  appliesTo: ["file", "link"],
  async run(sample) {
    const catalog = getCatalog();
    const match =
      sample.submission_type === "link" ? catalog.matchUrl(sample.submitted_url) :
        (catalog.matchHash(sample.sha256) || await learnedSignatures.matchHash(sample.sha256));
    const reputation = sample.submission_type === "file" ? await lookupHash(sample.sha256) :
      { status: "unavailable", code: "REPUTATION_URL_UNSUPPORTED", provider: null, interpretation: "Only file SHA-256 reputation is queried; URL catalog evidence is limited." };
    return {
      status: ["found", "not_found"].includes(reputation.status) ? "complete" : "unavailable",
      retryable: reputation.retryable === true, code: reputation.code,
      reason: reputation.status === "unavailable" ? "Live hash reputation is unavailable; catalog evidence alone is not complete reputation coverage." : null,
      signatureMatch: Boolean(match),
      report: {
        catalog_check_complete: true,
        reputation,
        matched: Boolean(match),
        checked: sample.submission_type === "link" ? "url" : "sha256",
        match: match || null,
        interpretation: match ? "Catalog match observed; review the recorded source." : "Not found in this catalog. This is not a clean or benign verdict.",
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
      const report = config.staticAnalyzerSocket || config.production
        ? await runIsolatedAnalyzer(sample.stored_path, "/detect", sample.original_filename || "")
        : await runFn({
        pythonPath,
        scriptPath,
        args: ["detect"],
        providerCredentials: false,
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
      const report = config.staticAnalyzerSocket || config.production
        ? await runIsolatedAnalyzer(sample.stored_path, "/content", sample.original_filename || "")
        : await runFn({
        pythonPath,
        scriptPath,
        args: ["analyze"],
        providerCredentials: false,
        input: { path: sample.stored_path, filename: sample.original_filename || null },
        timeoutMs,
      });
      return { report };
    },
  };
}

// Score the report matching the detected file modality. PE and content models
// have independent feature schemas and artifacts.
function createStaticMlStage({ pythonPath, scriptPath, timeoutMs, peModelPath, contentModelPath, runFn = runPythonJson }) {
  return {
    name: "static_ml",
    appliesTo: ["file"],
    async run(sample, ctx) {
      const report = await runFn({
        pythonPath, scriptPath,
        providerCredentials: false,
        input: {
          file_type: ctx.reports.file_type || null,
          static_analysis: ctx.reports.static_analysis || null,
          content_analysis: ctx.reports.content_analysis || null,
          pe_model_path: peModelPath || null,
          content_model_path: contentModelPath || null,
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
    return !fileType || PE_FORMATS.has(fileType.format) || fileType.category === "unknown";
  },
  async run(sample, ctx) {
    const report = await runAnalyzer(sample.stored_path);
    if (report.sha256 !== sample.sha256) throw Object.assign(new Error("Static evidence hash does not match the submitted sample."), { code: "HASH_MISMATCH" });
    if (!sample.native_v3_preview && config.unifiedMlMode !== "native-v3") delete report.managed_metadata;
    return { report: { ...report, evidence_binding: { sha256: sample.sha256, run_id: sandboxJobId(ctx.job.id) } } };
  },
};

// Detonates the uploaded file in the team's sandbox VM
// (dynamic_telemetry/api.py) and stores its raw response. Files only: the
// sandbox can't render links yet (Week 8 in the plan).
function createSandboxStage({ url, detonationSeconds, timeoutMs, token = config.sandboxToken,
  acceptanceSha256 = config.sandboxAcceptanceSha256, capacity = config.sandboxCapacity,
  qualificationSha256 = config.sandboxQualificationSha256, publicKeySha256 = config.sandboxReadinessPublicKeySha256,
  requireProof = config.sandboxEnabled, detonateFn = detonate }) {
  return {
    name: "sandbox",
    appliesTo: ["file"],
    async run(sample, ctx = {}) {
      const jobId = sandboxJobId(ctx.job?.id ?? sample.id);
      let response;
      try {
        response = await detonateFn(url, sample.stored_path, {
        filename: sample.original_filename || undefined,
        detonationSeconds,
        timeoutMs,
        token,
        jobId,
        sha256: sample.sha256,
        requireReady: requireProof,
        acceptanceSha256,
        qualificationSha256, publicKeySha256,
        observeReadiness: store.observeReadiness,
        onDispatchIntent: ctx.job?.lease_owner ? admission => store.recordDispatchIntent(ctx.job, admission) : undefined,
        capacity,
      });
      } catch (err) {
        // Only a pre-dispatch readiness rejection proves no guest was started.
        if (requireProof && !err.beforeDispatch) err.quarantine = true;
        throw err;
      }
      // Fail here, before unified_ml, if the run produced no usable
      // telemetry (e.g. the Sysmon log never came back from the VM).
      try {
        checkSandboxResponse(response, requireProof ? { jobId, sha256: sample.sha256 } : undefined);
      } catch (err) {
        if (requireProof && response?.cleanup?.status !== "complete") err.quarantine = true;
        throw err;
      }
      return { report: { ...response, evidence_binding: { sha256: sample.sha256, run_id: jobId } } };
    },
  };
}

function createUnifiedMlStage({ runFn = runPythonJson, mode = config.unifiedMlMode,
  modelPath = ["experimental", "native-v3"].includes(mode) ? config.experimentalMlModelPath : config.unifiedMlModelPath,
  modelSha256 = ["experimental", "native-v3"].includes(mode) ? config.experimentalMlModelSha256 : config.unifiedMlModelSha256,
  timeoutMs = config.unifiedMlTimeoutMs } = {}) {
  return { name: "unified_ml", appliesTo: ["file"], dependencies: ["static_analysis", "sandbox"],
    async run(sample, ctx) {
      if (!["validated", "experimental", "native-v3"].includes(mode)) throw Object.assign(new Error("Invalid ML mode."), { code: "ML_MODE_INVALID" });
      const missing = ["static_analysis", "sandbox"].filter(name => ctx.stageStates[name] !== "complete" || !ctx.reports[name]);
      const nativeV3 = mode === "native-v3";
      const absent = (code, reason) => ({ status: "unavailable", reason, code, report: { status: "unavailable", reason_code: code, reason,
        ...(nativeV3 ? { mode: "experimental", security_verdict_eligible: false } : {}),
        verdict: null, score: null, score_meaning: "Uncalibrated Random Forest score for label 1 within the recorded model scope, when available.",
        schema_version: "cfd-static-dynamic-rf-v2", model_version: nativeV3 ? "thcrull-native-v3-supplement02-rf-fixed" : null, threshold: null,
        input_completeness: { complete: false, missing }, limitations: ["Incomplete evidence is never replaced by zero-valued features."] } });
      if (missing.length) return absent("INPUTS_INCOMPLETE", `Unified classification requires complete ${missing.join(" and ")} evidence from this run.`);
      const runId = sandboxJobId(ctx.job.id);
      for (const name of ["static_analysis", "sandbox"]) {
        const binding = ctx.reports[name].evidence_binding;
        if (binding?.sha256 !== sample.sha256 || binding?.run_id !== runId) return absent("IDENTITY_MISMATCH", "Static and dynamic evidence are not bound to the same sample and run.");
      }
      const result = await runFn({ pythonPath: config.pythonPath, scriptPath: config.unifiedMlScriptPath,
        args: ["--model", modelPath, "--sha256", modelSha256, "--mode", mode], timeoutMs, providerCredentials: false,
        input: { schema_version: "cfd-unified-input-v1", sha256: sample.sha256, run_id: runId,
          static: { sha256: sample.sha256, run_id: runId, report: ctx.reports.static_analysis },
          dynamic: { sha256: sample.sha256, run_id: runId, report: ctx.reports.sandbox } } });
      if (nativeV3) {
        if (result?.status === "unavailable" && result.score === null && result.verdict === null) {
          const out = absent(result.reason_code, result.reason);
          out.report.input_completeness = result.input_completeness;
          return out;
        }
        const e = result?.experimental_result;
        if (result?.status !== "partial" || result.mode !== "experimental" || result.inference_status !== "complete" ||
            result.model_version !== "thcrull-native-v3-supplement02-rf-fixed" || result.artifact_sha256 !== modelSha256 ||
            result.security_verdict_eligible !== false || result.score !== null || result.verdict !== null ||
            result.input_completeness?.complete !== true || result.sha256 !== sample.sha256 || result.run_id !== runId ||
            !Array.isArray(result.feature_vector) || result.feature_vector.length !== 18 || !result.feature_vector.every(Number.isFinite) ||
            !Number.isFinite(e?.score) || e.score < 0 || e.score > 1 || e.threshold !== 0.62 || e.prediction !== Number(e.score >= e.threshold))
          return absent("ML_RESULT_INVALID", "Native v3 returned an incompatible result.");
        return { status: "partial", reason: result.reason, report: result };
      }
      if (mode === "experimental" && result?.status === "partial") {
        const e = result.experimental_result;
        if (result.mode !== "experimental" || result.inference_status !== "complete" || result.measurement_transfer !== "unvalidated" ||
            result.model_quality !== "experimental" || result.validated_ml_status !== "unavailable" || result.security_verdict_eligible !== false ||
            result.verdict !== null || result.score !== null || result.sha256 !== sample.sha256 || result.run_id !== runId ||
            result.artifact_sha256 !== modelSha256 || result.input_completeness?.complete !== true || !result.model_version ||
            ![0,1].includes(e?.prediction) || !Number.isFinite(e?.score) || e.score < 0 || e.score > 1 || e.threshold !== 0.5 ||
            !Array.isArray(result.feature_vector) || result.feature_vector.length !== 5 || !result.feature_vector.every(Number.isFinite) ||
            !Array.isArray(result.limitations) || !result.limitations.length)
          throw Object.assign(new Error("Experimental inference result is invalid."), { code: "ML_RESULT_INVALID" });
        return { status: "partial", reason: result.reason, report: result };
      }
      if (mode === "experimental" && result?.status === "complete") throw Object.assign(new Error("Experimental ML cannot emit a validated verdict."), { code: "ML_RESULT_INVALID" });
      if (!["complete", "unavailable"].includes(result?.status) || result.schema_version !== "cfd-static-dynamic-rf-v2")
        throw Object.assign(new Error("Unified model returned an unsupported response."), { code: "ML_SCHEMA_MISMATCH" });
      if (result.status === "complete" && (result.sha256 !== sample.sha256 || result.run_id !== runId ||
          !["benign", "malicious"].includes(result.verdict) || !Number.isFinite(result.score) || result.score < 0 || result.score > 1 ||
          result.input_completeness?.complete !== true || !result.model_version || result.artifact_sha256 !== modelSha256 ||
          !["general_malware", "ransomware_focused"].includes(result.model_scope) || !Number.isFinite(result.threshold) || result.threshold <= 0 || result.threshold >= 1))
        throw Object.assign(new Error("Unified model result identity or completeness is invalid."), { code: "ML_RESULT_INVALID" });
      if (result.status === "unavailable" && (result.score !== null || result.verdict !== null))
        throw Object.assign(new Error("An unavailable model cannot emit a verdict."), { code: "ML_RESULT_INVALID" });
      return { status: result.status, report: result };
    } };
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
      const { report, indicators } = buildLlmInput(sample, ctx.reports, ctx.stageStates);
      const result = await runFn({
        pythonPath,
        scriptPath: bridgePath,
        args: [llmDir],
        input: { report, indicators },
        timeoutMs,
      });
      const stagesUsed = Object.keys(ctx.reports).filter((name) => ctx.reports[name] != null);
      return { status: result.explanation_status === "error" ? "failed" :
        ["skipped", "not_generated"].includes(result.explanation_status) ? "unavailable" : "complete",
        reason: result.explanation_error || (["skipped", "not_generated"].includes(result.explanation_status) ? "Report generation provider is unavailable." : null),
        retryable: result.retryable === true, code: result.explanation_error || null,
        report: { ...result, indicators, stages_used: stagesUsed } };
    },
  };
}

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
}));
const unavailable = (name, reason, appliesTo = ["file"]) => ({ name, appliesTo, run: async () => ({ status: "unavailable", report: { available: false, reason } }) });

// Windows execution remains explicitly disabled until containment is accepted.
if (config.sandboxUrl && config.sandboxEnabled) {
  stages.push(
    createSandboxStage({
      url: new URL("/detonate", config.sandboxUrl).href,
      detonationSeconds: config.sandboxDetonationSeconds,
      timeoutMs: config.sandboxTimeoutMs,
    })
  );
} else {
  stages.push(unavailable("sandbox", "Windows execution disabled pending containment and collection acceptance."));
}
if (config.unifiedMlMode === "native-v3" && config.publicOrigin !== "https://staging.coinflipdefense.com") {
  throw new Error("Global native v3 scoring requires the private staging origin.");
}
const currentUnifiedStage = createUnifiedMlStage();
const previewUnifiedStage = createUnifiedMlStage({
  mode: "native-v3",
  modelPath: "/opt/cfd-models/native-v3/combined.joblib",
  modelSha256: "68b133b0090d43c676c6f1d1a7320fc1d88ec6b65ffdc8e9ed2c872f8cfb24e0",
});
stages.push({
  ...currentUnifiedStage,
  run(sample, ctx) {
    return (sample.native_v3_preview ? previewUnifiedStage : currentUnifiedStage).run(sample, ctx);
  },
});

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
} else {
  stages.push(unavailable("llm", "Report provider is not configured.", ["file", "link"]));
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
  createUnifiedMlStage,
  createLlmStage,
  sandboxJobId,
};
