"use strict";

const express = require("express");
const http = require("node:http");
const fs = require("node:fs/promises");
const config = require("../config");
const db = require("../db");
const { runPythonJson } = require("../stages/pythonStage");
const { readOperationalLease, readRenewalStatus } = require("../stages/readinessLease");
const router = express.Router();
const bootId = require("node:crypto").randomUUID();
function release() {
  return { id: process.env.RELEASE_ID || process.env.DEPLOYED_SHA || "development", base_commit: process.env.DEPLOYED_SHA || null,
    archive_sha256: process.env.RELEASE_ARCHIVE_SHA256 || null, uncommitted: process.env.RELEASE_UNCOMMITTED === "true" };
}

router.get("/health", (req, res) => {
  res.json({ status: "ok", service: "sentinel-backend", revision: release().id, release: release(), boot_id: bootId });
});

function parserReady(socketPath) {
  return new Promise((resolve) => {
    const req = http.get({socketPath, path: "/health", timeout: 3000}, (response) => {
      let body = "";
      response.on("data", (chunk) => { body += chunk; if (body.length > 4096) req.destroy(); });
      response.on("end", () => {
        try { const result = JSON.parse(body); resolve(response.statusCode === 200 && (result.ready === true || result.status === "ready")); }
        catch (_) { resolve(false); }
      });
    });
    req.on("timeout", () => req.destroy());
    req.on("error", () => resolve(false));
    req.on("close", () => resolve(false));
  });
}

let modelHealth = { at: 0, value: null, pending: null };
async function modelReady() {
  if (!config.unifiedMlModelPath) return { ready: false, status: "unavailable", reason: "No approved model trained on paired labeled static and dynamic evidence is installed.", reason_code: "MODEL_MISSING" };
  if (modelHealth.value && Date.now() - modelHealth.at < 30000) return modelHealth.value;
  if (!modelHealth.pending) modelHealth.pending = (async () => {
    try {
      const result = await runPythonJson({ pythonPath: config.pythonPath, scriptPath: config.unifiedMlScriptPath,
        args: ["--health", "--model", config.unifiedMlModelPath, "--sha256", config.unifiedMlModelSha256], input: {},
        timeoutMs: 5000, providerCredentials: false });
      modelHealth.value = { ready: result.status === "ready", status: result.status, reason: result.reason || null, reason_code: result.reason_code || null };
    } catch (_) { modelHealth.value = { ready: false, status: "unavailable", reason: "The combined model runtime failed its readiness check.", reason_code: "MODEL_CHECK_FAILED" }; }
    modelHealth.at = Date.now(); modelHealth.pending = null; return modelHealth.value;
  })();
  return modelHealth.pending;
}

router.get("/ready", async (req, res) => {
  const checks = { database: false, storage: false, staticParser: false };
  try { checks.database = Boolean(await db.get("SELECT 1 AS ok")); } catch (_) { /* report down */ }
  try { await fs.access(config.uploadDir, fs.constants.W_OK); checks.storage = true; } catch (_) { /* report down */ }
  checks.staticParser = process.env.STATIC_ANALYZER_SOCKET ? await parserReady(process.env.STATIC_ANALYZER_SOCKET) : !config.production;
  const ready = checks.database && checks.storage;
  const operational = { authority: "signed_operational_lease", valid: false, generation: null, expires_at: null,
    error_code: config.sandboxQualificationSha256 ? "READINESS_UNAVAILABLE" : "QUALIFICATION_NOT_CONFIGURED", renewal: readRenewalStatus() };
  if (config.sandboxQualificationSha256) {
    try {
      const lease = readOperationalLease({ qualificationSha256: config.sandboxQualificationSha256, publicKeySha256: config.sandboxReadinessPublicKeySha256 });
      Object.assign(operational, { valid: true, generation: lease.generation, expires_at: lease.expires_at, error_code: null });
    } catch (error) {
      operational.error_code = error.code || "READINESS_UNAVAILABLE";
      operational.generation = error.details?.generation ?? null; operational.expires_at = error.details?.expires_at ?? null;
    }
  }
  const dependencies = {
    static_analysis: { ready: checks.staticParser, status: checks.staticParser ? "ready" : "unavailable", reason: checks.staticParser ? null : "The isolated static parser is unavailable." },
    sandbox: { ready: false, status: config.sandboxUrl && config.sandboxEnabled ? "configured_unverified" : "unavailable",
      reason: config.sandboxUrl && config.sandboxEnabled ? "Windows readiness is verified by the private controller before each dispatch." : "Windows execution is disabled pending containment and collection acceptance." },
    unified_ml: await modelReady(),
    llm: { ready: false, status: config.llmDir && process.env.GROQ_API_KEY ? "configured_unverified" : "unavailable",
      reason: config.llmDir && process.env.GROQ_API_KEY ? "Groq is configured; provider reachability is checked during report generation." : "The report provider is not configured." },
  };
  if (config.sandboxQualificationSha256 && config.sandboxEnabled) {
    dependencies.sandbox.status = operational.valid ? "local_lease_validated" : "waiting_for_readiness";
    dependencies.sandbox.reason = operational.valid ? "Local signed lease is valid; authenticated controller equality is checked before dispatch." : "Submissions remain queued while operational readiness is renewed.";
  }
  res.status(ready ? 200 : 503).json({ready, application_ready: ready, service: "sentinel-backend", revision: release().id, release: release(), checks, dependencies, readiness: operational,
    capabilities: {google: Boolean(config.googleClientId && config.googleClientSecret), groq: Boolean(config.llmDir && process.env.GROQ_API_KEY),
      sandbox: dependencies.sandbox.status, unifiedMl: dependencies.unified_ml.status}});
});

module.exports = router;
