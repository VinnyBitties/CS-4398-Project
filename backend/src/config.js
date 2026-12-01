"use strict";

try {
  // Optional: only present once `npm install` has run. Falling back to
  // process.env alone (e.g. in CI or before deps are installed) is fine.
  require("dotenv").config();
} catch (_) {
  /* dotenv not installed yet -- ignore, real env vars still work */
}
const os = require("node:os");
const path = require("node:path");

function resolveFromRoot(p) {
  return path.isAbsolute(p) ? p : path.join(__dirname, "..", p);
}

const config = {
  port: parseInt(process.env.PORT || "3000", 10),
  pythonPath: process.env.PYTHON_PATH || "python3",
  analyzerScriptPath: resolveFromRoot(
    process.env.ANALYZER_SCRIPT_PATH || "./scripts/mock_analyze.py"
  ),
  uploadDir: resolveFromRoot(process.env.UPLOAD_DIR || "./uploads"),
  // Where scans, reports and accounts are stored (src/db.js).
  //   DATABASE_URL set   -> that PostgreSQL server (the team's Azure database)
  //   DATABASE_URL empty -> a local SQLite file at DATABASE_PATH
  databaseUrl: process.env.DATABASE_URL || "",
  // TLS for PostgreSQL. Azure requires it; set DATABASE_SSL=false only for a
  // Postgres running on your own machine.
  databaseSsl: !["0", "false", "no"].includes(String(process.env.DATABASE_SSL || "true").toLowerCase()),
  // Connections this backend keeps open to PostgreSQL. Each teammate's
  // backend opens its own, so keep it small on Azure's smallest tier.
  databasePoolSize: parseInt(process.env.DATABASE_POOL_SIZE || "5", 10),
  databasePath: process.env.DATABASE_PATH === ":memory:" ? ":memory:" : resolveFromRoot(process.env.DATABASE_PATH || "./data/sentinel.db"),
  // Which backend owns a scan job. Uploaded files live on the disk of the
  // backend that received them, so with a shared database each backend only
  // runs its own jobs. Defaults to this computer's name plus the port.
  workerId: process.env.WORKER_ID || `${os.hostname()}:${process.env.PORT || "3000"}`,
  maxUploadBytes: parseInt(process.env.MAX_UPLOAD_BYTES || "26214400", 10), // 25 MiB
  analyzerTimeoutMs: parseInt(process.env.ANALYZER_TIMEOUT_MS || "15000", 10),

  // File type detection and per-type analysis (scripts/content_analyze.py):
  // the `file_type` and `content_analysis` stages. Gives Office, PDF, script,
  // source-code, archive, shortcut and web uploads their own analysis instead
  // of failing the PE analyzer. Runs with PYTHON_PATH; standard library only.
  // Set CONTENT_ANALYZER_PATH to an empty value to turn both stages off.
  contentAnalyzerPath:
    process.env.CONTENT_ANALYZER_PATH === ""
      ? ""
      : resolveFromRoot(process.env.CONTENT_ANALYZER_PATH || "./scripts/content_analyze.py"),
  contentAnalyzerTimeoutMs: parseInt(process.env.CONTENT_ANALYZER_TIMEOUT_MS || "30000", 10),
  // Static ML scores the PE analyzer report or the file_type/content_analysis
  // reports with separate model artifacts. Missing models return unavailable.
  staticMlScriptPath: resolveFromRoot(process.env.STATIC_ML_SCRIPT_PATH || "../ML/static_predict.py"),
  staticPeModelPath: resolveFromRoot(process.env.STATIC_PE_MODEL || "../ML/models/static_pe.joblib"),
  staticContentModelPath: resolveFromRoot(process.env.STATIC_CONTENT_MODEL || "../ML/models/static_content.joblib"),
  staticMlTimeoutMs: parseInt(process.env.STATIC_ML_TIMEOUT_MS || "15000", 10),
  // Analyzer report contract versions (malware_detection/REPORT_CONTRACT.md)
  // this backend accepts. The backend stores the report and passes it to the
  // dashboard without reading inside it, so the additive 1.1.0 and 1.2.0
  // releases are safe to accept. A new major version must be added here on
  // purpose, after checking what changed.
  supportedSchemaVersions: ["1.0.0", "1.1.0", "1.2.0"],

  // Job queue (src/queue/jobQueue.js). Scans run in the background; this is
  // how many run at once, and how long `?wait=true` holds a request open
  // before falling back to a 202 the client can poll.
  jobConcurrency: parseInt(process.env.JOB_CONCURRENCY || "1", 10),
  queueNamespace: process.env.QUEUE_NAMESPACE || "local-development",
  jobLeaseMs: parseInt(process.env.JOB_LEASE_MS || "45000", 10),
  maxQueuedJobs: parseInt(process.env.MAX_QUEUED_JOBS || "100", 10),
  maxUserJobs: parseInt(process.env.MAX_USER_JOBS || "10", 10),
  maxStoredBytes: parseInt(process.env.MAX_STORED_BYTES || "1073741824", 10),
  minFreeBytes: parseInt(process.env.MIN_FREE_BYTES || "536870912", 10),
  uploadRetentionDays: parseInt(process.env.UPLOAD_RETENTION_DAYS || "7", 10),
  staticAnalyzerSocket: process.env.STATIC_ANALYZER_SOCKET || "",
  sandboxEnabled: process.env.SANDBOX_ENABLED === "true",
  sandboxToken: process.env.SANDBOX_TOKEN || "",
  sandboxAcceptanceSha256: process.env.SANDBOX_ACCEPTANCE_SHA256 || "",
  sandboxQualificationSha256: process.env.SANDBOX_QUALIFICATION_SHA256 || "",
  sandboxReadinessPublicKeySha256: process.env.SANDBOX_READINESS_PUBLIC_KEY_SHA256 || "",
  sandboxCapacity: /^[1-5]$/.test(process.env.SANDBOX_CAPACITY || "") ? Number(process.env.SANDBOX_CAPACITY) : null,
  waitTimeoutMs: parseInt(process.env.WAIT_TIMEOUT_MS || "30000", 10),

  // Signature catalog (src/signatures/catalog.js). The JSON catalog is
  // curated and committed; the hash list is an optional bulk feed (one
  // SHA-256 per line, e.g. a MalwareBazaar export) that is NOT committed.
  signatureCatalogPath: resolveFromRoot(
    process.env.SIGNATURE_CATALOG_PATH || "./signatures/catalog.json"
  ),
  signatureHashlistPath: process.env.SIGNATURE_HASHLIST_PATH
    ? resolveFromRoot(process.env.SIGNATURE_HASHLIST_PATH)
    : null,

  maxUrlLength: parseInt(process.env.MAX_URL_LENGTH || "2048", 10),

  // Sandbox stage (dynamic_telemetry/api.py). Empty = the sandbox and
  // behavioral ML stages are skipped. Base URL only; /detonate is appended.
  sandboxUrl: process.env.SANDBOX_URL || "",
  // How long the sample runs inside the VM (the sandbox's own `timeout`).
  sandboxDetonationSeconds: parseInt(process.env.SANDBOX_DETONATION_SECONDS || "15", 10),
  // Whole HTTP request: revert + detonation + log export and parsing.
  sandboxTimeoutMs: parseInt(process.env.SANDBOX_TIMEOUT_MS || "120000", 10),

  // Behavioral ML stage (ML/predict.py --serve). Runs after the sandbox
  // stage; src/adapters/sandboxToMl.js converts the sandbox's report into
  // the shape the ML service expects.
  behavioralMlUrl: process.env.BEHAVIORAL_ML_URL || "http://127.0.0.1:8000/",
  behavioralMlTimeoutMs: parseInt(process.env.BEHAVIORAL_ML_TIMEOUT_MS || "15000", 10),
  // Canonical classifier: one combined static/dynamic Random Forest. The old
  // behavioral endpoint is retained as legacy configuration, never dispatched.
  unifiedMlScriptPath: resolveFromRoot("../ML/unified_predict.py"),
  unifiedMlModelPath: process.env.UNIFIED_ML_MODEL_PATH || "",
  unifiedMlModelSha256: process.env.UNIFIED_ML_MODEL_SHA256 || "",
  unifiedMlMode: process.env.UNIFIED_ML_MODE || "validated",
  experimentalMlModelPath: process.env.UNIFIED_ML_EXPERIMENTAL_MODEL_PATH || "",
  experimentalMlModelSha256: process.env.UNIFIED_ML_EXPERIMENTAL_MODEL_SHA256 || "",
  unifiedMlTimeoutMs: parseInt(process.env.UNIFIED_ML_TIMEOUT_MS || "15000", 10),

  // LLM / Threat Intelligence stage (llm-threat-intelligence/). Empty = the
  // stage is skipped. Run through scripts/llm_bridge.py with PYTHON_PATH.
  llmDir: process.env.LLM_DIR ? resolveFromRoot(process.env.LLM_DIR) : "",
  llmBridgePath: resolveFromRoot(process.env.LLM_BRIDGE_PATH || "./scripts/llm_bridge.py"),
  llmTimeoutMs: parseInt(process.env.LLM_TIMEOUT_MS || "30000", 10),

  // Accounts and sessions (src/auth, src/routes/auth.js).
  production: process.env.NODE_ENV === "production",
  publicOrigin: process.env.PUBLIC_ORIGIN || "http://localhost:3000",
  // List only the actual connector/reverse-proxy addresses, never a hop count.
  trustedProxies: (process.env.TRUSTED_PROXIES || process.env.TRUST_PROXY || "").split(",").map((s) => s.trim()).filter(Boolean),
  requireAuthentication: process.env.NODE_ENV === "production" || ["1", "true", "yes"].includes(String(process.env.REQUIRE_AUTHENTICATION || "").toLowerCase()),
  googleClientId: process.env.GOOGLE_CLIENT_ID || "",
  googleClientSecret: process.env.GOOGLE_CLIENT_SECRET || "",
  googleCallbackPath: "/api/auth/callback",
  localLoginEnabled: process.env.NODE_ENV !== "production" || process.env.ALLOW_LOCAL_LOGIN === "true",
  // How long a login lasts before the user has to sign in again.
  sessionTtlHours: parseInt(process.env.SESSION_TTL_HOURS || "168", 10), // 7 days
  signatureReviewerUsernames: (process.env.SIGNATURE_REVIEWER_USERNAMES || "")
    .split(",").map(name => name.trim().toLowerCase()).filter(Boolean),
  // Mark the session cookie Secure (HTTPS only). Leave false for local
  // http://localhost development; set true once the site is served over HTTPS.
  cookieSecure: ["1", "true", "yes"].includes(String(process.env.COOKIE_SECURE || "").toLowerCase()),
  // Set false to stop new sign-ups (existing accounts can still log in).
  allowRegistration: !["0", "false", "no"].includes(String(process.env.ALLOW_REGISTRATION || (process.env.NODE_ENV === "production" ? "false" : "true")).toLowerCase()),
  // Failed logins allowed per username + IP before a 15-minute lockout.
  maxFailedLogins: parseInt(process.env.MAX_FAILED_LOGINS || "10", 10),

  // The dashboard (website/). The backend serves it, so the pages and the
  // API share one origin and the session cookie just works. Set to an empty
  // string to turn this off.
  websiteDir: process.env.WEBSITE_DIR === "" ? "" : resolveFromRoot(process.env.WEBSITE_DIR || "../website"),
  // Other origins allowed to call the API with the session cookie, for when
  // the pages are served separately (e.g. VS Code Live Server on :5500).
  corsOrigins: (process.env.CORS_ORIGINS ?? (process.env.NODE_ENV === "production" ? "" : "http://localhost:5500,http://127.0.0.1:5500"))
    .split(",")
    .map((o) => o.trim())
    .filter(Boolean),
};

module.exports = config;
