"use strict";
// No external dependencies and no secret values in diagnostics.
const fs = require("node:fs");
const path = require("node:path");
const { validateConnection } = require("../backend/src/stages/sandboxClient");
const { requireAcceptanceSettings } = require("../backend/src/stages/sandboxReadiness");

function parseEnv(text) {
  const result = {};
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim() || line.trimStart().startsWith("#")) continue;
    const match = /^([A-Z][A-Z0-9_]*)=(.*)$/.exec(line);
    if (!match || Object.hasOwn(result, match[1])) throw new Error("Invalid or duplicate environment entry");
    let value = match[2];
    if (/^["']/.test(value)) {
      if (value.at(-1) !== value[0]) throw new Error("Unterminated environment value");
      value = value.slice(1, -1);
    }
    if (value.includes("\0")) throw new Error("Invalid environment value");
    result[match[1]] = value;
  }
  return result;
}

function validate(env) {
  const errors = [];
  const need = (ok, message) => { if (!ok) errors.push(message); };
  need(env.NODE_ENV === "production", "NODE_ENV must be production");
  need(env.PUBLIC_ORIGIN === "https://app.coinflipdefense.com", "PUBLIC_ORIGIN must match the authorized HTTPS hostname");
  need(env.COOKIE_SECURE === "true", "COOKIE_SECURE must be true");
  need(env.REQUIRE_AUTHENTICATION !== "false", "Anonymous production analysis is forbidden");
  need(env.ALLOW_REGISTRATION === "false", "Public password registration must be disabled");
  need(Boolean(env.TRUSTED_PROXIES) && !/^(true|\*|0\.0\.0\.0\/0|::\/0)$/.test(env.TRUSTED_PROXIES), "TRUSTED_PROXIES requires the exact ingress proxy addresses");
  need(env.CORS_ORIGINS === "" || env.CORS_ORIGINS === env.PUBLIC_ORIGIN, "CORS_ORIGINS must be empty or the public origin");
  need(!env.DATABASE_URL, "This deployment uses a separate persistent SQLite database");
  for (const key of ["DATABASE_PATH", "UPLOAD_DIR"]) {
    need(typeof env[key] === "string" && env[key].startsWith("/data/") && !env[key].split("/").includes(".."), `${key} must be below the private persistent /data mount`);
  }
  need(env.DATABASE_PATH !== env.UPLOAD_DIR, "Database and upload paths must be separate");
  need(env.STATIC_ANALYZER_SOCKET === "/run/cfd-parser/analyzer.sock", "Static analysis must use the isolated parser socket");
  need(!env.ANALYZER_SCRIPT_PATH?.includes("mock"), "Mock analysis cannot be deployed");
  need(/^[1-5]$/.test(env.JOB_CONCURRENCY || ""), "JOB_CONCURRENCY must be an integer from 1 to 5");
  need(/^[a-f0-9]{32}$/.test(env.QUEUE_NAMESPACE || ""), "QUEUE_NAMESPACE must be a stable unique 128-bit runtime identifier");
  need(/^[a-f0-9]{40}$/.test(env.DEPLOYED_SHA || ""), "DEPLOYED_SHA must identify the exported commit");
  if (env.RELEASE_ID) {
    need(/^pending-[a-f0-9]{16}$/.test(env.RELEASE_ID), "Pending release requires an exact artifact identity");
    need(env.RELEASE_UNCOMMITTED === "true", "Pending release must disclose uncommitted source");
    need(/^[a-f0-9]{64}$/.test(env.RELEASE_ARCHIVE_SHA256 || ""), "Pending release requires its archive SHA-256");
  }
  need(Boolean(env.GOOGLE_CLIENT_ID) && Boolean(env.GOOGLE_CLIENT_SECRET), "Google OIDC runtime configuration is missing");
  // A URL alone never enables execution. This validates local configuration;
  // authenticated, pinned, unexpired controller readiness is checked per job.
  if (env.SANDBOX_ENABLED === "true") {
    need(env.SANDBOX_URL === "https://10.77.20.10:8892", "Sandbox requires the reviewed private HTTPS origin");
    need(env.SANDBOX_TLS_SERVER_NAME === "cfd-lab.internal", "Sandbox requires the dedicated TLS server identity");
    const capacity = /^[1-5]$/.test(env.SANDBOX_CAPACITY || "") ? Number(env.SANDBOX_CAPACITY) : null;
    if (env.SANDBOX_QUALIFICATION_SHA256 || env.SANDBOX_READINESS_PUBLIC_KEY_SHA256) {
      need(/^[a-f0-9]{64}$/.test(env.SANDBOX_QUALIFICATION_SHA256 || "")
        && /^[a-f0-9]{64}$/.test(env.SANDBOX_READINESS_PUBLIC_KEY_SHA256 || "") && capacity !== null,
      "Sandbox requires exact qualification and readiness issuer SHA-256 pins and capacity from 1 to 5");
    } else {
      try { requireAcceptanceSettings({ acceptanceSha256: env.SANDBOX_ACCEPTANCE_SHA256, capacity }); }
      catch (_) { errors.push("Sandbox requires an exact acceptance SHA-256 and capacity from 1 to 5"); }
    }
    need(Number(env.JOB_CONCURRENCY) <= capacity, "Application concurrency must not exceed accepted sandbox capacity");
    try {
      validateConnection(env.SANDBOX_URL, { token: env.SANDBOX_TOKEN,
        tls: { caFile: env.SANDBOX_TLS_CA_FILE, certFile: env.SANDBOX_TLS_CERT_FILE,
          keyFile: env.SANDBOX_TLS_KEY_FILE, serverName: env.SANDBOX_TLS_SERVER_NAME } });
    } catch (_) { errors.push("Enabled sandbox requires readable valid mutual-TLS credentials and private authentication"); }
  } else {
    need(!env.SANDBOX_URL, "Disabled sandbox must have no execution URL");
  }
  if (env.LLM_DIR) {
    need(Boolean(env.GROQ_API_KEY), "Enabled LLM requires GROQ_API_KEY");
    need(Boolean(env.GROQ_MODEL), "Enabled LLM requires an explicitly verified GROQ_MODEL");
  }
  return errors;
}

if (require.main === module) {
  try {
    const args = process.argv.slice(2);
    if (args.length !== 2 || args[0] !== "--env") throw new Error("Usage: node deploy/preflight.js --env /private/group.env");
    const filename = path.resolve(args[1]);
    if (process.platform !== "win32" && (fs.statSync(filename).mode & 0o077)) throw new Error("Runtime configuration must have mode 0600");
    const env = parseEnv(fs.readFileSync(filename, "utf8")), errors = validate(env);
    const sandboxExecution = !errors.length && env.SANDBOX_ENABLED === "true" ? "requires_authenticated_acceptance" : "disabled";
    process.stdout.write(JSON.stringify({ready: errors.length === 0, sandboxExecution, errors}) + "\n");
    process.exitCode = errors.length ? 1 : 0;
  } catch (err) { console.error(err.message); process.exitCode = 1; }
}
module.exports = {parseEnv, validate};
