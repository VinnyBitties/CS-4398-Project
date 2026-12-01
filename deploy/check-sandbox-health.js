"use strict";

// Private operator utility, never an HTTP route. Uses only configured backend
// credentials and reports public acceptance metadata; it cannot dispatch work.
const { validate } = require("./preflight");
const { getReadiness } = require("../backend/src/stages/sandboxClient");

async function check(env = process.env) {
  if (env.SANDBOX_ENABLED !== "true" || validate(env).length) throw Object.assign(new Error(), { code: "SANDBOX_CONFIGURATION_REJECTED" });
  const result = await getReadiness(env.SANDBOX_URL, {
    token: env.SANDBOX_TOKEN, acceptanceSha256: env.SANDBOX_ACCEPTANCE_SHA256,
    capacity: Number(env.SANDBOX_CAPACITY),
    tls: { caFile: env.SANDBOX_TLS_CA_FILE, certFile: env.SANDBOX_TLS_CERT_FILE,
      keyFile: env.SANDBOX_TLS_KEY_FILE, serverName: env.SANDBOX_TLS_SERVER_NAME },
  });
  if (result.capacity !== 1 || result.queue.active !== 0 || result.queue.paused !== false) {
    throw Object.assign(new Error(), { code: "SANDBOX_NOT_EMPTY_READY" });
  }
  return { ...result, checked_at: new Date().toISOString(), execution_requested: false };
}

module.exports = { check };
if (require.main === module) check().then(result => process.stdout.write(JSON.stringify(result) + "\n")).catch(error => {
  const code = /^[A-Z0-9_]{1,80}$/.test(error.code || "") ? error.code : "SANDBOX_HEALTH_FAILED";
  process.stdout.write(JSON.stringify({ ready: false, error_code: code, execution_requested: false }) + "\n");
  process.exitCode = 1;
});
