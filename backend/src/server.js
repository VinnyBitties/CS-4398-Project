"use strict";

const { createApp } = require("./app");
const config = require("./config");
const db = require("./db");
const { queue } = require("./queue/jobQueue");
const { getCatalog } = require("./signatures/catalog");

// Load the catalog before accepting traffic: a malformed catalog should stop
// the server with a clear message, not fail the first scan.
const catalog = getCatalog();
console.log(
  `Signature catalog loaded: ${catalog.size.sha256} hashes, ${catalog.size.domain} domains, ${catalog.size.url} URLs`
);

// Say whether the sandbox stage is on, and check (without blocking startup)
// that the sandbox answers, so an unreachable VM shows up here rather than
// as a failed stage on the first scan.
function reportSandbox() {
  if (!config.sandboxUrl) {
    console.log("Sandbox: off (SANDBOX_URL=off); sandbox and behavioral ML stages are skipped");
    return;
  }
  console.log(`Sandbox: ${config.sandboxUrl}`);
  const healthUrl = new URL("/health", config.sandboxUrl).href;
  fetch(healthUrl, { signal: AbortSignal.timeout(5000) })
    .then((res) => (res.ok ? res.json() : Promise.reject(new Error(`HTTP ${res.status}`))))
    .then((body) => {
      if (body && body.status === "ready") console.log("Sandbox health: ready");
      else console.warn(`Sandbox health: ${(body && body.status) || "unknown"} -- the VM agent is not responding; ask the sandbox team to restart it`);
    })
    .catch((err) => {
      console.warn(
        `Sandbox health: unreachable at ${healthUrl} (${err.message}). Scans will show the sandbox stage as failed. ` +
          "Ask the sandbox team whether the VM is running, or set SANDBOX_URL=off in backend/.env to skip it."
      );
    });
}

async function main() {
  reportSandbox();
  // Connect and create the tables before taking requests, so a wrong
  // DATABASE_URL or a blocked firewall shows up here, not on the first scan.
  console.log(`Database: ${db.describe()}`);
  await db.ready;
  await db.get("SELECT 1 AS ok");

  const { requeued } = await queue.start();
  if (requeued > 0) console.log(`Re-queued ${requeued} scan(s) interrupted by the last shutdown`);

  const app = createApp();
  app.listen(config.port, () => {
    console.log(`Sentinel backend listening on port ${config.port}`);
  });
}

main().catch((err) => {
  console.error(`Could not start: ${err.message}`);
  if (db.dialect === "postgres") {
    console.error(
      "Check DATABASE_URL in .env, and that your IP address is allowed in the Azure server's " +
        "Networking (firewall) settings. See docs/azure-database.md."
    );
  }
  process.exit(1);
});
