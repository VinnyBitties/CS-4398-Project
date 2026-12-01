"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

test("saved reports, ownership, and sessions survive a real application process restart", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cfd-persistence-"));
  const env = { ...process.env, NODE_ENV: "test", DATABASE_URL: "", DATABASE_PATH: path.join(dir, "db.sqlite"),
    UPLOAD_DIR: path.join(dir, "uploads"), REQUIRE_AUTHENTICATION: "true", COOKIE_SECURE: "false",
    LLM_DIR: "", SANDBOX_URL: "", WORKER_ID: "persistence-test", ALLOW_REGISTRATION: "true", ALLOW_LOCAL_LOGIN: "true" };
  const child = path.join(__dirname, "helpers", "persistenceChild.js");
  try {
    const write = spawnSync(process.execPath, [child, "write"], { env, encoding: "utf8", timeout: 15000 });
    assert.equal(write.status, 0, write.stderr);
    const fixture = JSON.parse(write.stdout);
    const read = spawnSync(process.execPath, [child, "read"], { env: { ...env, PERSISTENCE_FIXTURE: JSON.stringify(fixture) }, encoding: "utf8", timeout: 15000 });
    assert.equal(read.status, 0, read.stderr);
    assert.deepEqual(JSON.parse(read.stdout), { persistence: "passed", ownership: "passed", logout: "passed" });
  } finally {
    // Only the exact mkdtemp-owned fixture directory is removed.
    assert.ok(path.resolve(dir).startsWith(path.resolve(os.tmpdir()) + path.sep + "cfd-persistence-"));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
