"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { randomUUID } = require("node:crypto");
test("maintenance pause is durable and cannot override or resume another operator's pause", () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "cfd-maintenance-inert-"));
  const env = { ...process.env, DATABASE_URL: "", DATABASE_PATH: path.join(directory, "fixture.sqlite"),
    UPLOAD_DIR: directory, SANDBOX_QUALIFICATION_SHA256: "", SANDBOX_READINESS_PUBLIC_KEY_SHA256: "", NODE_ENV: "test" };
  const call = (...args) => spawnSync(process.execPath, [path.join(__dirname, "../scripts/operator.js"), ...args], { env, encoding: "utf8", windowsHide: true, timeout: 10000 });
  try {
    const id = randomUUID();
    let out = call("maintenance-pause", id); assert.equal(out.status, 0, out.stderr);
    assert.equal(JSON.parse(out.stdout).maintenance_id, id); assert.equal(JSON.parse(out.stdout).paused, true);
    assert.equal(call("maintenance-pause", id).status, 0);
    assert.equal(call("maintenance-pause", randomUUID()).status, 1);
    assert.equal(call("maintenance-resume", id).status, 1); // no validated lease
    assert.equal(call("pause").status, 0);
    assert.equal(call("maintenance-pause", id).status, 1);
    out = call("status"); assert.equal(JSON.parse(out.stdout).pause_kind, "operator");
    assert.equal(JSON.parse(out.stdout).readiness.valid, false);
  } finally {
    assert.equal(path.dirname(directory), os.tmpdir()); assert.ok(path.basename(directory).startsWith("cfd-maintenance-inert-"));
    fs.rmSync(directory, { recursive: true });
  }
});
