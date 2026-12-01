"use strict";

// Invoked in two different Node processes by persistence.test.js. Credentials
// are disposable fixture values and no shared database is ever contacted.
const assert = require("node:assert/strict");
const request = require("supertest");
const { createApp } = require("../../src/app");
const db = require("../../src/db");
const { queue } = require("../../src/queue/jobQueue");

(async () => {
  const app = createApp();
  let output;
  if (process.argv[2] === "write") {
    const alice = await request(app).post("/api/auth/register").send({ username: "restart-alice", password: "fixture-password-alice" });
    const bob = await request(app).post("/api/auth/register").send({ username: "restart-bob", password: "fixture-password-bob" });
    assert.equal(alice.status, 201);
    assert.equal(bob.status, 201);
    const aCookie = alice.headers["set-cookie"][0].split(";")[0];
    const bCookie = bob.headers["set-cookie"][0].split(";")[0];
    const submitted = await request(app).post("/api/links?wait=true").set("Cookie", aCookie).send({ url: "https://example.org/benign-restart-test" });
    assert.equal(submitted.status, 201);
    assert.equal(submitted.body.status, "completed");
    const signature = submitted.body.results.find(stage => stage.stage === "signature");
    assert.equal(signature.status, "unavailable");
    assert.equal(signature.report.reputation.code, "REPUTATION_URL_UNSUPPORTED");
    assert.equal(signature.report.checked, "url");
    assert.equal(signature.report.matched, false);
    assert.equal(submitted.body.signature_match, false);
    output = { aCookie, bCookie, sampleId: submitted.body.sample_id, savedResults: submitted.body.results };
  } else {
    const fixture = JSON.parse(process.env.PERSISTENCE_FIXTURE);
    const who = await request(app).get("/api/auth/me").set("Cookie", fixture.aCookie);
    assert.equal(who.status, 200);
    assert.equal(who.body.user.username, "restart-alice");
    const saved = await request(app).get(`/api/samples/${fixture.sampleId}`).set("Cookie", fixture.aCookie);
    assert.equal(saved.status, 200);
    assert.equal(saved.body.status, "completed");
    assert.deepEqual(saved.body.results, fixture.savedResults);
    const signature = saved.body.results.find(stage => stage.stage === "signature");
    assert.equal(signature.status, "unavailable");
    assert.equal(signature.report.reputation.code, "REPUTATION_URL_UNSUPPORTED");
    assert.equal(signature.report.checked, "url");
    assert.equal(signature.report.matched, false);
    assert.equal(saved.body.signature_match, false);
    const denied = await request(app).get(`/api/samples/${fixture.sampleId}`).set("Cookie", fixture.bCookie);
    assert.equal(denied.status, 404);
    const history = await request(app).get("/api/samples").set("Cookie", fixture.bCookie);
    assert.equal(history.body.total, 0);
    assert.equal((await request(app).get(`/api/samples/${fixture.sampleId}`)).status, 401);
    assert.equal((await request(app).post("/api/auth/logout").set("Cookie", fixture.aCookie)).status, 204);
    assert.equal((await request(app).get("/api/auth/me").set("Cookie", fixture.aCookie)).status, 401);
    output = { persistence: "passed", ownership: "passed", logout: "passed" };
  }
  queue.stop();
  await new Promise((resolve) => setImmediate(resolve));
  await db.close();
  process.stdout.write(JSON.stringify(output));
})().catch((err) => { process.stderr.write(err.stack); process.exitCode = 1; });
