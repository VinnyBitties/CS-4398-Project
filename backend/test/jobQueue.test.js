"use strict";

const { resetDb } = require("./helpers/testDb");

const test = require("node:test");
const assert = require("node:assert/strict");
const db = require("../src/db");
const store = require("../src/store/sampleStore");
const { createQueue } = require("../src/queue/jobQueue");
const config = require("../src/config");

test.before(resetDb);
test.beforeEach(async () => {
  await db.run("DELETE FROM results");
  await db.run("DELETE FROM jobs");
  await db.run("DELETE FROM samples");
  await db.run("UPDATE scheduler_state SET paused = 0, reason = NULL, max_active = NULL WHERE id = 1");
});

// Each test makes its own queue. Stop it when the test ends, or an idle
// queue from an earlier test would pick up the next test's jobs.
const queues = [];
function makeQueue(options) {
  const queue = createQueue(options);
  queues.push(queue);
  return queue;
}
test.afterEach(() => {
  queues.splice(0).forEach((q) => q.stop());
});

let n = 0;
function newJob() {
  n += 1;
  return store.createLinkSample({ sha256: String(n).padStart(64, "0"), url: `https://example.com/${n}` });
}
async function jobStatus(jobId) {
  return (await store.getJob(jobId)).status;
}
function deferred() {
  let resolve;
  const promise = new Promise((r) => (resolve = r));
  return { promise, resolve };
}

test("a job moves queued -> running -> completed", async () => {
  const gate = deferred();
  const queue = makeQueue({ concurrency: 1, runner: () => gate.promise });
  const { jobId } = await newJob();
  assert.equal(await jobStatus(jobId), "queued");

  queue.enqueue();
  for (let i = 0; i < 50 && (await jobStatus(jobId)) !== "running"; i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.equal(await jobStatus(jobId), "running");

  gate.resolve();
  assert.equal(await queue.waitFor(jobId, 1000), true);
  const job = await store.getJob(jobId);
  assert.equal(job.status, "completed");
  assert.equal(job.attempts, 1);
  assert.ok(job.started_at && job.finished_at);
});

test("a runner that throws marks the job failed and the queue keeps going", async () => {
  const queue = makeQueue({
    concurrency: 1,
    runner: async (sampleId) => {
      if (sampleId === bad.sampleId) throw new Error("boom");
    },
  });
  const bad = await newJob();
  const good = await newJob();
  queue.enqueue();

  await queue.waitFor(good.jobId, 1000);
  const failed = await store.getJob(bad.jobId);
  assert.equal(failed.status, "failed");
  assert.equal(failed.error_message, "boom");
  assert.equal(await jobStatus(good.jobId), "completed");
});

test("no more than `concurrency` jobs run at once, in submission order", async () => {
  let running = 0;
  let peak = 0;
  const firstPair = deferred();
  const release = deferred();
  const order = [];
  const queue = makeQueue({
    concurrency: 2,
    runner: async (sampleId) => {
      order.push(sampleId);
      running += 1;
      peak = Math.max(peak, running);
      if (order.length === 2) firstPair.resolve();
      await release.promise;
      running -= 1;
    },
  });
  const jobs = [];
  for (let i = 0; i < 5; i += 1) jobs.push(await newJob());
  queue.enqueue();

  let deadline;
  try {
    await Promise.race([firstPair.promise, new Promise((_, reject) => {
      deadline = setTimeout(() => reject(new Error("Two workers did not start")), 5000);
    })]);
    assert.deepEqual(await Promise.all(jobs.map(j => jobStatus(j.jobId))),
      ["running", "running", "queued", "queued", "queued"]);
  } finally {
    clearTimeout(deadline);
    release.resolve();
  }
  await Promise.all(jobs.map((j) => queue.waitFor(j.jobId, 2000)));
  assert.equal(peak, 2);
  assert.deepEqual(order, jobs.map((j) => j.sampleId));
  for (const j of jobs) assert.equal(await jobStatus(j.jobId), "completed");
});

test("waitFor gives up with false when the job outlasts the timeout", async () => {
  const gate = deferred();
  const queue = makeQueue({ concurrency: 1, runner: () => gate.promise });
  const { jobId } = await newJob();
  queue.enqueue();

  assert.equal(await queue.waitFor(jobId, 20), false);
  assert.equal(await jobStatus(jobId), "running");
  gate.resolve();
  assert.equal(await queue.waitFor(jobId, 1000), true);
});

test("restart quarantines an orphan slot and never repeats execution", async () => {
  const { jobId } = await newJob();
  await db.run("UPDATE jobs SET status = 'running', recovery_version = 0, attempts = 1 WHERE id = ?", [jobId]);

  const queue = makeQueue({ concurrency: 1, runner: async () => {} });
  assert.deepEqual(await queue.start(), { requeued: 0 });
  assert.equal(await queue.waitFor(jobId, 30), false);

  const job = await store.getJob(jobId);
  assert.equal(job.status, "running");
  assert.equal(job.attempts, 1);
  assert.equal(job.wait_code, "RECOVERY_PENDING");
  assert.equal(await store.claimNextJob(config.workerId, "test-probe", 1, config.jobLeaseMs), null);
});

test("recovery adopts queued work on local SQLite and respects worker ownership on shared PostgreSQL", async () => {
  // Another teammate's backend, sharing the database: one job waiting, one
  // in progress. Their upload is on their disk, not ours.
  const theirs = await newJob();
  const theirsRunning = await newJob();
  await db.run("UPDATE jobs SET worker_id = 'teammate-laptop:3000' WHERE id IN (?, ?)", [theirs.jobId, theirsRunning.jobId]);
  await db.run("UPDATE jobs SET status = 'running', heartbeat_at = ? WHERE id = ?", [db.now(), theirsRunning.jobId]);
  const mine = await newJob();

  const ran = [];
  const queue = makeQueue({ concurrency: 2, runner: async (sampleId) => ran.push(sampleId) });
  assert.deepEqual(await queue.start(), { requeued: 0 });
  assert.equal(await queue.waitFor(mine.jobId, 1000), true);
  await new Promise((r) => setTimeout(r, 50));

  const local = db.dialect === "sqlite";
  assert.deepEqual(ran.sort(), (local ? [theirs.sampleId, mine.sampleId] : [mine.sampleId]).sort());
  assert.equal(await jobStatus(theirs.jobId), local ? "completed" : "queued");
  assert.equal(await jobStatus(theirsRunning.jobId), "running");
});

test("new jobs belong to this backend", async () => {
  const { jobId } = await newJob();
  assert.equal((await store.getJob(jobId)).worker_id, config.workerId);
});

test("six jobs across independent workers share the persisted global cap", async () => {
  let running = 0, peak = 0;
  const seen = [];
  const runner = async id => {
    seen.push(id); running++; peak = Math.max(peak, running);
    await new Promise(resolve => setTimeout(resolve, 20)); running--;
  };
  const first = makeQueue({ concurrency: 2, runner });
  const second = makeQueue({ concurrency: 5, runner });
  const jobs = [];
  for (let i = 0; i < 6; i++) jobs.push(await newJob());
  // Persist the measured deployment cap before a differently configured worker starts.
  await db.run("UPDATE scheduler_state SET max_active = 2 WHERE id = 1");
  first.enqueue(); second.enqueue();
  for (const job of jobs) await first.waitFor(job.jobId, 1100);
  assert.equal(peak, 2);
  assert.equal(new Set(seen).size, 6);
  assert.equal(seen.length, 6);
  for (const job of jobs) assert.equal((await store.getJob(job.jobId)).attempts, 1);
});

test("hard cap rejects unsafe configuration and queued cancellation cannot run", async () => {
  for (const concurrency of [0, 6, 1.5, NaN]) assert.throws(() => createQueue({ concurrency }), /1 to 5/);
  const cancelled = await newJob();
  await store.cancelJob(cancelled.sampleId);
  let executed = false;
  const queue = makeQueue({ concurrency: 1, runner: async () => { executed = true; } });
  await queue.start();
  await new Promise(resolve => setTimeout(resolve, 20));
  assert.equal(executed, false);
  assert.equal((await store.getJob(cancelled.jobId)).status, "failed");
});

test("an unknown legacy dispatch retains its execution slot until cleanup is proven", async () => {
  const orphan = await newJob();
  await db.run("UPDATE jobs SET status = 'running', recovery_version = 0, heartbeat_at = ?, attempts = 1 WHERE id = ?", [new Date(0).toISOString(), orphan.jobId]);
  const next = await newJob();
  const queue = makeQueue({ runner: async () => assert.fail("must not dispatch") });
  await queue.start();
  await new Promise(resolve => setTimeout(resolve, 20));
  assert.equal((await store.getJob(orphan.jobId)).status, "running");
  assert.equal((await store.getJob(next.jobId)).status, "queued");
  assert.equal((await store.getJob(orphan.jobId)).wait_code, "RECOVERY_PENDING");
  assert.equal((await store.getJob(next.jobId)).attempts, 0);
});

test("admission quota is atomic under simultaneous requests", async () => {
  const saved = config.maxUserJobs;
  config.maxUserJobs = 2;
  try {
    const outcomes = await Promise.allSettled(Array.from({ length: 8 }, () => newJob()));
    assert.equal(outcomes.filter(x => x.status === "fulfilled").length, 2);
    assert.equal(outcomes.filter(x => x.status === "rejected" && x.reason.code === "QUEUE_LIMIT").length, 6);
  } finally { config.maxUserJobs = saved; }
});
