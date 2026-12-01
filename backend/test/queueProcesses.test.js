"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");

test("independent Node processes atomically share six durable jobs and a cap of two", async () => {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), "cfd-global-queue-"));
  const env = { ...process.env, DATABASE_URL: "", DATABASE_PATH: path.join(folder, "queue.db"),
    WORKER_ID: "shared-test-storage", MAX_USER_JOBS: "10", NODE_ENV: "test", SANDBOX_ENABLED: "false" };
  const prefix = `const db = require('./src/db'); const store = require('./src/store/sampleStore');`;
  function run(code, extra = {}) {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ["-e", prefix + code], { cwd: path.join(__dirname, ".."), env: { ...env, ...extra }, windowsHide: true });
      let output = "", error = "";
      child.stdout.on("data", chunk => { output += chunk; });
      child.stderr.on("data", chunk => { error += chunk; });
      const timer = setTimeout(() => child.kill(), 15000);
      child.on("error", reject);
      child.on("close", code => { clearTimeout(timer); code === 0 ? resolve(JSON.parse(output)) : reject(new Error(error || `worker exited ${code}`)); });
    });
  }
  await run(`(async()=>{await db.ready; for(let i=0;i<6;i++) await store.createLinkSample({sha256:String(i).padStart(64,'0'),url:'https://example.invalid/'+i}); await db.run('UPDATE scheduler_state SET max_active = 2 WHERE id = 1'); console.log('{}'); await db.close()})().catch(e=>{console.error(e);process.exitCode=1});`);
  const worker = `const {createQueue}=require('./src/queue/jobQueue');(async()=>{await db.ready;let max=0,seen=[];const q=createQueue({concurrency:Number(process.env.CAP),runner:async(id)=>{seen.push(id);max=Math.max(max,Number((await db.get("SELECT COUNT(*) AS n FROM jobs WHERE status='running'")).n));await new Promise(r=>setTimeout(r,80));}});await q.start();const jobs=await db.all('SELECT id FROM jobs');await Promise.all(jobs.map(j=>q.waitFor(j.id,12000)));q.stop();console.log(JSON.stringify({max,seen}));await db.close()})().catch(e=>{console.error(e);process.exitCode=1});`;
  const workers = await Promise.all([run(worker, { CAP: "2" }), run(worker, { CAP: "5" })]);
  assert.ok(workers.every(worker => worker.max <= 2));
  const seen = workers.flatMap(worker => worker.seen);
  assert.equal(seen.length, 6);
  assert.equal(new Set(seen).size, 6);
  const result = await run(`(async()=>{await db.ready;console.log(JSON.stringify(await db.all('SELECT status,attempts FROM jobs')));await db.close()})()`);
  assert.ok(result.every(job => job.status === "completed" && job.attempts === 1));
  // No recursive delete: remove only this test's known SQLite artifacts.
  for (const name of ["queue.db", "queue.db-wal", "queue.db-shm"]) {
    try { fs.unlinkSync(path.join(folder, name)); } catch (error) { if (error.code !== "ENOENT") throw error; }
  }
  fs.rmdirSync(folder);
});
