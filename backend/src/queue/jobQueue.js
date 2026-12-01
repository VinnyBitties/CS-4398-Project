"use strict";

/**
 * Job queue: scans run in the background instead of inside the HTTP request.
 *
 * Why not BullMQ + Redis: the queue's state already has to live in the
 * database for scan history, and Redis would be one more thing every
 * teammate has to install to run the backend. So the `jobs` table IS the
 * queue, and this module is the worker loop over it.
 *
 * Shared database: every job records the backend that created it
 * (config.workerId), and a backend only picks up its own jobs. An uploaded
 * file is saved on the disk of the backend that received it, so no other
 * backend could scan it anyway. Swapping in a real broker later means replacing this
 * file; the routes only call enqueue() / waitFor().
 *
 * States: queued -> running -> completed | failed.
 *   completed = the pipeline ran to the end (individual stages may still
 *               have failed -- see results[].status)
 *   failed    = the pipeline itself crashed
 *
 * Durability: a job is a database row before the upload request returns.
 * Expired execution leases remain counted; dispatch pauses until operator
 * reconciliation proves cleanup. Restart never repeats an execution.
 */

const config = require("../config");
const store = require("../store/sampleStore");
const { runPipeline } = require("../pipeline/runPipeline");
const { recoverJob } = require("./recoverJob");
const { randomUUID } = require("node:crypto");

function createQueue({ concurrency = config.jobConcurrency, runner = runPipeline, workerId = config.workerId } = {}) {
  if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 5) throw new Error("JOB_CONCURRENCY must be an integer from 1 to 5");
  let active = 0;
  let scheduled = false;
  let pumping = false;
  let pumpAgain = false;
  let stopped = false;
  const waiters = new Map(); // jobId -> [resolve]
  let poll = null;

  function settle(jobId) {
    const list = waiters.get(jobId);
    if (!list) return;
    waiters.delete(jobId);
    [...list].forEach((resolve) => resolve(true));
  }

  async function work(job, recovery = false) {
    const leaseOwner = job.lease_owner;
    let deferred = false;
    let status = "completed";
    let error = null;
    let quarantined = false;
    const heartbeat = setInterval(() => {
      store.heartbeatJob(job.id, leaseOwner).catch(() => {});
    }, Math.min(5000, Math.max(1000, Math.floor(config.jobLeaseMs / 3))));
    heartbeat.unref();
    try {
      if (recovery) { await recoverJob(job); deferred = true; }
      else deferred = Boolean((await runner(job.sample_id, undefined, { job }))?.deferred);
    } catch (err) {
      status = "failed";
      error = err && err.message ? err.message : String(err);
      quarantined = Boolean(err.quarantine);
      if (err.code === "LEASE_LOST") deferred = true;
      else if (config.sandboxEnabled) {
        // A database/process error after POST must not free a possibly-live
        // execution slot merely because the stage could not save its result.
        try {
          const persisted = await store.getJob(job.id);
          const completed = (await store.resultsForSample(job.sample_id)).some(row => row.job_id === job.id && row.stage === "sandbox" && row.status === "complete");
          if (persisted?.dispatch_intent_json && !completed) quarantined = true;
        } catch (_) { quarantined = true; }
      }
    }
    try {
      if (quarantined) await store.holdRecovery(job, "Sandbox request outcome is uncertain; retaining its slot until controller cleanup is proved.");
      else if (!deferred) await store.finishJob(job.id, status, error, leaseOwner);
    } catch (err) {
      console.error(`Could not record the end of job ${job.id}:`, err.message);
    } finally {
      clearInterval(heartbeat);
      active -= 1;
      const finalJob = await store.getJob(job.id).catch(() => null);
      if (finalJob && ["completed", "failed"].includes(finalJob.status)) settle(job.id);
      kick();
    }
  }

  // Claims queued jobs until `concurrency` are running. Only one pump runs at
  // a time; a kick that arrives mid-pump makes it go round once more.
  async function pump() {
    scheduled = false;
    if (stopped) return;
    if (pumping) {
      pumpAgain = true;
      return;
    }
    pumping = true;
    try {
      do {
        pumpAgain = false;
        while (active < concurrency && !stopped) {
          const leaseOwner = randomUUID();
          const recovered = await store.claimRecoveryJob(workerId, leaseOwner, config.jobLeaseMs);
          const job = recovered || await store.claimNextJob(workerId, leaseOwner, concurrency, config.jobLeaseMs);
          if (!job) break;
          active += 1;
          work(job, Boolean(recovered));
        }
      } while (pumpAgain);
    } catch (err) {
      // Database unreachable: try again shortly instead of stalling forever.
      console.error("Job queue could not reach the database:", err.message);
      setTimeout(kick, 5000).unref();
    } finally {
      pumping = false;
    }
  }

  /** Ask the worker loop to pick up queued jobs, after the current tick. */
  function kick() {
    if (scheduled || stopped) return;
    if (!poll) {
      poll = setInterval(kick, 1000);
      poll.unref();
    }
    scheduled = true;
    setImmediate(pump);
  }

  return {
    /** Call once at startup: recover interrupted jobs and resume the backlog. */
    async start() {
      const requeued = await store.requeueRunningJobs(workerId);
      kick();
      return { requeued };
    },

    /** Tell the queue a job row was just inserted. */
    enqueue() {
      kick();
    },

    /**
     * Resolve true when the job finishes, or false after timeoutMs. Lets
     * `?wait=true` requests behave synchronously without blocking the queue.
     */
    async waitFor(jobId, timeoutMs = config.waitTimeoutMs) {
      const job = await store.getJob(jobId);
      if (!job || job.status === "completed" || job.status === "failed") return true;
      return new Promise((resolve) => {
        const observer = setInterval(async () => {
          try {
            const current = await store.getJob(jobId);
            if (!current || ["completed", "failed"].includes(current.status)) done();
          } catch (_) { /* the request timeout bounds unavailable database waits */ }
        }, 200);
        const timer = setTimeout(() => {
          const list = waiters.get(jobId) || [];
          const i = list.indexOf(done);
          if (i !== -1) list.splice(i, 1);
          clearInterval(observer);
          resolve(false);
        }, timeoutMs);
        function done() {
          clearTimeout(timer);
          clearInterval(observer);
          const list = waiters.get(jobId) || [];
          const i = list.indexOf(done);
          if (i !== -1) list.splice(i, 1);
          resolve(true);
        }
        if (!waiters.has(jobId)) waiters.set(jobId, []);
        waiters.get(jobId).push(done);
      });
    },

    /** Stop claiming new jobs. Jobs already running are left to finish. */
    stop() {
      stopped = true;
      clearInterval(poll);
    },

    stats() {
      return { active, concurrency, workerId };
    },
  };
}

// One queue per process: the routes and server.js share this instance.
const queue = createQueue();

module.exports = { queue, createQueue };
