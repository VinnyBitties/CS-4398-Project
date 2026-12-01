"use strict";

const express = require("express");
const multer = require("multer");
const crypto = require("node:crypto");
const path = require("node:path");
const fs = require("node:fs");

const config = require("../config");
const store = require("../store/sampleStore");
const { queue } = require("../queue/jobQueue");
const { normalizeUrl } = require("../signatures/catalog");

const router = express.Router();

fs.mkdirSync(config.uploadDir, { recursive: true });
let uploading = 0;

const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const directory = path.join(config.uploadDir, crypto.randomUUID());
    fs.mkdir(directory, { mode: 0o700 }, err => { req.uploadDirectory = directory; cb(err, directory); });
  },
  filename: (req, file, cb) => {
    cb(null, "sample.bin");
  },
});

const upload = multer({
  storage,
  limits: { fileSize: config.maxUploadBytes, files: 1, fields: 0, parts: 1 },
});

function removeUpload(req) {
  if (!req.uploadDirectory) return;
  const directory = path.resolve(req.uploadDirectory);
  if (path.dirname(directory) !== path.resolve(config.uploadDir)) return;
  try { fs.unlinkSync(path.join(directory, "sample.bin")); } catch (_) { /* multer may already remove it */ }
  try { fs.rmdirSync(directory); } catch (_) { /* preserve anything unexpected */ }
}

async function receiveUpload(req, res, next) {
  if (uploading >= 2) return res.status(429).json({ error: "upload_busy" });
  uploading++;
  let released = false;
  const release = () => { if (!released) { released = true; uploading--; } };
  try {
    const disk = await fs.promises.statfs(config.uploadDir);
    if (disk.bavail * disk.bsize < config.minFreeBytes + config.maxUploadBytes) { release(); return res.status(507).json({ error: "storage_reserve" }); }
    // Maintenance pauses claims; bounded durable admission remains available.
    upload.single("file")(req, res, err => {
      release();
      if (err || req.aborted) { removeUpload(req); return err ? next(err) : undefined; }
      try { if (req.file) fs.chmodSync(req.file.path, 0o600); } catch (error) { removeUpload(req); return next(error); }
      next();
    });
  } catch (err) { release(); removeUpload(req); next(err); }
}

function sha256OfFile(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    fs.createReadStream(filePath)
      .on("error", reject)
      .on("data", (chunk) => hash.update(chunk))
      .on("end", () => resolve(hash.digest("hex")));
  });
}

function wantsWait(req) {
  return ["1", "true", "yes"].includes(String(req.query.wait || "").toLowerCase());
}

/**
 * Shared tail of both submission routes: the sample and its job are already
 * in the database; hand the job to the queue and answer.
 *
 *   default      -> 202 Accepted straight away; poll GET /api/samples/:id
 *   ?wait=true   -> hold the request until the scan finishes -> 201 Created,
 *                   or 202 if it is still running after WAIT_TIMEOUT_MS
 */
async function respondWithSubmission(req, res, { sampleId, jobId }) {
  queue.enqueue();
  const finished = wantsWait(req) ? await queue.waitFor(jobId) : false;
  res.location(`/api/samples/${sampleId}`);
  return res.status(finished ? 201 : 202).json(await store.getSampleView(sampleId));
}

// POST /api/samples  (multipart/form-data, field name: "file")
router.post("/samples", receiveUpload, async (req, res, next) => {
  if (!req.file) {
    removeUpload(req);
    return res.status(400).json({ error: "missing_file", message: "Upload a file under field name 'file'." });
  }
  try {
    // Hashed here, not taken from the analyzer, so the hash and the
    // signature lookup never depend on a Python process being healthy.
    const sha256 = await sha256OfFile(req.file.path);
    const ids = await store.createFileSample({
      sha256,
      originalFilename: req.file.originalname,
      fileSize: req.file.size,
      storedPath: req.file.path,
      userId: req.user ? req.user.id : null,
    });
    req.uploadCommitted = true;
    return await respondWithSubmission(req, res, ids);
  } catch (err) {
    if (!req.uploadCommitted) removeUpload(req);
    if (err.code === "QUEUE_LIMIT") return res.status(429).json({ error: err.code, message: err.message });
    return next(err);
  }
});

// POST /api/links  (application/json: { "url": "https://..." })
//
// The backend never fetches the submitted URL: requesting an attacker-chosen
// address from the server is an SSRF hole, and the page may be live malware.
// Visiting the link is the sandbox's job (Week 8). Until then a link gets
// the one stage that needs no network: the signature lookup.
router.post("/links", async (req, res, next) => {
  const raw = req.body && typeof req.body.url === "string" ? req.body.url.trim() : "";
  if (!raw) {
    return res.status(400).json({ error: "missing_url", message: 'Send JSON like {"url": "https://example.com/"}.' });
  }
  if (raw.length > config.maxUrlLength) {
    return res.status(400).json({ error: "url_too_long", message: `URLs are limited to ${config.maxUrlLength} characters.` });
  }
  let url;
  try {
    const parsed = new URL(raw);
    if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname) throw new Error("unsupported");
    url = normalizeUrl(raw);
  } catch (_) {
    return res.status(400).json({ error: "invalid_url", message: "Only absolute http:// and https:// URLs are accepted." });
  }
  try {
    const sha256 = crypto.createHash("sha256").update(url).digest("hex");
    const ids = await store.createLinkSample({ sha256, url, userId: req.user ? req.user.id : null });
    return await respondWithSubmission(req, res, ids);
  } catch (err) {
    if (err.code === "QUEUE_LIMIT") return res.status(429).json({ error: err.code, message: err.message });
    return next(err);
  }
});

// GET /api/samples?limit=20&offset=0  -- scan history, newest first (FR08)
// Signed in: your own scans. Not signed in: scans submitted as a guest.
router.get("/samples", async (req, res, next) => {
  const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 20, 1), 100);
  const offset = Math.max(parseInt(req.query.offset, 10) || 0, 0);
  try {
    return res.json(await store.listSampleViews({ limit, offset, userId: req.user ? req.user.id : null }));
  } catch (err) {
    return next(err);
  }
});

// GET /api/samples/:id  -- 404 (not 403) for someone else's scan, so ids
// can't be probed to learn which ones exist.
router.get("/samples/:id", async (req, res, next) => {
  try {
    // Ids beyond 32 bits can't exist; checking avoids a PostgreSQL range error.
    const id = /^\d{1,9}$/.test(req.params.id) ? Number(req.params.id) : null;
    const allowed = id !== null && store.canView(await store.getSampleRow(id), req.user ? req.user.id : null);
    const view = allowed ? await store.getSampleView(id) : null;
    if (!view) {
      return res.status(404).json({ error: "not_found" });
    }
    return res.json(view);
  } catch (err) {
    return next(err);
  }
});

for (const action of ["cancel", "retry-report"]) {
  router.post(`/samples/:id/${action}`, async (req, res, next) => {
    try {
      const id = /^\d{1,9}$/.test(req.params.id) ? Number(req.params.id) : null;
      if (!id || !store.canView(await store.getSampleRow(id), req.user?.id ?? null)) return res.status(404).json({ error: "not_found" });
      if (action === "cancel") {
        await store.cancelJob(id);
        return res.status(202).json(await store.getSampleView(id));
      }
      if (!config.llmDir) return res.status(503).json({ error: "provider_unavailable" });
      return await respondWithSubmission(req, res, await store.retryLlm(id));
    } catch (err) {
      if (err.code === "QUEUE_LIMIT") return res.status(429).json({ error: err.code, message: err.message });
      next(err);
    }
  });
}

module.exports = router;
