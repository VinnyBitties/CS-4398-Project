"use strict";
const db = require("../db");

const TRANSITIONS = { confirm: ["pending", "confirmed"], reject: ["pending", "rejected"], revoke: ["confirmed", "revoked"] };
const STATUSES = ["pending", "confirmed", "rejected", "revoked"];

async function recordOccurrence(sample, evidence) {
  if (!/^[0-9a-f]{64}$/i.test(sample.sha256)) throw new Error("Invalid sample SHA-256");
  const hash = sample.sha256.toLowerCase(), now = db.now();
  return db.transaction(async tx => {
    await tx.run(`INSERT INTO signature_candidates (sha256, first_detected_at, last_detected_at)
      VALUES (?, ?, ?) ON CONFLICT (sha256) DO NOTHING`, [hash, now, now]);
    const candidate = await tx.get("SELECT id FROM signature_candidates WHERE sha256 = ?", [hash]);
    const inserted = await tx.run(`INSERT INTO signature_occurrences (candidate_id, sample_id, evidence_json, detected_at)
      VALUES (?, ?, ?, ?) ON CONFLICT (sample_id) DO NOTHING`, [candidate.id, sample.id, JSON.stringify(evidence), now]);
    if (inserted.changes) {
      // Preserve review status. A fresh occurrence invalidates stale review forms.
      await tx.run("UPDATE signature_candidates SET last_detected_at = ?, version = version + 1 WHERE id = ?", [now, candidate.id]);
    }
    return candidate.id;
  });
}

async function matchHash(hash) {
  const candidate = await db.get("SELECT id FROM signature_candidates WHERE sha256 = ? AND status = 'confirmed'", [String(hash).toLowerCase()]);
  return candidate ? { type: "sha256", name: "Reviewer-confirmed file signature", severity: "unknown", source: "reviewed local signature", candidate_id: candidate.id } : null;
}

async function summaryForSample(sample) {
  if (sample.submission_type !== "file") return null;
  const row = await db.get(`SELECT c.id, c.status,
    EXISTS(SELECT 1 FROM signature_occurrences o WHERE o.candidate_id = c.id AND o.sample_id = ?) AS contributed
    FROM signature_candidates c WHERE c.sha256 = ?`, [sample.id, sample.sha256.toLowerCase()]);
  return row ? { candidate_id: row.id, status: row.status, contributed: Boolean(row.contributed) } : null;
}

async function list({ status, limit, offset }) {
  const where = status ? "WHERE c.status = ?" : "";
  const params = status ? [status] : [];
  const total = await db.get(`SELECT COUNT(*) AS n FROM signature_candidates c ${where}`, params);
  const candidates = await db.all(`SELECT c.*, (SELECT COUNT(*) FROM signature_occurrences o WHERE o.candidate_id = c.id) AS occurrence_count
    FROM signature_candidates c ${where} ORDER BY c.id DESC LIMIT ? OFFSET ?`, [...params, limit, offset]);
  return { total: Number(total.n), limit, offset, candidates: candidates.map(c => ({ ...c, occurrence_count: Number(c.occurrence_count) })) };
}

async function detail(id, { limit = 20, offset = 0 } = {}) {
  const candidate = await db.get("SELECT * FROM signature_candidates WHERE id = ?", [id]);
  if (!candidate) return null;
  const count = await db.get("SELECT COUNT(*) AS n FROM signature_occurrences WHERE candidate_id = ?", [id]);
  const occurrences = await db.all("SELECT id, sample_id, detected_at, evidence_json FROM signature_occurrences WHERE candidate_id = ? ORDER BY id DESC LIMIT ? OFFSET ?", [id, limit, offset]);
  const reviews = await db.all("SELECT action, previous_status, new_status, reason, reviewer_username, reviewed_at FROM signature_reviews WHERE candidate_id = ? ORDER BY id", [id]);
  return { ...candidate, occurrence_count: Number(count.n), limit, offset,
    occurrences: occurrences.map(({ evidence_json, ...row }) => ({ ...row, evidence: JSON.parse(evidence_json) })), reviews };
}

function reviewError(message, code, status) { return Object.assign(new Error(message), { code, status }); }
async function review(id, { action, reason, expected_version }, reviewer) {
  if (!Object.hasOwn(TRANSITIONS, action || "") && action !== "reopen") throw reviewError("Unknown review action.", "invalid_review", 400);
  if (typeof reason !== "string" || !reason.trim() || reason.trim().length > 2000 || !Number.isSafeInteger(expected_version) || expected_version < 1) {
    throw reviewError("Provide an explanation (1–2000 characters) and the current review version.", "invalid_review", 400);
  }
  await db.transaction(async tx => {
    const current = await tx.get("SELECT status, version FROM signature_candidates WHERE id = ?", [id]);
    if (!current) throw reviewError("Candidate not found.", "not_found", 404);
    const allowed = action === "reopen" ? ["rejected", "revoked"].includes(current.status) : current.status === TRANSITIONS[action][0];
    if (!allowed || current.version !== expected_version) throw reviewError("This candidate changed. Refresh it before reviewing.", "review_conflict", 409);
    const next = action === "reopen" ? "pending" : TRANSITIONS[action][1];
    const updated = await tx.run("UPDATE signature_candidates SET status = ?, version = version + 1 WHERE id = ? AND version = ?", [next, id, expected_version]);
    if (!updated.changes) throw reviewError("This candidate changed. Refresh it before reviewing.", "review_conflict", 409);
    await tx.run(`INSERT INTO signature_reviews (candidate_id, reviewer_id, reviewer_username, action, previous_status, new_status, reason, reviewed_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, [id, reviewer.id, reviewer.username, action, current.status, next, reason.trim(), db.now()]);
  });
  return detail(id);
}

module.exports = { STATUSES, recordOccurrence, matchHash, summaryForSample, list, detail, review };
