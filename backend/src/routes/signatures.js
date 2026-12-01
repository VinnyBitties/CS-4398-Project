"use strict";
const router = require("express").Router();
const store = require("../store/signatureStore");
const { requireSignatureReviewer } = require("../auth/reviewers");
const paging = query => ({ limit: Math.min(Math.max(parseInt(query.limit, 10) || 20, 1), 100), offset: Math.max(parseInt(query.offset, 10) || 0, 0) });

router.use("/signature-candidates", requireSignatureReviewer);
router.get("/signature-candidates", async (req, res, next) => {
  const status = req.query.status;
  if (status !== undefined && !store.STATUSES.includes(status)) return res.status(400).json({ error: "invalid_status" });
  try { res.json(await store.list({ status, ...paging(req.query) })); } catch (err) { next(err); }
});
router.param("id", (req, res, next, id) => {
  if (!/^[1-9]\d{0,8}$/.test(id)) return res.status(404).json({ error: "not_found" });
  next();
});
router.get("/signature-candidates/:id", async (req, res, next) => {
  try {
    const detail = await store.detail(Number(req.params.id), paging(req.query));
    if (!detail) return res.status(404).json({ error: "not_found" });
    res.json(detail);
  } catch (err) { next(err); }
});
router.post("/signature-candidates/:id/review", async (req, res, next) => {
  // JSON-only mutation also prevents cross-origin simple form submissions.
  if (!req.is("application/json")) return res.status(415).json({ error: "json_required" });
  try { res.json(await store.review(Number(req.params.id), req.body || {}, req.user)); }
  catch (err) {
    if (err.status) return res.status(err.status).json({ error: err.code, message: err.message });
    next(err);
  }
});
module.exports = router;
