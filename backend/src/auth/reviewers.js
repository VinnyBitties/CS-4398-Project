"use strict";
const config = require("../config");

function canReviewSignatures(user) {
  return Boolean(typeof user?.username === "string" && config.signatureReviewerUsernames.includes(user.username.toLowerCase()));
}

function requireSignatureReviewer(req, res, next) {
  if (!req.user) return res.status(401).json({ error: "not_authenticated", message: "Log in to review signatures." });
  if (!canReviewSignatures(req.user)) return res.status(403).json({ error: "reviewer_required", message: "A designated signature reviewer account is required." });
  next();
}

module.exports = { canReviewSignatures, requireSignatureReviewer };
