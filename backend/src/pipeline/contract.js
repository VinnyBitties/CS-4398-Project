"use strict";
const crypto = require("node:crypto");
const config = require("../config");
const STAGES = ["signature", ...(config.contentAnalyzerPath ? ["file_type"] : []), "static_analysis",
  ...(config.contentAnalyzerPath ? ["content_analysis"] : []), "static_ml", "sandbox", "unified_ml", "llm"];
const TERMINAL = new Set(["complete", "failed", "unavailable", "skipped", "partial"]);
function analysisRunId(jobId) {
  const bytes = crypto.createHash("sha256").update(`${config.queueNamespace}:${jobId}`).digest().subarray(0, 16);
  bytes[6] = (bytes[6] & 15) | 80; bytes[8] = (bytes[8] & 63) | 128;
  const h = bytes.toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
module.exports = { STAGES, TERMINAL, analysisRunId };
