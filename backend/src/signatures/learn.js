"use strict";
const signatures = require("../store/signatureStore");
const { toMlReport } = require("../adapters/sandboxToMl");
const probability = value => typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 1;
const object = value => value && typeof value === "object" && !Array.isArray(value);
const synthetic = report => report?.synthetic === true || report?.metadata?.synthetic === true;
const eventKeys = ["processes", "network", "dns", "file_drops", "registry", "remote_threads"];
const countKeys = ["processes_created", "network_connections", "dns_queries", "files_created", "registry_modifications", "remote_threads_injected"];

function evidenceFor(sample, reports, resultIds = {}) {
  const ml = reports.behavioral_ml, raw = reports.sandbox;
  if (sample.submission_type !== "file" || reports.signature?.matched !== false || !object(ml) || !object(raw)) return null;
  if (ml.advisory_only === true) return null;
  if (Object.values(reports).some(synthetic) || synthetic(raw.telemetry)) return null;
  if ([raw, raw.telemetry, ml].some(r => r && (r.error || r.parse_error || r.execution_succeeded === false || r.telemetry_collected === false))) return null;
  let normalized;
  try { normalized = toMlReport(raw).report; } catch (_) { return null; }
  if (!object(normalized.summary) || !countKeys.every(key => Number.isSafeInteger(normalized.summary[key]) && normalized.summary[key] >= 0) ||
      !countKeys.some(key => normalized.summary[key] > 0) ||
      !eventKeys.every(key => Array.isArray(normalized[key]) && normalized[key].every(object))) return null;

  const triggers = [];
  const trained = ml.prediction_source === "trained_model" && ml.models?.classifier?.loaded === true;
  const heuristic = ml.prediction_source === "heuristic";
  const decisionScore = trained && ml.classifier_probability !== undefined ? ml.classifier_probability : ml.risk_score;
  if ((trained || heuristic) && ml.malicious === true && probability(ml.risk_score) && probability(ml.threshold) &&
      probability(decisionScore) && decisionScore >= ml.threshold) triggers.push(trained ? "classifier_threat" : "heuristic_threat");
  if (ml.anomaly_source === "trained_model" && ml.models?.anomaly?.loaded === true && ml.anomaly_prediction === "anomaly" &&
      typeof ml.anomaly_score === "number" && Number.isFinite(ml.anomaly_score)) triggers.push("trained_anomaly");
  if (!triggers.length) return null;
  return {
    filename: sample.original_filename, sha256: sample.sha256.toLowerCase(), scan_date: sample.created_at,
    triggers, supporting_results: { signature: resultIds.signature, sandbox: resultIds.sandbox, behavioral_ml: resultIds.behavioral_ml },
    ml: { prediction_source: ml.prediction_source, anomaly_source: ml.anomaly_source, models: ml.models,
      feature_schema_version: ml.feature_schema_version, malicious: ml.malicious, risk_score: ml.risk_score,
      risk_level: ml.risk_level, classifier_probability: ml.classifier_probability, threshold: ml.threshold,
      anomaly_prediction: ml.anomaly_prediction, anomaly_score: ml.anomaly_score, features: ml.features, evidence: ml.evidence },
    // The current sandbox contract does not prove per-run/process attribution.
    telemetry_attribution: "unverified", sandbox_summary: normalized.summary,
    sandbox_job_id: raw.job_id, event_excerpt_limit: 50,
    events: Object.fromEntries(eventKeys.map(key => [key, normalized[key].slice(0, 50)])),
  };
}

async function learnFromScan(sample, reports, resultIds) {
  const evidence = evidenceFor(sample, reports, resultIds);
  if (evidence) await signatures.recordOccurrence(sample, evidence);
}

module.exports = { evidenceFor, learnFromScan };
