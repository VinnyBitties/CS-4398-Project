/* Shared by the browser and Node regression tests; no HTML or network access. */
(function (root, factory) {
  const data = factory();
  if (typeof module === "object" && module.exports) module.exports = data;
  else root.ReportsData = data;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";
  const STAGES = [
    ["signature", "Signature"], ["static_analysis", "Static analysis"],
    ["static_ml", "Static ML"], ["sandbox", "Sandbox"],
    ["behavioral_ml", "Behavioral ML"], ["llm", "LLM"],
  ];
  const ACTIVITY = [
    ["processes", "Processes", "processes_created", "process_count"],
    ["network", "Connections", "network_connections", "network_count"],
    ["dns", "DNS queries", "dns_queries", "dns_count"],
    ["file_drops", "Files created", "files_created", "file_drops_count"],
    ["registry", "Registry changes", "registry_modifications", "registry_count"],
  ];
  const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
  const count = value => Number.isSafeInteger(value) && value >= 0;
  const probability = value => typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 1;
  const active = sample => ["queued", "running"].includes(sample.status);
  const name = sample => sample.original_filename || sample.submitted_url || "Unnamed scan";
  function stage(sample, key) {
    return (Array.isArray(sample.results) ? sample.results : []).filter(r => r && r.stage === key).at(-1);
  }
  function report(sample, key) {
    const result = stage(sample, key);
    return result && result.status === "complete" && object(result.report) ? result.report : null;
  }
  function sandbox(sample) {
    const source = report(sample, "sandbox");
    const events = source && (object(source.telemetry) ? source.telemetry : source);
    const error = source && (source.error || source.parse_error || events.error || events.parse_error ||
      source.execution_succeeded === false || source.telemetry_collected === false);
    const counts = ACTIVITY.map(([key, label, normalized, raw]) => {
      const summary = source && object(source.summary) ? source.summary : {};
      const values = events && Array.isArray(events[key]) ? events[key] : null;
      const value = count(summary[normalized]) ? summary[normalized] :
        count(summary[raw]) ? summary[raw] : values ? values.length : null;
      return { key, label, value, events: values ? values.filter(object) : null };
    });
    const anyActivity = counts.some(item => item.value > 0) ||
      (source && source.summary && source.summary.remote_threads_injected > 0) ||
      (events && Array.isArray(events.remote_threads) && events.remote_threads.length > 0);
    const usable = Boolean(source && !error && anyActivity);
    let message = "Event totals from the sandbox report. Event lists may be abbreviated.";
    if (!source) message = "Unavailable — the sandbox has not returned a successful report.";
    else if (error) message = "Unavailable — sandbox execution or telemetry collection failed.";
    else if (!anyActivity) message = "Unavailable — no observed activity; this run is inconclusive.";
    else if (!source.collection?.sample_process_guid) message = "Sandbox event totals may include background activity.";
    return { usable, message, source, counts: counts.map(item => usable ? item : { ...item, value: null, events: null }) };
  }
  function view(sample) {
    const telemetry = sandbox(sample);
    // An explicitly failed/empty sandbox must not make historical ML output look reliable.
    const sandboxResult = stage(sample, "sandbox");
    const invalidTelemetry = sandboxResult && (sandboxResult.status === "failed" ||
      (sandboxResult.status === "complete" && !telemetry.usable));
    const mlReport = report(sample, "behavioral_ml");
    const detectedFormat = report(sample, "file_type")?.format;
    const pdf = detectedFormat === "pdf";
    const unvalidatedPdf = mlReport && (mlReport.reason === "pdf_behavioral_model_unvalidated" ||
      pdf);
    const ml = invalidTelemetry || unvalidatedPdf || mlReport?.status === "unavailable" ? null : mlReport;
    const risk = ml && probability(ml.risk_score) ? ml.risk_score : null;
    const signature = report(sample, "signature");
    const signatureMatch = signature ? (signature.matched ?? sample.signature_match) : null;
    const signatureName = signature && object(signature.match) && typeof signature.match.name === "string" ? signature.match.name : null;
    const staticReport = report(sample, "static_ml");
    const oldPdfScore = pdf && staticReport?.modality === "content";
    const oldScriptScore = ["shell", "python", "text"].includes(detectedFormat) && staticReport?.modality === "content";
    const rulesOnly = oldScriptScore || ["script_model_not_configured", "plain_text_rules_only"].includes(staticReport?.reason);
    const rulesReason = staticReport?.reason === "script_model_not_configured"
      ? "Rule-based static analysis completed. A static model for this script type is unavailable."
      : "Rule-based static analysis is available for this file type.";
    const staticMl = rulesOnly ? { status: "unavailable", score: null, reason: rulesReason } :
      oldPdfScore ? { status: "unavailable", score: null, reason: "Rescan to get a PDF-specific model score." } : staticReport ? {
      status: staticReport.status,
      score: probability(staticReport.risk_score) ? staticReport.risk_score : null,
      threshold: probability(staticReport.threshold) ? staticReport.threshold : null,
      malicious: typeof staticReport.malicious === "boolean" ? staticReport.malicious : null,
      riskLevel: typeof staticReport.risk_level === "string" ? staticReport.risk_level : null,
      modality: typeof staticReport.modality === "string" ? staticReport.modality : null,
      schema: typeof staticReport.feature_schema_version === "string" ? staticReport.feature_schema_version : null,
      reason: typeof staticReport.reason === "string" ? staticReport.reason : null,
    } : null;
    const llmReport = report(sample, "llm");
    const llm = llmReport ? {
      status: typeof llmReport.explanation_status === "string" ? llmReport.explanation_status : "not_generated",
      text: typeof llmReport.explanation === "string" && llmReport.explanation.trim() ? llmReport.explanation.trim() : null,
      error: typeof llmReport.explanation_error === "string" ? llmReport.explanation_error : null,
    } : null;
    return {
      name: name(sample), active: active(sample), telemetry, risk,
      behavioralUnavailableReason: unvalidatedPdf ? "PDF behavioral scoring needs a validated model." : null,
      behavioralAdvisory: ml?.advisory_only === true,
      behavioralFlagged: risk !== null && typeof ml.malicious === "boolean" ? ml.malicious : null,
      level: risk !== null && typeof ml.risk_level === "string" ? ml.risk_level : "Unavailable",
      source: risk === null ? "Unavailable" : ml.prediction_source === "trained_model" ? "Trained classifier" :
        ml.prediction_source === "heuristic" ? "Heuristic" : "Source not reported",
      threshold: ml && probability(ml.threshold) ? ml.threshold : null,
      anomaly: ml && ["anomaly", "known"].includes(ml.anomaly_prediction) ? ml.anomaly_prediction : null,
      anomalyScore: ml && typeof ml.anomaly_score === "number" && Number.isFinite(ml.anomaly_score) ? ml.anomaly_score : null,
      evidence: ml && Array.isArray(ml.evidence) ? ml.evidence.filter(value => typeof value === "string") : [],
      signatureMatch, signatureName,
      staticMl,
      llm,
      synthetic: Boolean(telemetry.source && telemetry.source.metadata && telemetry.source.metadata.synthetic === true),
      stages: STAGES.map(([key, label]) => {
        const result = stage(sample, key);
        const status = key === "behavioral_ml" && unvalidatedPdf ? "unavailable" :
          result && ["running", "complete", "failed"].includes(result.status) ? result.status : active(sample) ? "pending" : "not_run";
        return { key, label, status, error: status === "failed" ?
          (result.error && typeof result.error.message === "string" ? result.error.message : "This stage failed.") : null };
      }),
    };
  }
  return { STAGES, ACTIVITY, active, name, view };
});
      riskSummary: typeof llmReport.risk_summary === "string" && llmReport.risk_summary.trim() ? llmReport.risk_summary.trim() : null,
      provider: ["openai", "groq"].includes(llmReport.explanation_provider) ? llmReport.explanation_provider : null,
