/* Shared by the browser and Node regression tests; no HTML or network access. */
(function (root, factory) {
  const data = factory();
  if (typeof module === "object" && module.exports) module.exports = data;
  else root.ReportsData = data;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";
  const STAGES = [
    ["signature", "Signature & Reputation"], ["static_analysis", "Static Analysis"],
    ["sandbox", "Windows Sandbox"], ["unified_ml", "Unified ML Analysis"],
    ["llm", "Threat Intelligence Report"],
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
    if (Array.isArray(sample.stages)) return sample.stages.find(r => r && r.stage === key);
    return (Array.isArray(sample.results) ? sample.results : []).filter(r => r && r.stage === key).at(-1);
  }
  function report(sample, key) {
    const result = stage(sample, key);
    const experimental = key === "unified_ml" && result?.status === "partial" && result?.report?.mode === "experimental" && result?.report?.inference_status === "complete";
    return result && (result.status === "complete" || experimental) && object(result.report) ? result.report : null;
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
    return { usable, message, source, counts: counts.map(item => usable ? item : { ...item, value: null, events: null }) };
  }
  function view(sample) {
    const telemetry = sandbox(sample);
    // An explicitly failed/empty sandbox must not make historical ML output look reliable.
    const sandboxResult = stage(sample, "sandbox");
    const invalidTelemetry = sandboxResult && (sandboxResult.status === "failed" ||
      (sandboxResult.status === "complete" && !telemetry.usable));
    const candidate = report(sample, "unified_ml");
    const ml = invalidTelemetry || !report(sample, "static_analysis") || !telemetry.usable || candidate?.input_completeness?.complete !== true ? null : candidate;
    const nativeV3Display = sample.experimental_ml_display === "native-v3";
    const row = stage(sample, "unified_ml");
    let nativeV3 = null;
    if (nativeV3Display) {
      const isNative = row?.report?.model_version === "thcrull-native-v3-supplement02-rf-fixed";
      const e = ml?.experimental_result;
      const scored = isNative && ml?.mode === "experimental" && ml.inference_status === "complete" &&
        ml.security_verdict_eligible === false && probability(e?.score) && e.threshold === 0.62;
      nativeV3 = scored ? { score: e.score, threshold: e.threshold } : { score: null,
        reason: isNative || row?.status === "failed" ? row.reason || row.error?.message || row.report?.reason || "Required evidence is unavailable." :
          active(sample) ? "Waiting for saved static and Windows evidence." : "This report has no native v3 measurement." };
    }
    const experimental = ml?.mode === "experimental" && ml?.inference_status === "complete";
    const score = ml && !experimental ? (ml.score ?? ml.risk_score) : null;
    const risk = probability(score) ? score : null;
    const signature = stage(sample, "signature")?.report;
    const signatureMatch = signature ? (signature.matched ?? sample.signature_match) : null;
    const signatureName = signature && object(signature.match) && typeof signature.match.name === "string" ? signature.match.name : null;
    const staticReport = report(sample, "static_ml");
    const staticMl = staticReport ? {
      status: staticReport.status,
      score: probability(staticReport.risk_score) ? staticReport.risk_score : null,
      threshold: probability(staticReport.threshold) ? staticReport.threshold : null,
      malicious: typeof staticReport.malicious === "boolean" ? staticReport.malicious : null,
      riskLevel: typeof staticReport.risk_level === "string" ? staticReport.risk_level : null,
      modality: typeof staticReport.modality === "string" ? staticReport.modality : null,
      schema: typeof staticReport.feature_schema_version === "string" ? staticReport.feature_schema_version : null,
      reason: typeof staticReport.reason === "string" ? staticReport.reason : null,
    } : null;
    return {
      name: name(sample), active: active(sample), telemetry, risk, experimental, nativeV3,
      level: risk !== null ? (ml.verdict || ml.risk_level || "Assessment available") : "Unavailable",
      source: risk === null ? "Unavailable" : "Combined static + dynamic Random Forest",
      model: ml, legacy: (sample.results || []).filter(r => ["static_ml", "behavioral_ml"].includes(r.stage)),
      threshold: ml && probability(ml.threshold) ? ml.threshold : null,
      anomaly: ml && ["anomaly", "known"].includes(ml.anomaly_prediction) ? ml.anomaly_prediction : null,
      anomalyScore: ml && typeof ml.anomaly_score === "number" && Number.isFinite(ml.anomaly_score) ? ml.anomaly_score : null,
      evidence: ml && Array.isArray(ml.evidence) ? ml.evidence.filter(value => typeof value === "string") : [],
      signatureMatch, signatureName,
      staticMl,
      synthetic: Boolean(telemetry.source && telemetry.source.metadata && telemetry.source.metadata.synthetic === true),
      stages: STAGES.map(([key, label]) => {
        const result = stage(sample, key);
        const status = result && ["queued", "waiting_for_inputs", "running", "complete", "failed", "unavailable", "partial", "skipped"].includes(result.status) ? result.status : "not_recorded";
        const detail = result?.reason || result?.error?.message || result?.report?.reason || result?.report?.explanation_error ||
          (status === "complete" ? key === "signature" ? signatureMatch ? "Known signature matched." : "No known signature matched; this is not an overall clean verdict." :
            key === "static_analysis" ? "Static file evidence saved." : key === "sandbox" ? "Windows observations collected; review collection provenance." :
            key === "unified_ml" ? "Combined model result saved." : "Report generated from the available evidence." :
          status === "waiting_for_inputs" ? "Waiting for required evidence from earlier stages." : status === "queued" ? "Waiting for an available execution slot." :
          status === "running" ? "This stage is running." : status === "not_recorded" ? "No stage result was recorded for this scan." : "Review this stage before drawing a conclusion.");
        return { key, label, status, detail, error: status === "failed" ? detail : null };
      }),
    };
  }
  const STATUS_LABELS = { queued:"Queued", waiting_for_inputs:"Waiting for inputs", running:"Running", complete:"Complete", failed:"Failed", unavailable:"Unavailable", skipped:"Skipped", partial:"Partial", not_recorded:"Not recorded" };
  function overall(sample, vm = view(sample)) {
    if (active(sample)) return sample.status === "queued" ? "Queued" : "Running";
    return sample.analysis_status === "complete" && vm.stages.every(s => s.status === "complete") ? "Analysis complete" : "Partial analysis";
  }
  function elapsed(sample) {
    const ms = sample.job?.elapsed_ms;
    if (!Number.isFinite(ms) || ms < 0) return "Not recorded";
    const seconds = Math.floor(ms / 1000);
    return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
  }
  return { STAGES, ACTIVITY, STATUS_LABELS, active, name, view, overall, elapsed };
});
