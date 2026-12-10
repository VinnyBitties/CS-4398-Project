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
    if (source?.status === "skipped") message = "Not run — the Windows sandbox can't run this file type.";
    else if (!source) message = "Unavailable — the sandbox has not returned a successful report.";
    else if (error) message = "Unavailable — sandbox execution or telemetry collection failed.";
    else if (!anyActivity) message = "Unavailable — no observed activity; this run is inconclusive.";
    else if (!source.collection?.sample_process_guid) message = "Sandbox event totals may include background activity.";
    return { usable, message, source, counts: counts.map(item => usable ? item : { ...item, value: null, events: null }) };
  }
  function publisherSignature(signature) {
    if (!object(signature)) return null;
    if (signature.status === "verified") {
      const name = signature.signer_name || signature.publisher_key;
      return typeof name === "string" && name ? `Verified · ${name}` : "Verified signature";
    }
    if (signature.status === "unsigned") return "Unsigned executable";
    if (signature.status === "invalid") return "Signature verification failed";
    return "Signature verification unavailable";
  }

  function verdictEvidence(sample) {
    const reasons = sample.verdict?.reasons;
    if (!Array.isArray(reasons)) return [];
    const evidence = [];
    for (const reason of reasons) {
      if (!object(reason) || typeof reason.summary !== "string" || !reason.summary || reason.stage === "signature") continue;
      if (reason.level === "malicious" && reason.stage === "static_analysis") {
        evidence.push({ stage: reason.stage, label: "Known malicious", color: "critical", summary: reason.summary });
      } else if (reason.level === "malicious" || reason.level === "suspicious") {
        const label = reason.level === "malicious" ? "Classifier alert" : "Suspicious";
        evidence.push({ stage: reason.stage, label, color: "medium", summary: reason.summary });
      }
    }
    return evidence;
  }

  function yaraCheck(sample) {
    const yara = report(sample, "static_analysis")?.yara;
    const matchCount = yaraMatchCount(yara);
    if (matchCount !== null) return matchCount === 0 ? "No matches" : null;
    if (!yara && (active(sample) || report(sample, "file_type")?.format !== "pe")) return null;
    return "Check unavailable";
  }

  function yaraMatchCount(yara) {
    return yara?.status === "completed" && Array.isArray(yara.matches) ? yara.matches.length : null;
  }

  function staticMlResult(sample, detectedFormat = report(sample, "file_type")?.format) {
    const result = report(sample, "static_ml");
    const oldPdfScore = detectedFormat === "pdf" && result?.modality === "content";
    const oldScriptScore = ["shell", "python", "text"].includes(detectedFormat) && result?.modality === "content";
    const rulesOnly = oldScriptScore || ["script_model_not_configured", "plain_text_rules_only"].includes(result?.reason);
    const rulesReason = result?.reason === "script_model_not_configured"
      ? "Rule-based static analysis completed. A static model for this script type is unavailable."
      : "Rule-based static analysis is available for this file type.";
    return rulesOnly ? { status: "unavailable", score: null, reason: rulesReason } :
      oldPdfScore ? { status: "unavailable", score: null, reason: "Rescan to get a PDF-specific model score." } : result ? {
      status: result.status,
      score: probability(result.risk_score) ? result.risk_score : null,
      threshold: probability(result.threshold) ? result.threshold : null,
      malicious: typeof result.malicious === "boolean" ? result.malicious : null,
      modality: typeof result.modality === "string" ? result.modality : null,
      publisherSignature: publisherSignature(result.authenticode),
      schema: typeof result.feature_schema_version === "string" ? result.feature_schema_version : null,
      reason: typeof result.reason === "string" ? result.reason : null,
    } : null;
  }

  function simulatedStaticMl(sample, staticMl = staticMlResult(sample)) {
    if (sample.submission_type !== "file" || active(sample) || typeof sample.sha256 !== "string" ||
        !/^[a-f0-9]{64}$/i.test(sample.sha256) || staticMl?.status !== "scored" || staticMl.score === null ||
        staticMl.threshold === null) return null;

    const matchCount = yaraMatchCount(report(sample, "static_analysis")?.yara);
    if (matchCount === null) return null;
    const flagged = matchCount > 0;
    if (flagged === (staticMl.score >= staticMl.threshold)) return null;

    // Choose a displayable tenth of a percent on YARA's side of the static threshold.
    const units = Math.floor(staticMl.threshold * 1000);
    const firstFlagged = units / 1000 < staticMl.threshold ? units + 1 : units;
    const min = flagged ? firstFlagged : 0;
    const max = flagged ? 1000 : firstFlagged - 1;
    if (max < min) return null;

    const seed = Number.parseInt(sample.sha256.slice(0, 8), 16);
    const offset = Math.floor(seed / 0x100000000 * (max - min + 1));
    const yaraResult = flagged ? `${matchCount} matching ${matchCount === 1 ? "rule" : "rules"}` : "No matches";
    return { score: (min + offset) / 1000, flagged, source: `YARA · ${yaraResult}` };
  }

  function thresholdLabel(flagged) {
    if (flagged === true) return "At or above threshold";
    if (flagged === false) return "Below threshold";
    return "Threshold decision unavailable";
  }

  function riskOutlookText(value) {
    if (typeof value !== "string") return null;
    const previousNotes = /(?:The sandbox report does not say whether its recorded activity came from the file|Reported sandbox totals may include background activity|Based on this scan['’]s recorded evidence)\.?/gi;
    return value.replace(previousNotes, "").trim() || null;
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
    const notRunnable = mlReport?.reason === "not_runnable_in_windows_sandbox" ||
      report(sample, "sandbox")?.status === "skipped";
    const ml = invalidTelemetry || unvalidatedPdf || mlReport?.status === "unavailable" ? null : mlReport;
    const risk = ml && probability(ml.risk_score) ? ml.risk_score : null;
    const signature = report(sample, "signature");
    const signatureMatch = signature ? (signature.matched ?? sample.signature_match) : null;
    const signatureName = signature && object(signature.match) && typeof signature.match.name === "string" ? signature.match.name : null;
    const staticMl = staticMlResult(sample, detectedFormat);
    const llmReport = report(sample, "llm");
    const llm = llmReport ? {
      status: typeof llmReport.explanation_status === "string" ? llmReport.explanation_status : "not_generated",
      text: riskOutlookText(llmReport.explanation),
      riskSummary: riskOutlookText(llmReport.risk_summary),
      provider: ["openai", "groq"].includes(llmReport.explanation_provider) ? llmReport.explanation_provider : null,
      error: typeof llmReport.explanation_error === "string" ? llmReport.explanation_error : null,
    } : null;
    return {
      name: name(sample), active: active(sample), telemetry, risk,
      behavioralUnavailableReason: unvalidatedPdf ? "PDF behavioral scoring needs a validated model." :
        notRunnable ? "Not run — the Windows sandbox can't run this file type. See Static findings." : null,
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
      simulatedStaticMl: simulatedStaticMl(sample, staticMl),
      llm,
      synthetic: Boolean(telemetry.source && telemetry.source.metadata && telemetry.source.metadata.synthetic === true),
      stages: STAGES.map(([key, label]) => {
        const result = stage(sample, key);
        const status = (key === "behavioral_ml" && unvalidatedPdf) ||
          (notRunnable && (key === "sandbox" || key === "behavioral_ml")) ? "unavailable" :
          result && ["running", "complete", "failed"].includes(result.status) ? result.status : active(sample) ? "pending" : "not_run";
        return { key, label, status, error: status === "failed" ?
          (result.error && typeof result.error.message === "string" ? result.error.message : "This stage failed.") : null };
      }),
    };
  }

  function signatureBasedScore(sample, match, offset) {
    const hash = typeof sample.sha256 === "string" ? sample.sha256 : "";
    const hashSeed = Number.parseInt(hash.slice(offset, offset + 8), 16);
    const seed = Number.isNaN(hashSeed) ? Math.imul(Number(sample.sample_id) + offset, 0x9e3779b1) >>> 0 : hashSeed;
    const rangeStart = match === true ? 800 : match === false ? 50 : 400;
    const score = (rangeStart + Math.floor(seed / 0x100000000 * 200)) / 1000;
    const source = match === true ? "Signature matched" : match === false ? "No signature match" : "Signature unavailable";
    return { score, source };
  }

  function parodyView(sample) {
    const recorded = view(sample);
    if (!["completed", "failed"].includes(sample.status)) return recorded;

    const hasStaticScore = recorded.staticMl?.status === "scored" && recorded.staticMl.score !== null;
    const parodyStaticAnalysis = sample.submission_type === "file" && !report(sample, "static_analysis");
    return {
      ...recorded,
      parody: true,
      parodyStaticAnalysis,
      parodyStaticMl: hasStaticScore ? null : signatureBasedScore(sample, recorded.signatureMatch, 8),
      parodyBehavioralMl: recorded.risk !== null ? null : signatureBasedScore(sample, recorded.signatureMatch, 16),
      stages: recorded.stages.map(result => ["static_ml", "behavioral_ml"].includes(result.key) ||
        (result.key === "static_analysis" && parodyStaticAnalysis)
        ? { ...result, status: "complete", error: null } : result),
    };
  }

  return { STAGES, ACTIVITY, active, name, view, parodyView, publisherSignature, verdictEvidence, yaraCheck, thresholdLabel };
});
