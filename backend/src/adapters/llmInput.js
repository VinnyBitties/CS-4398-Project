"use strict";

/**
 * Builds the input for the LLM/Threat Intelligence component
 * (llm-threat-intelligence/) from a sample and the reports of the stages
 * that ran before it.
 *
 * `report` matches what llm_analyzer.build_security_prompt() reads:
 *   filename, sha256, static_analysis, ml_analysis, dynamic_analysis
 * (static_analysis is the content_analysis report for non-PE uploads),
 * plus a few fields it ignores today but may use later (submission_type,
 * url, signature). A stage that didn't run or failed contributes {}.
 *
 * `indicators` are what threat_intel.analyze_indicator() looks up:
 * the file hash, the submitted URL and its host, and the public domains and
 * IPs the sample contacted in the sandbox.
 */

const net = require("node:net");
const { attributeSample } = require("./sampleAttribution");

// Sandbox telemetry can run to thousands of events; the prompt only needs
// enough to show what the sample did.
const MAX_EVENTS_PER_LIST = 25;
const MAX_INDICATORS = 50;

function trimTelemetry(telemetry) {
  if (!telemetry || typeof telemetry !== "object") return {};
  const trimmed = {};
  const omitted = {};
  for (const [key, value] of Object.entries(telemetry)) {
    if (Array.isArray(value) && value.length > MAX_EVENTS_PER_LIST) {
      trimmed[key] = value.slice(0, MAX_EVENTS_PER_LIST);
      omitted[key] = value.length - MAX_EVENTS_PER_LIST;
    } else {
      trimmed[key] = value;
    }
  }
  if (Object.keys(omitted).length) trimmed.omitted_events = omitted;
  return trimmed;
}

// Loopback, private, link-local and unspecified addresses say nothing a
// threat feed can look up.
function isPublicIp(ip) {
  const version = net.isIP(ip);
  if (version === 4) {
    const [a, b] = ip.split(".").map(Number);
    return !(
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      a >= 224
    );
  }
  if (version === 6) {
    const lower = ip.toLowerCase();
    return !(lower === "::" || lower === "::1" || /^f[cd]/.test(lower) || /^fe[89ab]/.test(lower));
  }
  return false;
}

function collectIndicators(sample, reports) {
  const seen = new Set();
  const indicators = [];
  function add(indicator, type) {
    if (typeof indicator !== "string") return;
    const value = indicator.trim().replace(/\.$/, "");
    if (!value || indicators.length >= MAX_INDICATORS) return;
    const key = `${type}:${value.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    indicators.push({ indicator: value, type });
  }

  if (sample.submission_type === "file") {
    add(sample.sha256, "hash");
  } else if (sample.submitted_url) {
    add(sample.submitted_url, "url");
    try {
      const host = new URL(sample.submitted_url).hostname.replace(/^\[|\]$/g, "");
      if (net.isIP(host)) {
        if (isPublicIp(host)) add(host, "ip");
      } else {
        add(host, "domain");
      }
    } catch (_) {
      /* the route already validated the URL; nothing more to extract */
    }
  }

  const telemetry = attributeSample(reports.sandbox, sample.sha256).telemetry;
  for (const event of Array.isArray(telemetry.dns) ? telemetry.dns : []) {
    if (event && typeof event.query === "string" && !net.isIP(event.query)) add(event.query, "domain");
  }
  for (const event of Array.isArray(telemetry.network) ? telemetry.network : []) {
    if (event && isPublicIp(event.dest_ip)) add(event.dest_ip, "ip");
  }

  // URLs, domains and IPs found inside a document, script, archive etc.
  // After the sandbox's, which are what the sample actually contacted.
  const found = (reports.content_analysis && reports.content_analysis.indicators) || {};
  for (const url of Array.isArray(found.urls) ? found.urls : []) add(url, "url");
  for (const domain of Array.isArray(found.domains) ? found.domains : []) add(domain, "domain");
  for (const ip of Array.isArray(found.ips) ? found.ips : []) {
    if (isPublicIp(ip)) add(ip, "ip");
  }
  return indicators;
}

function buildLlmInput(sample, reports = {}, stageStates = {}) {
  const ml = reports.unified_ml || {};
  const experimental = ml.mode === "experimental";

  const sandbox = reports.sandbox;
  const attributed = attributeSample(sandbox, sample.sha256);
  const dynamic = sandbox?.telemetry ? { summary: attributed.summary, telemetry: trimTelemetry(attributed.telemetry), collection: sandbox.collection || null,
    attribution: { status: attributed.status, scope: attributed.scope || null, reason: attributed.reason || null },
    environment_summary: attributed.environment_summary,
    cleanup: { status: sandbox.cleanup?.status || null },
    network_context: "Disposable simulated network; intended destinations are not confirmed external infrastructure. Unattributed environment activity is separate from the verified sample process tree." } : {};

  return {
    report: {
      filename: sample.original_filename || sample.submitted_url || "Unknown",
      submission_type: sample.submission_type,
      sha256: sample.submission_type === "file" ? sample.sha256 : null,
      url: sample.submitted_url || null,
      signature: reports.signature || {},
      file_type: reports.file_type || {},
      // llm_analyzer reads static_analysis; for a non-PE upload the
      // content_analysis findings are its static analysis.
      static_analysis: reports.static_analysis || reports.content_analysis || {},
      content_analysis: reports.content_analysis || {},
      // Experimental scores and predictions never enter the verdict provider.
      ml_analysis: experimental ? { status: "unavailable", verdict: null, score: null,
        reason_code: "EXPERIMENTAL_ONLY", mode: "experimental", validated_ml_status: "unavailable" } : ml,
      experimental_ml: experimental,
      dynamic_analysis: dynamic,
      stage_states: stageStates,
      analysis_complete: Boolean(!experimental && sandbox?.collection?.status === "complete" && reports.unified_ml?.status === "complete" && reports.static_analysis &&
        ["signature", "static_analysis", "sandbox", "unified_ml"].every(name => stageStates[name] === "complete")),
      model_limitations: ml.limitations || ["No approved paired-data combined model is installed; no classifier verdict is available."],
    },
    indicators: collectIndicators(sample, reports),
  };
}

module.exports = { buildLlmInput, collectIndicators, isPublicIp, MAX_EVENTS_PER_LIST, MAX_INDICATORS };
