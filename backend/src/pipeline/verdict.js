"use strict";

/**
 * The overall verdict the dashboard shows for one scan, combined from the
 * per-stage results. Computed when a sample is read (not stored), so it
 * covers scans made before it existed and changes in one place if the rules
 * change.
 *
 * Levels, worst first:
 *   malicious   a known-bad signal: signature catalog or hash reputation
 *               match, or the trained behavioral classifier flagged it.
 *   suspicious  a heuristic signal: YARA match, medium/high content findings,
 *               a file whose bytes don't match its extension, or the
 *               heuristic behavioral scorer / a high behavioral risk level.
 *   clean       nothing was flagged AND at least one stage that can actually
 *               look for malicious content ran (content analysis, YARA, hash
 *               reputation, behavioral ML). A signature miss alone is not
 *               enough: it only says the hash isn't in our small catalog.
 *   unknown     nothing was flagged, but nothing could clear it either
 *               (e.g. a PE scanned with only the mock analyzer).
 *
 * The worst level any stage reports wins. A stage that failed or didn't run
 * is listed in `unavailable` and otherwise ignored. A behavioral ML score
 * marked `advisory_only` is shown for review but ignored: it is listed in
 * `advisory`, not `checked`. The LLM stage produces explanation, not a
 * verdict, so it isn't counted.
 *
 * Returns null while the scan is still queued or running.
 */

const LEVELS = ["unknown", "clean", "suspicious", "malicious"];
const rank = (level) => LEVELS.indexOf(level);

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

/**
 * Each assessor looks at one stage's report and returns
 *   { flags: [{ level, summary }], cleared: boolean }
 * `cleared` means the stage performed a real check for malicious content and
 * found nothing, so it counts towards "clean".
 */
const assessors = {
  signature(report) {
    if (report?.matched === true) {
      const what = report.checked === "url" ? "URL or domain" : "file hash";
      return { flags: [{ level: "malicious", summary: `Known-bad ${what} in the signature catalog` }], cleared: false };
    }
    return { flags: [], cleared: false };
  },

  file_type(report) {
    const flags = [];
    if (report?.extension_mismatch === true) {
      const ext = report.extension || "(none)";
      flags.push({
        level: "suspicious",
        summary: `Content is ${report.description || report.format || "a different type"} but the extension is ${ext}`,
      });
    }
    if (report?.risk_level === "high") {
      flags.push({ level: "suspicious", summary: "File type detection raised high-severity warnings" });
    }
    return { flags, cleared: false };
  },

  static_analysis(report) {
    const flags = [];
    let cleared = false;
    const reputation = report?.hash_reputation;
    if (isObject(reputation)) {
      if (reputation.status === "match") {
        flags.push({
          level: "malicious",
          summary: `Hash matched the reputation source${reputation.source ? ` (${reputation.source})` : ""}`,
        });
      } else if (reputation.status === "no_match") {
        cleared = true;
      }
    }
    const yara = report?.yara;
    if (isObject(yara) && yara.status === "completed" && Array.isArray(yara.matches)) {
      if (yara.matches.length) {
        const names = yara.matches.map((m) => m.rule).filter(Boolean).slice(0, 5);
        flags.push({ level: "suspicious", summary: `YARA rule match: ${names.join(", ")}` });
      } else {
        cleared = true;
      }
    }
    return { flags, cleared };
  },

  content_analysis(report) {
    if (!isObject(report)) return { flags: [], cleared: false };
    if (report.risk_level === "high" || report.risk_level === "medium") {
      const findings = Array.isArray(report.findings) ? report.findings : [];
      const top = findings
        .filter((f) => f && (f.severity === "high" || f.severity === "medium"))
        .slice(0, 3)
        .map((f) => f.description || f.id);
      return {
        flags: [
          {
            level: "suspicious",
            summary: top.length ? `${report.risk_level}-severity findings: ${top.join("; ")}` : `${report.risk_level}-severity findings`,
          },
        ],
        cleared: false,
      };
    }
    return { flags: [], cleared: true };
  },

  // Raw telemetry; behavioral_ml is what scores it. Listed so a sandbox
  // failure shows up in `unavailable`.
  sandbox() {
    return { flags: [], cleared: false };
  },

  behavioral_ml(report) {
    if (!isObject(report) || report.advisory_only === true) return { flags: [], cleared: false };
    const score = typeof report.risk_score === "number" ? ` (risk score ${report.risk_score})` : "";
    if (report.malicious === true) {
      // Only the trained classifier is treated as a known-bad signal; the
      // heuristic fallback is evidence, not proof.
      const trained = report.prediction_source === "trained_model";
      return {
        flags: [
          {
            level: trained ? "malicious" : "suspicious",
            summary: `${trained ? "Behavioral classifier" : "Behavioral heuristic"} flagged runtime activity${score}`,
          },
        ],
        cleared: false,
      };
    }
    if (report.risk_level === "high" || report.risk_level === "critical") {
      return { flags: [{ level: "suspicious", summary: `Behavioral risk level ${report.risk_level}${score}` }], cleared: false };
    }
    return { flags: [], cleared: report.malicious === false };
  },
};

/**
 * @param {{ status: string, results: Array<{stage, status, report}> }} view
 *   the sample view from sampleStore (only `status` and `results` are read)
 */
function computeVerdict(view) {
  if (view.status === "queued" || view.status === "running") return null;

  const reasons = [];
  const checked = [];
  const unavailable = [];
  const advisory = [];
  let cleared = false;
  // A job retry can leave the earlier attempt's completed stage rows behind.
  const results = [...new Map((view.results || []).map(result => [result.stage, result])).values()];
  const detectedType = results.findLast(result => result.stage === "file_type" && result.status === "complete");

  for (const result of results) {
    const assess = assessors[result.stage];
    if (!assess) continue; // llm, or a stage this module doesn't know yet
    const unavailableBehavioralScore = result.stage === "behavioral_ml" &&
      (result.report?.status === "unavailable" || detectedType?.report?.format === "pdf");
    // e.g. the sandbox skipping a file type Windows can't run
    const skipped = result.report?.status === "skipped";
    if (result.status !== "complete" || unavailableBehavioralScore || skipped) {
      unavailable.push(result.stage);
      continue;
    }
    if (result.report?.advisory_only === true) {
      advisory.push(result.stage);
      continue;
    }
    const outcome = assess(result.report);
    checked.push(result.stage);
    if (outcome.cleared) cleared = true;
    for (const flag of outcome.flags) reasons.push({ stage: result.stage, ...flag });
  }

  reasons.sort((a, b) => rank(b.level) - rank(a.level));
  let level = reasons.length ? reasons[0].level : cleared ? "clean" : "unknown";

  if (level === "unknown") {
    reasons.push({
      stage: null,
      level: "unknown",
      summary: checked.length
        ? "Nothing was flagged, but no stage that can confirm a file is clean ran"
        : advisory.length
          ? "Only advisory scores completed; they are shown for review but do not set the verdict"
          : "No analysis stage completed",
    });
  }

  return { level, reasons, checked, unavailable, advisory };
}

module.exports = { computeVerdict, LEVELS };
