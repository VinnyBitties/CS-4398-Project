"use strict";
const https = require("node:https");

// Hash lookup only: fixed authority/path, no redirects, upload, rescan or URLs.
// https://docs.virustotal.com/reference/file-info
async function lookupHash(sha256, { apiKey = process.env.VIRUSTOTAL_API_KEY, request = https.request, timeoutMs = 8000 } = {}) {
  const base = { provider: "virustotal", lookup: "sha256", sha256, queried_at: new Date().toISOString(),
    coverage: "Existing VirusTotal file report only; no file was uploaded or rescanned.",
    interpretation: "No match or zero detections is not a benign verdict." };
  const unavailable = (code, retryable = false) => ({ ...base, status: "unavailable", code, retryable });
  if (!/^[a-f0-9]{64}$/.test(sha256 || "")) return unavailable("REPUTATION_HASH_INVALID");
  if (typeof apiKey !== "string" || !/^[!-~]{16,256}$/.test(apiKey)) return unavailable("REPUTATION_NOT_CONFIGURED");
  return new Promise(resolve => {
    let settled = false, timer, req;
    const finish = value => { if (!settled) { settled = true; clearTimeout(timer); resolve(value); } };
    try {
      req = request(new URL(`https://www.virustotal.com/api/v3/files/${sha256}`), {
        method: "GET", agent: false, headers: { "x-apikey": apiKey, Accept: "application/json" },
      }, response => {
        const status = response.statusCode;
        if (status === 404) { finish({ ...base, status: "not_found", retryable: false }); response.destroy(); return; }
        if (status !== 200) {
          finish(unavailable([401, 403].includes(status) ? "REPUTATION_AUTH" : status === 429 ? "REPUTATION_RATE_LIMIT" : "REPUTATION_HTTP_ERROR", status === 429 || status >= 500));
          response.destroy(); return;
        }
        let size = 0; const chunks = [];
        response.on("data", chunk => {
          size += chunk.length;
          if (size > 1024 * 1024) { finish(unavailable("REPUTATION_RESPONSE_TOO_LARGE")); response.destroy(); req.destroy(); }
          else chunks.push(chunk);
        });
        response.on("error", () => finish(unavailable("REPUTATION_NETWORK", true)));
        response.on("end", () => {
          try {
            const value = JSON.parse(Buffer.concat(chunks).toString("utf8"));
            const stats = value?.data?.attributes?.last_analysis_stats;
            const fields = ["malicious", "suspicious", "undetected", "harmless", "timeout", "confirmed-timeout", "failure", "type-unsupported"];
            if (value?.data?.id !== sha256 || value.data.type !== "file" || !stats ||
                !["malicious", "suspicious", "undetected", "harmless"].every(k => Number.isSafeInteger(stats[k]) && stats[k] >= 0)) throw new Error();
            const selected = {};
            for (const k of fields) if (Number.isSafeInteger(stats[k]) && stats[k] >= 0) selected[k] = stats[k];
            const date = value.data.attributes.last_analysis_date;
            finish({ ...base, status: "found", retryable: false, analysis_stats: selected,
              last_analysis_at: Number.isSafeInteger(date) && date >= 0 && date <= 8640000000000 ? new Date(date * 1000).toISOString() : null });
          } catch (_) { finish(unavailable("REPUTATION_RESPONSE_INVALID", true)); }
        });
      });
      timer = setTimeout(() => { finish(unavailable("REPUTATION_TIMEOUT", true)); req.destroy(); }, Math.min(Math.max(timeoutMs, 1), 8000));
      req.on("error", () => finish(unavailable("REPUTATION_NETWORK", true)));
      req.end();
    } catch (_) { finish(unavailable("REPUTATION_REQUEST_INVALID")); }
  });
}
module.exports = { lookupHash };
