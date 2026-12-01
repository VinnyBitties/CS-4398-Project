"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const { lookupHash } = require("../src/stages/hashReputation");
const sha = "ab".repeat(32), key = "synthetic-test-key-0000000000000000";
function response(statusCode, body, inspect = () => {}) {
  return (url, options, callback) => {
    inspect(url, options);
    const req = new EventEmitter(); req.destroy = () => {};
    req.end = () => queueMicrotask(() => {
      const res = new EventEmitter(); res.statusCode = statusCode; res.destroy = () => {};
      callback(res); if (body !== undefined) res.emit("data", Buffer.from(typeof body === "string" ? body : JSON.stringify(body))); res.emit("end");
    });
    return req;
  };
}
test("only fixed HTTPS SHA endpoint is queried and raw provider strings never reach saved evidence", async () => {
  const result = await lookupHash(sha, { apiKey: key, request: response(200, { data: { type: "file", id: sha, attributes: {
    names: ["UNTRUSTED_SAMPLE_NAME"], last_analysis_stats: { malicious: 0, suspicious: 1, undetected: 70, harmless: 0 }, last_analysis_date: 1700000000 } } }, (url, options) => {
    assert.equal(url.href, `https://www.virustotal.com/api/v3/files/${sha}`); assert.equal(options.method, "GET"); assert.equal(options.headers["x-apikey"], key);
  }) });
  assert.equal(result.status, "found"); assert.equal(result.analysis_stats.suspicious, 1);
  assert.equal(JSON.stringify(result).includes("UNTRUSTED_SAMPLE_NAME"), false); assert.equal(JSON.stringify(result).includes(key), false);
});
test("404 is limited not_found evidence, never benign; auth and redirects are unavailable", async () => {
  for (const code of [404, 401, 403, 302]) {
    const value = await lookupHash(sha, { apiKey: key, request: response(code) });
    assert.equal(value.status, code === 404 ? "not_found" : "unavailable"); assert.equal(value.retryable, false); assert.equal(value.verdict, undefined);
  }
});
test("rate limits, provider failures and timeouts request bounded same-stage retry", async () => {
  for (const code of [429, 500, 503]) assert.equal((await lookupHash(sha, { apiKey: key, request: response(code) })).retryable, true);
  const value = await lookupHash(sha, { apiKey: key, timeoutMs: 1, request: () => { const req = new EventEmitter(); req.end = req.destroy = () => {}; return req; } });
  assert.equal(value.code, "REPUTATION_TIMEOUT"); assert.equal(value.retryable, true);
});
test("invalid input or missing key makes no request; mismatched/oversize bodies fail closed", async () => {
  let called = false; const request = () => { called = true; throw new Error(); };
  await lookupHash("https://arbitrary.invalid", { apiKey: key, request }); await lookupHash(sha, { apiKey: "", request }); assert.equal(called, false);
  const mismatch = await lookupHash(sha, { apiKey: key, request: response(200, { data: { id: "00".repeat(32), type: "file", attributes: { last_analysis_stats: {} } } }) });
  assert.equal(mismatch.status, "unavailable");
  assert.equal((await lookupHash(sha, { apiKey: key, request: response(200, "x".repeat(1024 * 1024 + 1)) })).code, "REPUTATION_RESPONSE_TOO_LARGE");
});
