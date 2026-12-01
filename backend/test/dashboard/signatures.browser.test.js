"use strict";
require("../helpers/testDb");
process.env.DATABASE_URL = ""; // Browser fixtures always use isolated SQLite.
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs"), os = require("node:os"), path = require("node:path");
const { chromium } = require("playwright");
const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-signature-browser-"));
process.env.UPLOAD_DIR = directory;
process.env.SIGNATURE_REVIEWER_USERNAMES = "fixtureReviewer";
process.env.COOKIE_SECURE = "false";
process.env.WEBSITE_DIR = path.resolve(__dirname, "../../../website");
const db = require("../../src/db");
const { stages, signatureStage } = require("../../src/pipeline/stages");
// Explicitly constructed test fixtures replace only external analysis. The real
// upload, hashing, queue, stores, review API and browser UI run end to end.
// The fixture is deliberately not marked synthetic in its payload, so this
// isolated test can exercise capture. Production synthetic reports are excluded.
stages.splice(0, stages.length, signatureStage,
  { name: "sandbox", appliesTo: ["file"], run: async () => ({ report: {
    summary: { process_count: 2, network_count: 0, dns_count: 1, file_drops_count: 0, registry_count: 0 },
    telemetry: { processes: [{ image: '<img src=x onerror="window.injected=true">' }], network: [], dns: [{ query: "fixture.test" }], file_drops: [], registry: [] },
  } }) },
  { name: "behavioral_ml", appliesTo: ["file"], run: async () => ({ report: {
    malicious: true, risk_score: .369, risk_level: "low", threshold: .26,
    prediction_source: "trained_model", anomaly_source: "trained_model", anomaly_prediction: "anomaly", anomaly_score: -.1,
    models: { classifier: { loaded: true, version: "test-fixture" }, anomaly: { loaded: true, version: "test-fixture" } }, evidence: ["Constructed browser test fixture"],
  } }) });
const { queue } = require("../../src/queue/jobQueue");
let browser, server, origin;
test.before(async () => {
  const password = await require("../../src/auth/passwords").hashPassword("fixture-password");
  const users = require("../../src/store/userStore");
  await users.createUser("fixtureReviewer", password); await users.createUser("fixtureOwner", password);
  server = require("../../src/app").createApp().listen(0, "127.0.0.1");
  await new Promise(resolve => server.once("listening", resolve)); origin = `http://127.0.0.1:${server.address().port}`;
  await queue.start();
  browser = await chromium.launch({ headless: true, executablePath: process.env.DASHBOARD_BROWSER_PATH || undefined });
});
test.after(async () => {
  queue.stop(); if (browser) await browser.close();
  if (server) await new Promise(resolve => server.close(resolve)); await db.close();
  assert.equal(path.dirname(directory), path.resolve(os.tmpdir())); fs.rmSync(directory, { recursive: true, force: true });
});

test("fixture upload, pending warning, reviewer approval, repeat match, revocation and responsive safe evidence", async t => {
  const owner = await browser.newContext({ reducedMotion: "reduce" });
  const reviewer = await browser.newContext({ reducedMotion: "reduce", viewport: { width: 1440, height: 1080 } });
  t.after(async () => { await owner.close(); await reviewer.close(); });
  for (const [context, username] of [[owner, "fixtureOwner"], [reviewer, "fixtureReviewer"]]) {
    await context.addInitScript(() => { window.SENTINEL_API_BASE = location.origin; });
    assert.equal((await context.request.post(origin + "/api/auth/login", { data: { username, password: "fixture-password" } })).status(), 200);
  }
  const page = await owner.newPage(), review = await reviewer.newPage(), errors = [];
  for (const p of [page, review]) p.on("pageerror", e => errors.push(e.message));
  async function upload(filename) {
    await page.goto(origin + "/dashboard/home.html");
    await page.locator("#file-input").setInputFiles({ name: filename, mimeType: "application/octet-stream", buffer: Buffer.from("INERT BROWSER TEST FIXTURE, NOT AN EXECUTABLE") });
    await page.getByRole("button", { name: "Submit", exact: true }).click();
    await page.locator("#view-results").click();
    await page.waitForSelector("#scan-content:not([hidden])");
    await page.waitForFunction(() => /partial analysis|analysis complete/i.test(document.getElementById("job-status").textContent));
  }
  await upload("browser-fixture.exe");
  assert.match(await page.locator("#learning-status").innerText(), /unconfirmed/i);
  assert.equal(await page.locator("#signature-alert").isVisible(), false);
  const firstUrl = page.url();
  await page.goto(origin + "/dashboard/signatures.html");
  await page.waitForFunction(() => document.getElementById("access-message").textContent.includes("designated reviewer"));
  assert.equal(await page.locator("#review-workspace").isVisible(), false);
  await review.goto(origin + "/dashboard/signatures.html");
  await review.locator("#candidate-list button").first().click();
  await review.waitForSelector("#candidate-content:not([hidden])");
  await review.locator("#occurrences summary").first().click();
  assert.match(await review.locator("#occurrences pre").first().innerText(), /<img/);
  assert.equal(await review.locator("#occurrences img").count(), 0);
  assert.equal(await review.evaluate(() => window.injected), undefined);
  assert.match(await review.locator("#occurrences").innerText(), /unverified/);
  assert.match(await review.locator("#occurrences").innerText(), /0.369/);
  await review.reload(); await review.waitForSelector("#candidate-content:not([hidden])");
  if (process.env.DASHBOARD_SCREENSHOT_DIR) {
    fs.mkdirSync(process.env.DASHBOARD_SCREENSHOT_DIR, { recursive: true });
    await review.screenshot({ path: path.join(process.env.DASHBOARD_SCREENSHOT_DIR, "signatures-desktop.png"), fullPage: true });
  }
  await review.setViewportSize({ width: 390, height: 844 });
  assert.equal(await review.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  if (process.env.DASHBOARD_SCREENSHOT_DIR) await review.screenshot({ path: path.join(process.env.DASHBOARD_SCREENSHOT_DIR, "signatures-mobile.png"), fullPage: true });
  async function decide(action, reason, status) {
    await review.locator("#review-action").selectOption(action); await review.locator("#review-reason").fill(reason);
    await review.locator("#submit-review").click();
    await review.waitForFunction(value => document.getElementById("candidate-status").textContent === value, status);
    assert.match(await review.locator("#review-history").innerText(), new RegExp(reason));
  }
  await decide("confirm", "Controlled test fixture approval", "Reviewer-confirmed");
  await upload("renamed-browser-fixture.exe");
  assert.equal(await page.locator("#signature-alert").isVisible(), true);
  const matchedUrl = page.url();
  await decide("revoke", "Controlled test fixture revocation", "Revoked");
  await upload("revoked-browser-fixture.exe");
  assert.equal(await page.locator("#signature-alert").isVisible(), false);
  assert.match(await page.locator("#learning-status").innerText(), /revoked/i);
  await page.goto(matchedUrl); await page.waitForSelector("#scan-content:not([hidden])");
  assert.equal(await page.locator("#signature-alert").isVisible(), true);
  await page.goto(firstUrl); await page.waitForSelector("#scan-content:not([hidden])");
  assert.equal(await page.locator("#signature-alert").isVisible(), false);
  assert.deepEqual(errors, []);
});
