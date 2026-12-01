"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const os = require("node:os");
const crypto = require("node:crypto");
const express = require("express");
const { chromium } = require("playwright");
const { complete, raw } = require("./fixtures");
let browser, server, origin;
test.before(async () => {
  const app = express(); app.use(express.static(path.resolve(__dirname, "../../../website")));
  server = app.listen(0, "127.0.0.1");
  await new Promise(resolve => server.once("listening", resolve));
  origin = `http://127.0.0.1:${server.address().port}`;
  browser = await chromium.launch({ headless: true, executablePath: process.env.DASHBOARD_BROWSER_PATH || undefined });
});
test.after(async () => { if (browser) await browser.close(); if (server) await new Promise(resolve => server.close(resolve)); });
async function setup(t, options = {}) {
  const context = await browser.newContext({ viewport: { width: 1440, height: 1080 } });
  t.after(() => context.close());
  const page = await context.newPage(), errors = [];
  page.on("pageerror", error => errors.push(error.message));
  t.after(() => assert.deepEqual(errors, []));
  await page.addInitScript(() => { window.SENTINEL_API_BASE = location.origin; });
  const all = options.samples || Array.from({ length: 22 }, (_, i) => complete(i + 1));
  const calls = { details: 0, offsets: [], logout: 0 };
  await page.route("**/api/**", async route => {
    const url = new URL(route.request().url());
    const reply = (data, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(data) });
    if (url.pathname === "/api/auth/me") return reply({ user: options.user || null });
    if (url.pathname === "/api/auth/logout") { calls.logout++; return reply({ok:true}); }
    if (url.pathname === "/api/ready") return reply({application_ready:true, dependencies:{sandbox:{ready:false,reason:"Baseline pending"},unified_ml:{ready:false,reason:"Paired training data unavailable"}}});
    if (url.pathname === "/api/samples" && route.request().method() === "POST") return reply(options.submission || complete(1), 202);
    if (url.pathname === "/api/samples") {
      const offset = Number(url.searchParams.get("offset")); calls.offsets.push(offset);
      if (options.historyFailure && options.historyFailure()) return route.abort();
      return reply({ total: all.length, samples: all.slice(offset, offset + 20) });
    }
    const id = Number(url.pathname.split("/").at(-1)); calls.details++;
    if (options.detail) return options.detail({ id, calls, reply, route });
    const sample = all.find(item => item.sample_id === id);
    return reply(sample || { error: "not_found" }, sample ? 200 : 404);
  });
  return { page, calls };
}
test("experimental ML displays execution and limitations without a security score", async t => {
  const sample = complete(); sample.analysis_status = "partial";
  const ml = sample.results.find(x => x.stage === "unified_ml");
  ml.status = "partial";
  ml.report = { mode: "experimental", inference_status: "complete", score: null, verdict: null,
    model_version: "cape-experimental-4398-v1", input_completeness: { complete: true, missing: [] },
    experimental_result: { prediction_label: "publisher-benign", score: .24107142857142855 },
    feature_order: ["file_size", "section_count", "mean_section_entropy", "max_section_entropy", "root_created_child_within_30s"],
    feature_vector: [7168, 3, 2.93, 4.92, 1], limitations: ["Experimental model — limited training data and unverified labels."] };
  const { page } = await setup(t, { samples: [sample] });
  await page.goto(origin + "/dashboard/reports.html?sample_id=1");
  await page.waitForSelector("#scan-content:not([hidden])");
  assert.equal(await page.locator("#risk-value").innerText(), "—");
  assert.match(await page.locator("#model-details").innerText(), /Experimental ML result.*Inference executed successfully.*Measurement transfer: unvalidated.*Model quality: experimental/);
  assert.match(await page.locator("#score-meaning").innerText(), /0\.241071/);
  assert.match(await page.locator("#score-meaning").innerText(), /not a reliable malware probability/i);
});
test("scan charts, safe evidence, signature alert, pagination, refresh, URL selection and responsive layout", async t => {
  const { page } = await setup(t);
  await page.goto(origin + "/dashboard/reports.html?sample_id=1");
  await page.waitForSelector("#scan-content:not([hidden])");
  assert.equal(await page.locator("#risk-value").innerText(), "72");
  assert.match(await page.locator("#risk-threshold").innerText(), /26/);
  assert.equal(await page.locator("#synthetic-notice").isVisible(), true);
  assert.equal(await page.locator("#signature-alert").isVisible(), true);
  await page.locator(".counts-details summary").click();
  assert.deepEqual(await page.locator("#activity-counts td").allTextContents(), ["3", "2", "2", "4", "12"]);
  await page.locator('.event-details[data-key="processes"] summary').click();
  assert.match(await page.locator('.event-details[data-key="processes"] tbody').innerText(), /<img/);
  assert.equal(await page.locator("#scan-content img").count(), 0);
  assert.equal(await page.evaluate(() => window.injected), undefined);
  if (process.env.DASHBOARD_SCREENSHOT_DIR) {
    await page.evaluate(() => window.RetroLoading?.finishAllReveals());
    fs.mkdirSync(process.env.DASHBOARD_SCREENSHOT_DIR, { recursive: true });
    await page.screenshot({ path: path.join(process.env.DASHBOARD_SCREENSHOT_DIR, "reports-desktop.png"), fullPage: true });
  }
  await page.getByRole("button", { name: "Next history page" }).click();
  await page.waitForSelector('.history-item[data-sample-id="21"]');
  await page.locator('.history-item[data-sample-id="21"]').click();
  await page.waitForFunction(() => document.getElementById("sample-label").textContent.includes("SCAN 21"));
  assert.match(page.url(), /sample_id=21/);
  assert.match(page.url(), /page=2/);
  await page.reload();
  await page.waitForSelector('.history-item[aria-current="true"][data-sample-id="21"]');
  await page.waitForSelector("#scan-content:not([hidden])");
  assert.match(await page.locator("#sample-label").innerText(), /SCAN 21/);
  await page.setViewportSize({ width: 390, height: 844 });
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  if (process.env.DASHBOARD_SCREENSHOT_DIR) {
    await page.waitForFunction(() => !document.querySelector(".retro-reveal"));
    await page.screenshot({ path: path.join(process.env.DASHBOARD_SCREENSHOT_DIR, "reports-mobile.png"), fullPage: true });
  }
});
test("connection failure pauses polling, Retry resumes, and terminal scan stops polling", async t => {
  let state = "running";
  const { page, calls } = await setup(t, { detail: async ({ id, reply, route }) => {
    if (state === "error") return route.abort();
    const sample = complete(id); sample.status = state;
    if (state === "running") sample.results = [{ stage: "sandbox", status: "running" }];
    return reply(sample);
  } });
  await page.goto(origin + "/dashboard/reports.html?sample_id=1");
  await page.waitForSelector("#scan-content:not([hidden])");
  assert.match(await page.locator("#stage-list").innerText(), /Not recorded/);
  state = "error";
  await page.waitForSelector("#retry-detail:not([hidden])");
  const failedCalls = calls.details;
  await page.waitForTimeout(2200);
  assert.equal(calls.details, failedCalls);
  state = "completed";
  await page.getByRole("button", { name: "Retry scan", exact: true }).click();
  await page.waitForFunction(() => document.getElementById("risk-value").textContent === "72");
  const finalCalls = calls.details;
  await page.waitForTimeout(2200);
  assert.equal(calls.details, finalCalls);
});

test("report keeps observed indicators and progression gaps readable without trusting markup or demo reputation", async t => {
  const sample = complete();
  sample.results = sample.results.filter(row => row.stage !== "llm");
  sample.results.push({stage:"llm",status:"complete",report:{
    threat_intel_source:"prototype_demo_catalog",
    threat_intel:[{type:"domain",indicator:'<img src=x onerror="window.injected=true">',message:"No live reputation check."}],
    explanation:{summary:"Partial evidence.",findings:[],techniques:[],limitations:[],attack_progression:[],
      progression_gaps:["Windows execution was unavailable."],recommendations:["Keep the sample quarantined until dynamic analysis is available."]},
  }});
  const {page}=await setup(t,{samples:[sample]});
  await page.goto(origin+"/dashboard/reports.html?sample_id=1");
  await page.waitForSelector("#scan-content:not([hidden])");
  assert.match(await page.locator("#report-progression").innerText(),/Gap: Windows execution was unavailable/);
  assert.match(await page.locator("#report-indicators").innerText(),/Demonstration catalog only; not a live reputation verdict/);
  assert.match(await page.locator("#report-recommendations").innerText(),/Keep the sample quarantined/);
  assert.equal(await page.locator("#report-indicators img").count(),0);
  assert.equal(await page.evaluate(()=>window.injected),undefined);
});
test("completed scan with sandbox failure shows failure and unavailable graphs", async t => {
  const sample = complete(); sample.results[1].status = "failed"; sample.results[1].error = { message: "Failed to reach sandbox service" };
  const { page } = await setup(t, { samples: [sample] });
  await page.goto(origin + "/dashboard/reports.html");
  await page.waitForSelector("#scan-content:not([hidden])");
  assert.equal(await page.locator("#risk-value").innerText(), "—");
  assert.match(await page.locator("#stage-list").innerText(), /Failed to reach sandbox service/);
  assert.equal(await page.locator("#job-status").innerText(), "Partial analysis");
  assert.equal(await page.locator("#legacy-model-panel").isVisible(), false);
  assert.match(await page.locator("#activity-message").innerText(), /Unavailable/);
});
test("empty history, network retry, and unknown scan ID have explicit states", async t => {
  let fail = true;
  const { page } = await setup(t, { samples: [], historyFailure: () => fail });
  await page.goto(origin + "/dashboard/reports.html?sample_id=9");
  await page.waitForSelector("#retry-history:not([hidden])");
  await page.waitForFunction(() => document.getElementById("detail-message").textContent.includes("belongs to another account"));
  fail = false;
  await page.getByRole("button", { name: "Retry history" }).click();
  await page.waitForFunction(() => document.getElementById("history-message").textContent.includes("No scans yet"));
  assert.equal(await page.locator("#next-page").isDisabled(), true);
  assert.equal(await page.locator("#scan-content").isVisible(), false);
});
test("historical classifiers remain readable without becoming a unified score", async t => {
  const sample = raw(); const ml = sample.results[2].report;
  sample.results[2].stage = "behavioral_ml"; ml.prediction_source = "heuristic"; ml.risk_score = .2; ml.anomaly_score = -.17; delete ml.threshold;
  const { page } = await setup(t, { samples: [sample] });
  await page.goto(origin + "/dashboard/reports.html");
  await page.waitForSelector("#scan-content:not([hidden])");
  assert.equal(await page.locator("#risk-value").innerText(), "—");
  assert.match(await page.locator("#risk-source").innerText(), /No complete combined/);
  assert.match(await page.locator("#risk-threshold").innerText(), /unavailable/);
  await page.locator("#legacy-model-panel > details > summary").click(); await page.locator("#legacy-model-output summary").click(); assert.match(await page.locator("#legacy-model-output").innerText(), /-0.17/);
});
test("Home exposes View results immediately after submission and hides it on reset", async t => {
  const { page } = await setup(t);
  await page.goto(origin + "/dashboard/home.html");
  await page.locator('input[type="file"]').setInputFiles({ name: "synthetic.exe", mimeType: "application/octet-stream", buffer: Buffer.from("synthetic browser fixture") });
  await page.evaluate(() => sendOff());
  await page.waitForSelector("#view-results:not([hidden])");
  assert.equal(await page.locator("#view-results").getAttribute("href"), "reports.html?sample_id=1");
  await page.locator("#view-results").click();
  await page.waitForSelector("#scan-content:not([hidden])");
  assert.match(await page.locator("#sample-label").innerText(), /SCAN 1/);
  await page.goto(origin + "/dashboard/home.html");
  await page.evaluate(() => resetScan());
  assert.equal(await page.locator("#view-results").isVisible(), false);
});

test("five-stage Home uses persisted state, explains partial evidence, and hides Google identity", async t => {
  const sample = complete(); sample.status = "running"; sample.analysis_status = "running";
  sample.job.queue_position = 2; sample.job.elapsed_ms = 12000;
  sample.results[1] = {stage:"sandbox",status:"waiting_for_inputs",reason:"Waiting for the approved Windows baseline."};
  sample.results[2] = {stage:"unified_ml",status:"waiting_for_inputs",reason:"Static and dynamic evidence are required."};
  sample.results[4] = {stage:"llm",status:"queued",reason:"Waiting for analysis evidence."};
  const {page,calls} = await setup(t,{samples:[sample],submission:sample,user:{username:"google_private-provider-id",displayName:"Kyle"}});
  await page.goto(origin + "/dashboard/home.html");
  await page.locator('input[type="file"]').setInputFiles({name:"benign-ui.exe",mimeType:"application/octet-stream",buffer:Buffer.from("UI fixture only")});
  await page.getByRole("button",{name:"Submit",exact:true}).click();
  await page.waitForSelector("#progressContent:not([hidden])");
  assert.equal(await page.locator("#stage-list > li").count(),5);
  assert.deepEqual(await page.locator("#stage-list .stage-name").allTextContents(),[
    "1. Signature & Reputation","2. Static Analysis","3. Windows Sandbox","4. Unified ML Analysis","5. Threat Intelligence Report"]);
  assert.match(await page.locator("#scan-metadata").innerText(),/Position 2/);
  assert.match(await page.locator("#scan-metadata").innerText(),/0m 12s/);
  assert.match(await page.locator("#account").innerText(),/Kyle/);
  assert.doesNotMatch(await page.locator("body").innerText(),/google_private|SCAN CENTER ONLINE|Static ML Score|Behavioral ML Score/);
  const savedLabels=await page.locator("#stage-list .badge").allTextContents();
  await page.waitForTimeout(1700);
  assert.deepEqual(await page.locator("#stage-list .badge").allTextContents(),savedLabels);
  sample.status="completed"; sample.analysis_status="partial"; sample.job.queue_position=null;
  sample.results[1]={stage:"sandbox",status:"unavailable",reason:"Windows baseline not accepted."};
  sample.results[2]={stage:"unified_ml",status:"unavailable",reason:"Paired labeled training data unavailable."};
  sample.results[4]={stage:"llm",status:"complete",report:{}};
  await page.waitForFunction(()=>document.getElementById("overall-status").textContent==="Partial analysis");
  assert.match(await page.locator("#scan-message").innerText(),/Paired labeled training data unavailable/);
  assert.match(await page.locator("#dependency-status").innerText(),/Application available/);
  if(process.env.DASHBOARD_SCREENSHOT_DIR) await page.screenshot({path:path.join(process.env.DASHBOARD_SCREENSHOT_DIR,"home-desktop.png"),fullPage:true});
  await page.setViewportSize({width:390,height:844});
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  if(process.env.DASHBOARD_SCREENSHOT_DIR) await page.screenshot({path:path.join(process.env.DASHBOARD_SCREENSHOT_DIR,"home-mobile.png"),fullPage:true});
  await page.getByRole("button",{name:"Scan another",exact:true}).click();
  assert.equal(await page.locator("#submitContent").isVisible(),true);
  await page.getByRole("link",{name:"Log out",exact:true}).click();
  await page.waitForURL(origin+"/index.html"); assert.equal(calls.logout,1);
});

test("original gold panels and top-to-bottom reveal are cosmetic and keep saved stage states", async t => {
  const sample = complete(); sample.status = "queued";
  sample.results = ["signature", "static_analysis", "sandbox", "unified_ml", "llm"].map(stage => ({stage, status:"queued", reason:"Waiting in the saved queue."}));
  const {page} = await setup(t, {samples:[sample], submission:sample});
  await page.emulateMedia({reducedMotion:"no-preference"});
  await page.goto(origin + "/dashboard/home.html");
  const visual = await page.evaluate(() => ({
    background:getComputedStyle(document.body).backgroundImage,
    border:getComputedStyle(document.querySelector(".content-container")).borderTopStyle,
    animation:getComputedStyle(document.querySelector(".page-heading")).animationName,
    headingDelay:parseFloat(document.querySelector(".page-heading").style.getPropertyValue("--render-delay")),
    footerDelay:parseFloat(document.querySelector(".retro-footer").style.getPropertyValue("--render-delay")),
  }));
  assert.match(visual.background,/radial-gradient/); assert.equal(visual.border,"outset");
  assert.equal(visual.animation,"retro-paint"); assert.ok(visual.footerDelay > visual.headingDelay);
  assert.equal(await page.locator("#main-coin .side").count(),2);
  await page.getByRole("button",{name:"Skip animation",exact:true}).click();
  assert.equal(await page.locator(".retro-reveal").count(),0);
  await page.locator('input[type="file"]').setInputFiles({name:"visual-only.exe",mimeType:"application/octet-stream",buffer:Buffer.from("UI fixture")});
  await page.getByRole("button",{name:"Submit",exact:true}).click();
  await page.waitForSelector("#progressContent:not([hidden])");
  await page.evaluate(() => { window.firstStageCoin = document.querySelector("#stage-list .coin"); });
  const labels=await page.locator("#stage-list .badge").allTextContents();
  await page.waitForTimeout(1800);
  assert.deepEqual(await page.locator("#stage-list .badge").allTextContents(),labels);
  assert.equal(await page.locator("#stage-list .spinning").count(),0);
  assert.equal(await page.locator('#stage-list [data-state="complete"]').count(),0);
  assert.equal(await page.evaluate(() => window.firstStageCoin === document.querySelector("#stage-list .coin")), true);
  sample.results[0].status = "running";
  await page.waitForSelector("#stage-list > li:first-child .coin.spinning");
  sample.results[0].status = "complete";
  await page.waitForSelector("#stage-list > li:first-child .coin.landing");
  assert.match(await page.locator("#stage-list > li:first-child .badge").innerText(), /Complete/);
  assert.equal(await page.evaluate(() => getComputedStyle(window.firstStageCoin).transitionDuration), "2.5s");
  assert.equal(await page.evaluate(() => window.firstStageCoin === document.querySelector("#stage-list .coin")), true);
  await page.emulateMedia({reducedMotion:"reduce"});
  assert.equal(await page.evaluate(() => getComputedStyle(window.firstStageCoin).transitionDuration), "0s");
  await page.emulateMedia({reducedMotion:"reduce"}); await page.reload();
  assert.equal(await page.locator(".retro-reveal").count(),0);
});

test("versioned shared assets avoid stale account code and null identities on both pages", async t => {
  const {page}=await setup(t,{user:{username:null,display_name:"null",displayName:null}});
  const versions=[];
  await page.route("**/api.js*",route=>{
    const version=new URL(route.request().url()).searchParams.get("v"); versions.push(version);
    return version ? route.continue() : route.fulfill({contentType:"text/javascript",body:"window.staleAccountCode=true"});
  });
  const expected=crypto.createHash("sha256").update(fs.readFileSync(path.resolve(__dirname,"../../../website/api.js"))).digest("hex").slice(0,12);
  for(const name of ["home","reports"]) {
    await page.goto(origin+`/dashboard/${name}.html`);
    await page.waitForFunction(()=>document.querySelector("#account .account-name")?.textContent==="Signed in");
    assert.equal(await page.evaluate(()=>window.staleAccountCode),undefined);
    assert.doesNotMatch(await page.locator("#account").innerText(),/null|undefined|google_/i);
    const assets=await page.locator('script[src],link[rel="stylesheet"]').evaluateAll(nodes=>nodes.map(node=>node.getAttribute("src")||node.getAttribute("href")));
    assert.ok(assets.every(value=>/[?]v=[a-f0-9]{12}$/.test(value)));
  }
  assert.deepEqual(versions,[expected,expected]);
});

test("a delayed previous scan cannot overwrite the selected scan's panels", async t => {
  let release;
  const delayed = new Promise(resolve => { release = resolve; });
  t.after(() => release());
  const first = complete(1), second = complete(2);
  second.original_filename = "Second synthetic fixture.exe";
  second.results[0].report.matched = false;
  second.results[1].report.summary.processes_created = 9;
  second.results[2].report.score = .83;
  second.results[2].report.anomaly_prediction = "known";
  const { page } = await setup(t, { samples: [first, second], detail: async ({ id, reply }) => {
    if (id === 1) await delayed;
    return reply(id === 1 ? first : second);
  } });
  await page.goto(origin + "/dashboard/reports.html?sample_id=1");
  await page.locator('.history-item[data-sample-id="2"]').click();
  await page.waitForFunction(() => document.getElementById("risk-value").textContent === "83");
  release();
  await page.waitForTimeout(100);
  assert.equal(await page.locator("#sample-name").innerText(), second.original_filename);
  assert.equal(await page.locator("#risk-value").innerText(), "83");
  assert.equal(await page.locator("#activity-counts td").first().textContent(), "9");
  assert.equal(await page.locator("#signature-alert").isVisible(), false);
  assert.equal(await page.locator("#legacy-model-panel").isVisible(), false);
  assert.match(page.url(), /sample_id=2/);
});

test("Home upload persists a scan and opens Reports through the real backend API", async t => {
  const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-dashboard-"));
  const root = path.resolve(__dirname, "../../..");
  // Load backend modules only after isolating their database, uploads and services.
  Object.assign(process.env, {
    DATABASE_URL: "", DATABASE_PATH: path.join(temporary, "scans.db"),
    UPLOAD_DIR: path.join(temporary, "uploads"), SANDBOX_URL: "", LLM_DIR: "",
    SIGNATURE_HASHLIST_PATH: "", WEBSITE_DIR: path.join(root, "website"),
    ANALYZER_SCRIPT_PATH: path.join(root, "backend/scripts/mock_analyze.py"),
    PYTHON_PATH: process.env.DASHBOARD_PYTHON_PATH || (process.platform === "win32" ? path.join(root, ".venv/Scripts/python.exe") : "python3"),
  });
  const db = require("../../src/db");
  const { queue } = require("../../src/queue/jobQueue");
  const { createApp } = require("../../src/app");
  await db.ready;
  await queue.start();
  const apiServer = createApp().listen(0, "127.0.0.1");
  await new Promise(resolve => apiServer.once("listening", resolve));
  const context = await browser.newContext();
  t.after(async () => {
    await context.close();
    queue.stop();
    await new Promise(resolve => apiServer.close(resolve));
    while (queue.stats().active) await new Promise(resolve => setTimeout(resolve, 50));
    await db.close();
    const relative = path.relative(path.resolve(os.tmpdir()), path.resolve(temporary));
    assert.ok(relative && !relative.startsWith("..") && !path.isAbsolute(relative));
    fs.rmSync(temporary, { recursive: true, force: true });
  });
  const page = await context.newPage();
  await page.addInitScript(() => { window.SENTINEL_API_BASE = location.origin; });
  const apiOrigin = `http://127.0.0.1:${apiServer.address().port}`;
  await page.goto(apiOrigin + "/dashboard/home.html");
  await page.locator('input[type="file"]').setInputFiles({ name: "synthetic-stored-fixture.exe", mimeType: "application/octet-stream", buffer: Buffer.from("Synthetic dashboard fixture; mock analyzer only.") });
  await page.evaluate(() => sendOff());
  await page.waitForSelector("#view-results:not([hidden])");
  await page.locator("#view-results").click();
  await page.waitForSelector("#scan-content:not([hidden])");
  await page.waitForFunction(() => document.getElementById("job-status")?.textContent === "Partial analysis");
  assert.equal(await page.locator("#sample-name").innerText(), "synthetic-stored-fixture.exe");
  const response = await context.request.get(apiOrigin + "/api/samples?limit=20&offset=0");
  const history = await response.json();
  assert.equal(history.total, 1);
  const detailResponse = await context.request.get(apiOrigin + "/api/samples/" + history.samples[0].sample_id);
  const detail = await detailResponse.json();
  assert.equal(detail.results.find(result => result.stage === "static_analysis").status, "complete");
  assert.equal(await page.locator("#risk-level").innerText(), "Unavailable");
  await page.reload();
  await page.waitForSelector("#scan-content:not([hidden])");
  assert.equal(await page.locator("#sample-name").innerText(), "synthetic-stored-fixture.exe");
});

test("native v3 is the sole experimental score and missing inputs carry their reason", async t => {
  const scored = complete(1), missing = complete(2), historical = complete(3);
  for (const sample of [scored, missing, historical]) sample.experimental_ml_display = "native-v3";
  const model = sample => sample.results.find(row => row.stage === "unified_ml");
  const version = "thcrull-native-v3-supplement02-rf-fixed";
  Object.assign(model(scored), { status: "partial", report: { mode: "experimental", model_version: version,
    inference_status: "complete", security_verdict_eligible: false, input_completeness: { complete: true },
    experimental_result: { score: 0.414192, threshold: 0.62 } } });
  Object.assign(model(missing), { status: "unavailable", report: { mode: "experimental", model_version: version, reason: "Missing Windows evidence." } });
  const { page } = await setup(t, { samples: [scored, missing, historical] });
  for (const sample of [scored, missing, historical]) {
    await page.goto(origin + "/dashboard/reports.html?sample_id=" + sample.sample_id);
    await page.waitForSelector("#native-v3-panel:visible");
    assert.equal(await page.locator("#native-v3-score").textContent(), sample === scored ? "0.4142" : "v3 score unavailable");
    assert.match(await page.locator("#native-v3-detail").textContent(), sample === scored ? /Below threshold 0\.62/ :
      sample === missing ? /Missing Windows evidence/ : /no native v3 measurement/);
    for (const selector of ["#static-ml-panel", "#legacy-model-panel", "#combined-model-panel"])
      assert.equal(await page.locator(selector).isVisible(), false);
  }
});
