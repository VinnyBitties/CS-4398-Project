/* global ReportsData, scans, api, renderAccount, errorMessage */
"use strict";
const $ = id => document.getElementById(id);
const node = (tag, text, className) => { const el = document.createElement(tag); el.textContent = text; if (className) el.className = className; return el; };
let selectedFile = null, pollTimer = null, requestVersion = 0, sampleId = null, submitting = false;
const date = value => value && Number.isFinite(Date.parse(value)) ? new Date(value).toLocaleString() : "Not recorded";
let rotation = 0;

// Keep the original handoff's spin/landing behavior. These coins are decorative;
// stage labels and completion always come from the saved server response.
function spinCoin(coin) {
  if (coin.classList.contains("spinning")) return;
  coin.classList.add("spinning");
  coin.classList.remove("landing");
  void coin.offsetWidth;
}
function landCoin(coin, heads = false) {
  coin.classList.remove("spinning");
  void coin.offsetWidth;
  rotation += 360;
  rotation = heads ? Math.ceil(rotation / 360) * 360 : Math.ceil((rotation - 180) / 360) * 360 + 180;
  coin.classList.add("landing");
  coin.style.transform = `rotateY(${rotation}deg)`;
}
function renderMainCoin(active) {
  const coin = $("main-coin");
  if (active && !coin.classList.contains("spinning")) {
    spinCoin(coin);
    const sound = $("coinFlip"); sound.currentTime = 0;
    sound.play().catch(() => {});
  } else if (!active && coin.classList.contains("spinning")) {
    landCoin(coin, Math.random() < 0.5);
  }
}

function choose(file) {
  $("submission-error").textContent = "";
  if (!file || !file.name.toLowerCase().endsWith(".exe")) { $("submission-error").textContent = "Choose a Windows .exe file."; return; }
  selectedFile = file; $("link-input").value = ""; $("drop-zone-text").textContent = file.name;
}
$("file-input").addEventListener("change", event => choose(event.target.files[0]));
$("link-input").addEventListener("input", () => { selectedFile = null; $("file-input").value = ""; $("drop-zone-text").textContent = "Click or drop to upload."; });
for (const type of ["dragover", "dragleave", "drop"]) $("drop-zone").addEventListener(type, event => {
  event.preventDefault(); $("drop-zone").classList.toggle("drag-over", type === "dragover");
  if (type === "drop") choose(event.dataTransfer.files[0]);
});

function render(sample) {
  const vm = ReportsData.view(sample), overall = ReportsData.overall(sample, vm);
  $("inspecting").textContent = vm.name;
  $("overall-status").textContent = overall;
  $("overall-status").dataset.state = overall === "Partial analysis" ? "partial" : sample.status;
  const fields = [["Scan ID", String(sample.sample_id)], ["SHA-256", sample.sha256 || "Not available for URL lookup"],
    ["Submitted", date(sample.created_at)], ["Started", date(sample.job?.started_at)], ["Finished", date(sample.job?.finished_at)], ["Elapsed", ReportsData.elapsed(sample)]];
  if (Number.isSafeInteger(sample.job?.queue_position) && sample.job.queue_position > 0) fields.push(["Queue", `Position ${sample.job.queue_position}`]);
  $("scan-metadata").replaceChildren(...fields.flatMap(([label, value]) => [node("dt", label), node("dd", value)]));
  for (const [index, stage] of vm.stages.entries()) {
    let li = $("stage-list").children[index];
    if (!li) {
      li = node("li", "", "progress-step");
      const coin = node("div", "", "coin"); coin.setAttribute("aria-hidden", "true");
      coin.append(node("div", "H", "side heads"), node("div", "T", "side tails"));
      const content = node("div", "", "progress-step-content");
      content.append(node("span", `${index + 1}. ${stage.label}`, "stage-name progress-type"), node("span", "", "badge progress-state"), node("p", "", "stage-detail"));
      li.append(coin, content); $("stage-list").append(li);
    }
    const coin = li.querySelector(".coin"), badge = li.querySelector(".progress-state"), detail = li.querySelector("p");
    if (stage.status !== badge.dataset.state) {
      if (stage.status === "running") spinCoin(coin);
      else if (stage.status === "complete") landCoin(coin);
      else coin.classList.remove("spinning");
    }
    const icons = { complete:"✓", failed:"!", running:"◉", unavailable:"—", skipped:"↷", queued:"○", waiting_for_inputs:"○" };
    badge.textContent = `${icons[stage.status] || "—"} ${ReportsData.STATUS_LABELS[stage.status] || "Not recorded"}`;
    badge.dataset.state = stage.status;
    detail.textContent = stage.detail; detail.className = stage.error ? "stage-error" : "stage-detail";
  }
  renderMainCoin(ReportsData.active(sample));
  const missing = vm.stages.filter(s => s.status !== "complete").map(s => `${s.label}: ${s.detail}`);
  $("scan-message").textContent = ReportsData.active(sample) ? "Results update from saved server state. No completion estimate is available." :
    overall === "Partial analysis" ? "Partial analysis. " + missing.join(" ") : "All five stages completed. Review the evidence and model limitations in the saved report.";
  $("view-results").href = "reports.html?sample_id=" + encodeURIComponent(sample.sample_id); $("view-results").hidden = false;
}
async function poll(id, version = requestVersion) {
  const response = await scans.get(id);
  if (version !== requestVersion) return;
  if (!response.ok) { $("scan-message").textContent = "Updates paused. " + errorMessage(response, "Could not retrieve this scan. Reconnect to read its saved state."); $("retry-progress").hidden = false; return; }
  $("retry-progress").hidden = true; render(response.data);
  if (ReportsData.active(response.data)) pollTimer = setTimeout(() => poll(id, version), 1500);
}
async function sendOff() {
  if (submitting) return;
  const link = $("link-input").value.trim();
  if (!selectedFile && !link) { $("submission-error").textContent = "Choose a file or enter a URL."; return; }
  const version = ++requestVersion; submitting = true; $("submit-scan").disabled = true;
  const response = selectedFile ? await scans.submitFile(selectedFile) : await scans.submitLink(link);
  submitting = false; $("submit-scan").disabled = false;
  if (version !== requestVersion) return;
  if (!response.ok) { $("submission-error").textContent = errorMessage(response, "The submission was not accepted."); return; }
  sampleId = response.data.sample_id; $("submitContent").hidden = true; $("progressContent").hidden = false;
  render(response.data);
  window.RetroLoading?.revealInChunks("progress", [...$("progressContent").children]);
  poll(sampleId, version);
}
function resetScan() {
  requestVersion++; clearTimeout(pollTimer); sampleId = null; selectedFile = null;
  window.RetroLoading?.finishReveal("progress"); $("main-coin").classList.remove("spinning", "landing"); $("main-coin").style.transform = "";
  $("stage-list").replaceChildren();
  $("submitContent").hidden = false; $("progressContent").hidden = true; $("view-results").hidden = true; $("view-results").removeAttribute("href");
  $("file-input").value = ""; $("link-input").value = ""; $("submission-error").textContent = ""; $("drop-zone-text").textContent = "Click or drop to upload.";
}
$("submit-scan").addEventListener("click", sendOff); $("scan-again").addEventListener("click", resetScan);
$("retry-progress").addEventListener("click", () => { if (sampleId) poll(sampleId); });
window.addEventListener("pagehide", () => { requestVersion++; clearTimeout(pollTimer); });
async function readiness() {
  const response = await api("/ready"), data = response.data;
  const box = $("dependency-status"); box.replaceChildren();
  box.append(node("strong", "★ SCAN CENTER ★"), node("span", data?.application_ready === true || data?.ready === true ? "Application available" : "Application readiness unconfirmed"));
  for (const [key, title] of [["sandbox", "Windows sandbox"], ["unified_ml", "Unified ML"]]) {
    const dependency = data?.dependencies?.[key];
    box.append(node("span", `${title}: ${dependency?.ready === true ? "ready" : dependency?.reason || "readiness not confirmed"}`));
  }
}
renderAccount("account", "../index.html"); readiness();
