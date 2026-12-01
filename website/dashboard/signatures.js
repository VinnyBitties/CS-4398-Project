/* global api, signatureCandidates, renderAccount, errorMessage */
"use strict";
(() => {
  const $ = id => document.getElementById(id);
  const node = (tag, value, className) => { const el = document.createElement(tag); if (value !== undefined) el.textContent = value; if (className) el.className = className; return el; };
  const labels = { pending: "Unconfirmed", confirmed: "Reviewer-confirmed", rejected: "Rejected", revoked: "Revoked" };
  const actions = { pending: [["confirm", "Confirm threat signature"], ["reject", "Reject finding"]], confirmed: [["revoke", "Revoke signature"]], rejected: [["reopen", "Reopen for review"]], revoked: [["reopen", "Reopen for review"]] };
  let offset = 0, evidenceOffset = 0, selected = null, current = null, listRequest = 0, detailRequest = 0, busy = false;
  function message(value, retry = false) { $("review-message").textContent = value; $("review-message").hidden = !value; $("retry-candidate").hidden = !retry; }
  async function loadList() {
    const seq = ++listRequest;
    $("list-message").textContent = "Loading findings…";
    $("previous-candidates").disabled = $("next-candidates").disabled = true;
    const response = await signatureCandidates.list($("candidate-filter").value, offset);
    if (seq !== listRequest) return;
    if (!response.ok) { $("list-message").textContent = errorMessage(response, "Could not load findings. Use Refresh to retry."); return; }
    const { candidates, total } = response.data;
    if (offset >= total && offset > 0) { offset = Math.max(0, Math.ceil(total / 20) - 1) * 20; return loadList(); }
    $("candidate-list").replaceChildren(...candidates.map(c => {
      const item = node("li"), button = node("button", undefined, "history-item");
      button.setAttribute("aria-current", String(c.id === selected));
      button.append(node("span", `#${c.id} · ${labels[c.status]}`, "history-name"), node("span", c.sha256, "history-name"), node("span", `${c.occurrence_count} detection(s)`, "history-date"));
      button.addEventListener("click", () => select(c.id)); item.append(button); return item;
    }));
    $("list-message").textContent = total ? `${total} finding(s)` : "No findings with this status.";
    $("candidate-page").textContent = `Page ${offset / 20 + 1} of ${Math.max(1, Math.ceil(total / 20))}`;
    $("previous-candidates").disabled = offset === 0;
    $("next-candidates").disabled = offset + 20 >= total;
  }
  function select(id) {
    selected = id; evidenceOffset = 0; current = null;
    const url = new URL(location.href); url.searchParams.set("candidate_id", id); history.replaceState({}, "", url);
    $("candidate-content").hidden = true; $("review-reason").value = "";
    loadDetail(); loadList();
  }
  async function loadDetail(successMessage = "") {
    if (!selected) return;
    const seq = ++detailRequest, id = selected;
    message("Loading evidence…");
    const response = await signatureCandidates.get(id, evidenceOffset);
    if (seq !== detailRequest || id !== selected) return;
    if (!response.ok) {
      current = null; $("candidate-content").hidden = true;
      message(errorMessage(response, "Could not load the selected finding."), true); return;
    }
    const firstRender = current === null;
    current = response.data; render(current); message(successMessage);
    if (firstRender) window.RetroLoading?.revealInChunks("candidate", [...$("candidate-content").children]);
  }
  function render(c) {
    $("candidate-content").hidden = false;
    $("candidate-title").textContent = `Finding #${c.id}`; $("candidate-hash").textContent = c.sha256;
    $("candidate-status").textContent = labels[c.status]; $("candidate-status").dataset.state = c.status;
    $("candidate-dates").textContent = `First detected: ${c.first_detected_at} · Last detected: ${c.last_detected_at}`;
    $("review-action").replaceChildren(...actions[c.status].map(([value, text]) => { const option = node("option", text); option.value = value; return option; }));
    $("submit-review").disabled = busy;
    $("occurrence-message").textContent = `${c.occurrence_count} detection(s). Showing ${c.occurrences.length ? evidenceOffset + 1 : 0}–${evidenceOffset + c.occurrences.length}. Event excerpts contain at most 50 events per category.`;
    $("occurrences").replaceChildren(...c.occurrences.map(o => {
      const section = node("article", undefined, "occurrence"), e = o.evidence, ml = e.ml;
      section.append(node("h3", `Scan #${o.sample_id}: ${e.filename}`), node("p", `Recorded ${o.detected_at} · Triggers: ${e.triggers.join(", ")}`));
      section.append(node("p", "Telemetry attribution to this run is unverified. Check for historical or unrelated system events.", "notice"));
      section.append(node("p", `ML decision: ${ml.malicious === true ? "Flagged as a potential threat" : ml.malicious === false ? "Not flagged by the classifier/heuristic" : "Unavailable"}. Risk score: ${ml.risk_score ?? "Unavailable"}; decision threshold: ${ml.threshold ?? "Unavailable"}; returned risk level: ${ml.risk_level ?? "Unavailable"}.`));
      section.append(node("p", `Anomaly result: ${ml.anomaly_prediction ?? "Unavailable"}; raw score: ${ml.anomaly_score ?? "Unavailable"}. An anomaly is not a malware percentage.`));
      const details = node("details"); details.append(node("summary", "View captured evidence and model metadata"), node("pre", JSON.stringify(e, null, 2), "evidence-json"));
      section.append(details); return section;
    }));
    $("previous-evidence").disabled = evidenceOffset === 0;
    $("next-evidence").disabled = evidenceOffset + c.occurrences.length >= c.occurrence_count;
    $("review-history").replaceChildren(...(c.reviews.length ? c.reviews.map(r => node("li", `${r.reviewed_at} · ${r.reviewer_username}: ${r.action} (${r.previous_status} → ${r.new_status}). ${r.reason}`)) : [node("li", "No review decisions yet.")]));
  }
  $("review-form").addEventListener("submit", async event => {
    event.preventDefault();
    if (!current || busy) return;
    const target = current, reason = $("review-reason").value.trim();
    if (!reason) { message("Enter an explanation before saving."); return; }
    busy = true; $("submit-review").disabled = true;
    const response = await signatureCandidates.review(target.id, $("review-action").value, reason, target.version);
    busy = false;
    if (selected === target.id) {
      if (response.ok) { $("review-reason").value = ""; await loadDetail("Decision saved. Future scans use the updated signature status."); }
      else { message(errorMessage(response, "Could not save the decision. Reload before retrying."), true); $("submit-review").disabled = response.status === 409; }
    } else if (current) $("submit-review").disabled = false;
    loadList();
  });
  $("candidate-filter").addEventListener("change", () => { offset = 0; loadList(); });
  $("refresh-candidates").addEventListener("click", () => { loadList(); if (selected) loadDetail(); });
  $("retry-candidate").addEventListener("click", () => loadDetail());
  $("previous-candidates").addEventListener("click", () => { offset -= 20; loadList(); });
  $("next-candidates").addEventListener("click", () => { offset += 20; loadList(); });
  $("previous-evidence").addEventListener("click", () => { evidenceOffset -= 20; loadDetail(); });
  $("next-evidence").addEventListener("click", () => { evidenceOffset += 20; loadDetail(); });
  renderAccount("account", "../index.html");
  (async () => {
    const response = await api("/auth/me");
    if (!response.ok || !response.data?.user?.can_review_signatures) {
      $("access-message").textContent = response.status === 0 ? "Could not reach the backend. Reload to retry." : "Log in with a designated reviewer account to access saved findings."; return;
    }
    $("access-message").hidden = true; $("review-workspace").hidden = false;
    const id = new URLSearchParams(location.search).get("candidate_id");
    if (id && /^[1-9]\d{0,8}$/.test(id)) select(Number(id)); else loadList();
  })();
})();
