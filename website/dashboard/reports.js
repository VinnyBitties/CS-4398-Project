
/* global ReportsData, scans, api, renderAccount, errorMessage, StaticEvidence */
"use strict";
(() => {
  const $ = id => document.getElementById(id);
  const text = (id, value) => { $(id).textContent = value; };
  const element = (tag, value, className) => {
    const node = document.createElement(tag);
    if (value !== undefined) node.textContent = value;
    if (className) node.className = className;
    return node;
  };

  const labels = {
    queued: "Queued",
    running: "Running",
    completed: "Completed",
    complete: "Complete",
    failed: "Failed",
    partial: "Partial",
    unavailable: "Unavailable",
    waiting_for_inputs: "Waiting for inputs",
    not_recorded: "Not recorded",
    skipped: "Skipped",
    pending: "Pending",
    not_run: "Not run"
  };

  const badge = (node, status, label) => {
    node.className = "badge";
    node.dataset.state = status;
    node.textContent = label || labels[status] || "Unknown";
  };

  const date = value => {
    const parsed = value ? new Date(value) : null;
    return parsed && !Number.isNaN(parsed.getTime())
      ? parsed.toLocaleString()
      : "Date unavailable";
  };

  const percent = value => Number((value * 100).toFixed(1));
  const PAGE_SIZE = 20;
  let page = 1, selected = null, historyRows = [], total = 0;
  let historyRequest = 0, detailRequest = 0;
  let timer = null, lastSample = null, paused = false;

  const { revealInChunks, finishReveal, finishAllReveals } = window.RetroLoading;

  function syncUrl(replace = false) {
    const url = new URL(location.href);
    if (selected) url.searchParams.set("sample_id", selected);
    else url.searchParams.delete("sample_id");
    if (page > 1) url.searchParams.set("page", page);
    else url.searchParams.delete("page");
    history[replace ? "replaceState" : "pushState"]({}, "", url);
  }

  function readUrl() {
    const params = new URLSearchParams(location.search);
    const id = params.get("sample_id");
    selected = id && /^\d{1,9}$/.test(id) ? id : null;
    const value = Number(params.get("page"));
    page = Number.isSafeInteger(value) && value > 0 && value <= 1000000 ? value : 1;
    return id !== null && selected === null;
  }

  function notice(message, retry = false) {
    text("detail-message", message);
    $("detail-message").hidden = !message;
    $("retry-detail").hidden = !retry;
  }

  function renderHistory() {
    const list = $("history-list");
    list.replaceChildren();

    for (const sample of historyRows) {
      const li = element("li");
      const button = element("button", undefined, "history-item");
      button.dataset.sampleId = String(sample.sample_id);
      button.setAttribute("aria-current", String(String(sample.sample_id) === selected));
      button.append(
        element("span", ReportsData.name(sample), "history-name"),
        element("span", date(sample.created_at), "history-date")
      );
      const status = element("span");
      badge(status, sample.analysis_status === "partial" ? "partial" : sample.status, sample.analysis_status === "partial" ? "Partial analysis" : undefined);
      button.append(status);
      button.addEventListener("click", () => select(String(sample.sample_id)));
      li.append(button);
      list.append(li);
    }

    text("page-label", `Page ${page} of ${Math.max(1, Math.ceil(total / PAGE_SIZE))}`);
    $("previous-page").disabled = page <= 1;
    $("next-page").disabled = page * PAGE_SIZE >= total;
  }

  async function loadHistory() {
    const request = ++historyRequest;
    $("retry-history").hidden = true;
    text("history-message", "Loading scans…");
    $("previous-page").disabled = $("next-page").disabled = true;

    const response = await scans.list(PAGE_SIZE, (page - 1) * PAGE_SIZE);
    if (request !== historyRequest) return;

    if (!response.ok || !response.data || !Array.isArray(response.data.samples)) {
      text("history-message", errorMessage(response, "Could not load scan history."));
      $("retry-history").hidden = false;
      return;
    }

    total = Number.isSafeInteger(response.data.total) && response.data.total >= 0
      ? response.data.total : 0;

    const maxPage = Math.max(1, Math.ceil(total / PAGE_SIZE));
    if (page > maxPage) {
      page = maxPage;
      syncUrl(true);
      return loadHistory();
    }

    historyRows = response.data.samples;
    renderHistory();
    text("history-message", total
      ? `${total} scan${total === 1 ? "" : "s"} · newest first`
      : "No scans yet. Start a new scan from Home.");

    if (!selected && historyRows.length)
      select(String(historyRows[0].sample_id), true);
  }

  function select(id, replace = false) {
    finishReveal("scan");
    clearTimeout(timer);
    detailRequest++;
    paused = false;
    lastSample = null;
    selected = id;
    syncUrl(replace);
    renderHistory();
    $("scan-content").hidden = true;
    notice("Loading scan…");
    loadDetail();
  }

  async function loadDetail() {
    clearTimeout(timer);
    if (!selected) return;

    const request = ++detailRequest;
    const id = selected;
    $("retry-detail").hidden = true;
    const response = await scans.get(id);

    if (request !== detailRequest || id !== selected) return;

    if (!response.ok || !response.data || String(response.data.sample_id) !== id) {
      paused = true;
      if (response.status === 404) {
        $("scan-content").hidden = true;
        notice("This scan is unavailable or belongs to another account.");
      } else {
        notice(lastSample
          ? "Updates paused. Showing the last received results. Retry to reconnect."
          : errorMessage(response, "Could not load this scan."), true);
      }
      return;
    }

    paused = false;
    const sample = response.data;
    if (JSON.stringify(lastSample) !== JSON.stringify(sample)) render(sample);
    lastSample = sample;

    const button = document.querySelector(`.history-item[data-sample-id="${id}"] .badge`);
    if (button) badge(button, ReportsData.overall(sample) === "Partial analysis" ? "partial" : sample.status, ReportsData.overall(sample));

    const row = historyRows.find(item => String(item.sample_id) === id);
    if (row) row.status = sample.status;

    notice(ReportsData.active(sample)
      ? "Scan in progress — results update every 2 seconds."
      : sample.status === "failed" ? (sample.job?.error || "The scan job failed. Completed stage results are retained below.")
      : ReportsData.overall(sample) === "Partial analysis" ? "Partial analysis. Review the missing or failed stages; this report does not establish that the sample is safe." : "");

    if (ReportsData.active(sample) && !document.hidden)
      timer = setTimeout(loadDetail, 2000);
  }

  function render(sample) {
    const vm = ReportsData.view(sample);
    $("scan-content").hidden = false;
    $("static-ml-panel").hidden = Boolean(vm.nativeV3);
    $("combined-model-panel").hidden = Boolean(vm.nativeV3);
    $("native-v3-panel").hidden = !vm.nativeV3;
    text("risk-heading", vm.nativeV3 ? "Experimental native v3 score" : "Unified ML Analysis");
    if (vm.nativeV3) {
      const { score, threshold, reason } = vm.nativeV3;
      text("native-v3-score", score === null ? "v3 score unavailable" : score.toFixed(4));
      text("native-v3-detail", score === null ? reason : (score >= threshold ? "At or above" : "Below") + " threshold " + threshold.toFixed(2));
    }

    text("sample-label",
      `SCAN ${sample.sample_id} · ${sample.submission_type === "link" ? "LINK" : "FILE"}`);
    text("sample-name", vm.name);
    text("sample-date", `Submitted ${date(sample.created_at)}`);
    text("sample-timing", `Started ${date(sample.job?.started_at)} · Finished ${date(sample.job?.finished_at)} · Elapsed ${ReportsData.elapsed(sample)}` +
      (Number.isSafeInteger(sample.job?.queue_position) && sample.job.queue_position > 0 ? ` · Queue position ${sample.job.queue_position}` : ""));
    text("sample-hash", sample.sha256 || "Unavailable");
    badge($("job-status"), ReportsData.overall(sample, vm) === "Partial analysis" ? "partial" : sample.status, ReportsData.overall(sample, vm));

    // NEW: render the complete stored static PE evidence.
    StaticEvidence.render(sample);

    const staticMl = vm.staticMl;
    const staticStatus = $("static-ml-status");
    if (!staticMl) {
      badge(staticStatus, "not_run", "Unavailable");
      text("static-ml-score", "No static ML result was returned.");
      text("static-ml-source", "The model may be missing or its analysis stage may not have completed.");
    } else if (staticMl.status !== "scored" || staticMl.score === null) {
      badge(staticStatus, "not_run", "Unavailable");
      text("static-ml-score", "Static ML scoring is unavailable.");
      text("static-ml-source", staticMl.reason || "No compatible model was configured.");
    } else {
      const level = staticMl.riskLevel || "unknown risk";
      const decision = staticMl.malicious === true ? "flagged" : "not flagged";
      badge(staticStatus, staticMl.malicious === true ? level : "complete", decision);
      text("static-ml-score", `${percent(staticMl.score)}% · ${decision} (${level})`);
      const source = staticMl.modality === "pe" ? "PE static analysis" : "non-PE content analysis";
      text("static-ml-source", `Source: ${source} · threshold ${percent(staticMl.threshold ?? 0.5)}% · schema ${staticMl.schema || "unavailable"}`);
    }

    $("signature-alert").hidden = vm.signatureMatch !== true;
    text("signature-alert",
      `Known signature matched${vm.signatureName ? ": " + vm.signatureName : ""}. Review this evidence alongside the other analysis stages.`);
    $("synthetic-notice").hidden = !vm.synthetic;
    const learning = sample.signature_learning;
    const learningLabels = {
      pending: "Previously flagged—unconfirmed. This is not a confirmed malware signature.",
      confirmed: "Reviewer-confirmed signature. Identical files will match on subsequent scans.",
      rejected: "The finding was rejected by a reviewer. This is not a safety guarantee.",
      revoked: "The learned signature was revoked and no longer produces a match.",
    };
    $("signature-learning").hidden = !learning || !Object.hasOwn(learningLabels, learning.status);
    text("learning-status", learning ? (learningLabels[learning.status] || "Unavailable") : "");
    text("learning-context", learning ? `${learning.contributed ? "This scan contributed evidence." : "This file hash has an existing review record."} Current review status; the original scan-time signature result above is unchanged.` : "");

    $("stage-list").replaceChildren(...vm.stages.map((stage, index) => {
      const li = element("li");
      li.append(element("span", `${index + 1}. ${stage.label}`, "stage-name"));
      const status = element("span");
      const icons = { complete:"✓", failed:"!", running:"◉", unavailable:"—", skipped:"↷", queued:"○", waiting_for_inputs:"○" };
      badge(status, stage.status, `${icons[stage.status] || "—"} ${ReportsData.STATUS_LABELS[stage.status] || "Not recorded"}`);
      li.append(status);
      li.append(element("p", stage.detail, stage.error ? "stage-error" : "stage-detail"));
      return li;
    }));

    const score = vm.risk === null ? null : percent(vm.risk);
    text("risk-value", score === null ? "—" : score);
    text("risk-scale", score === null ? "Unavailable" : "out of 100");

    $("risk-gauge").setAttribute(
      "aria-label",
      score === null ? "Risk score unavailable"
        : `Unified model score: ${score} out of 100. ${vm.level}.`
    );
    $("gauge-fill").setAttribute("stroke-dasharray", `${score ?? 0} 100`);
    $("gauge-fill").dataset.level = vm.level;

    badge($("risk-level"), vm.level,
      vm.level === "Unavailable"
        ? vm.level
        : vm.level.charAt(0).toUpperCase() + vm.level.slice(1));

    text("risk-source", score === null
      ? "No complete combined-model assessment"
      : `Source: ${vm.source}`);

    text("risk-threshold", vm.threshold === null
      ? "Decision threshold unavailable"
      : `Decision threshold: ${percent(vm.threshold)} / 100`);

    text("activity-message", vm.telemetry.message);
    const max = Math.max(1, ...vm.telemetry.counts.map(c => c.value ?? 0));

    $("activity-bars").replaceChildren(...vm.telemetry.counts.map(item => {
      const row = element("div", undefined, "bar-row");
      const label = element("div", undefined, "bar-label");

      label.append(
        element("span", item.label),
        element("strong", item.value === null ? "Unavailable" : item.value.toLocaleString())
      );

      const track = element("div", undefined, "bar-track");
      const fill = element("div", undefined, "bar-fill");
      fill.style.width = `${(item.value ?? 0) / max * 100}%`;
      track.append(fill);
      row.append(label, track);
      return row;
    }));

    $("activity-counts").replaceChildren(...vm.telemetry.counts.map(item => {
      const row = element("tr");
      const heading = element("th", item.label);
      heading.scope = "row";
      row.append(heading, element("td",
        item.value === null ? "Unavailable" : item.value));
      return row;
    }));

    text("model-details", vm.model ? `Model ${vm.model.model_version || "not recorded"} · Schema ${vm.model.schema_version || "not recorded"}` : "Both complete static and sandbox evidence are required.");
    text("score-meaning", vm.model?.score_meaning || "No combined model score is available. A score is not detection accuracy or proof of safety.");
    if (vm.experimental && !vm.nativeV3) {
      const result = vm.model.experimental_result;
      text("model-details", `Experimental ML result. Inference executed successfully. Model ${vm.model.model_version}. Measurement transfer: unvalidated. Model quality: experimental.`);
      text("score-meaning", `Prediction: ${result.prediction_label} (publisher label ${result.prediction}). Uncalibrated score: ${Number(result.score).toFixed(6)}. Not a reliable malware probability; excluded from the security verdict. Features (${vm.model.feature_order.join(", ")}): ${JSON.stringify(vm.model.feature_vector)}.`);
    }
    $("model-limitations").replaceChildren(...(vm.model?.limitations || []).map(value => element("li", String(value))));
    $("legacy-model-panel").hidden = Boolean(vm.nativeV3) || vm.legacy.length === 0;
    $("legacy-model-output").replaceChildren(...vm.legacy.map(value => {
      const block = element("details"); block.append(element("summary", `${value.stage} · ${value.status}`), element("pre", JSON.stringify(value.report || value.error || {}, null, 2))); return block;
    }));

    text("signature-result", vm.signatureMatch === true
      ? `Signature match${vm.signatureName ? ": " + vm.signatureName : ""}.`
      : vm.signatureMatch === false
        ? "No known signature matched. This alone does not establish safety."
        : "Signature result unavailable.");

    $("ml-evidence").replaceChildren(
      ...(vm.evidence.length ? vm.evidence : ["No unified model evidence was returned."])
        .map(value => element("li", value))
    );

    renderEvents(vm.telemetry.counts);
    renderExplanation(sample);

    if (!lastSample || lastSample.sample_id !== sample.sample_id)
      revealInChunks("scan", [...$("scan-content").children]);
  }

  function renderExplanation(sample) {
    const result = (sample.results || []).filter(row => row.stage === "llm").at(-1);
    const report = result?.report;
    const explanation = report?.explanation;
    const structured = explanation && typeof explanation === "object";
    text("report-summary", structured ? explanation.summary : typeof explanation === "string" ? explanation :
      report?.explanation_error || report?.reason || result?.error?.message || "No explanation is available.");
    text("report-provider", structured ? `${explanation.provider || "Model"} · ${explanation.model || ""} · interpretation` : "");
    $("report-findings").replaceChildren(...(structured ? explanation.findings || [] : []).map(item => element("li", `${item.kind === "observation" ? "Observation" : "Interpretation"}: ${item.text} [${(item.evidence_ids || []).join(", ")}]`)));
    $("report-techniques").replaceChildren(...(structured ? explanation.techniques || [] : []).map(item => element("li", `${item.id} — possible mapping [${(item.evidence_ids || []).join(", ")}]`)));
    $("report-limitations").replaceChildren(...(structured ? explanation.limitations || [] : []).map(item => element("li", item)));
    for (const [id, key, fallback] of [["report-progression", "attack_progression", "A complete attack progression has not been established."], ["report-indicators", "indicators", "No validated indicators were returned."], ["report-recommendations", "recommendations", "Review missing stages before making a safety decision."]]) {
      let source = explanation?.[key];
      if (key === "attack_progression") source = [
        ...(Array.isArray(explanation?.attack_progression) ? explanation.attack_progression : []),
        ...(Array.isArray(explanation?.progression_gaps) ? explanation.progression_gaps.map(gap => `Gap: ${gap}`) : []),
      ];
      if (key === "indicators" && Array.isArray(report?.threat_intel)) source = report.threat_intel.map(item =>
        `${item.type || "Identifier"}: ${item.indicator || "Unavailable"}. ${report.threat_intel_source === "prototype_demo_catalog" ? "Demonstration catalog only; not a live reputation verdict. " : ""}${item.message || "Observed identifier; maliciousness is not established."}`);
      const values = Array.isArray(source) && source.length ? source : [fallback];
      $(id).replaceChildren(...values.map(item => element("li", typeof item === "string" ? item : `${item.text || item.description || item.value || "Observation"}${item.evidence_ids ? " [" + item.evidence_ids.join(", ") + "]" : ""}`)));
    }
    $("retry-report").hidden = ReportsData.active(sample) || !result || !["partial", "failed"].includes(result.status);
    $("cancel-job").hidden = !ReportsData.active(sample) || sample.job?.cancel_requested;
  }

  for (const [buttonId, action] of [["retry-report", "retry-report"], ["cancel-job", "cancel"]]) {
    $(buttonId).addEventListener("click", async () => {
      if (!selected) return;
      $(buttonId).disabled = true;
      const response = await api(`/samples/${encodeURIComponent(selected)}/${action}`, { method: "POST" });
      $(buttonId).disabled = false;
      if (!response.ok) notice(errorMessage(response, "This action is unavailable."));
      else { lastSample = null; loadDetail(); }
    });
  }

  const columns = {
    processes: [
      ["Image", "image"],
      ["Command line", "command_line", "commandline", "cmdline", "command"],
      ["Parent", "parent"],
      ["PID", "pid"]
    ],
    network: [
      ["Image", "image"],
      ["Destination", "dest_ip"],
      ["Port", "dest_port"],
      ["Protocol", "protocol"]
    ],
    dns: [
      ["Query", "query_name", "query"],
      ["Results", "results"]
    ],
    file_drops: [
      ["File", "target_filename"],
      ["Image", "image"]
    ],
    registry: [
      ["Registry path", "target_object", "path", "key_path", "key"],
      ["Details", "details"],
      ["Event", "event_type"]
    ]
  };

  function renderEvents(counts) {
    const open = new Set(
      Array.from($("event-tables").querySelectorAll("details[open]"))
        .map(node => node.dataset.key)
    );

    $("event-tables").replaceChildren(...counts.map(item => {
      const details = element("details", undefined, "event-details");
      details.dataset.key = item.key;
      details.open = open.has(item.key);
      details.append(element("summary",
        `${item.label} · ${item.events ? item.events.length + " returned events" : "Unavailable"}`));

      if (!item.events || !item.events.length) {
        details.append(element("p",
          !item.events
            ? "No usable event data was returned."
            : item.value > 0
              ? "The summary reports activity, but event details were omitted."
              : "No events of this type were returned.",
          "muted"));
        return details;
      }

      const wrapper = element("div", undefined, "table-scroll");
      wrapper.tabIndex = 0;
      wrapper.setAttribute("aria-label", item.label + " events");

      const table = element("table");
      const header = element("tr");
      table.append(element("caption",
        `${item.label}: returned events (may be a subset of the total)`, "sr-only"));

      for (const [label] of columns[item.key]) {
        const th = element("th", label);
        th.scope = "col";
        header.append(th);
      }

      const head = element("thead");
      head.append(header);
      table.append(head);

      const body = element("tbody");
      let shown = 0;
      const more = element("button", "Show more events");

      const addRows = () => {
        const end = Math.min(shown + 100, item.events.length);
        for (; shown < end; shown++) {
          const event = item.events[shown];
          const row = element("tr");

          for (const [, ...keys] of columns[item.key]) {
            const key = keys.find(key =>
              event[key] !== null && event[key] !== undefined);
            const value = key ? event[key] : "Unavailable";
            row.append(element("td",
              typeof value === "object" ? JSON.stringify(value) : String(value)));
          }
          body.append(row);
        }

        more.hidden = shown >= item.events.length;
        more.textContent = `Show more events (${shown} of ${item.events.length} shown)`;
      };

      more.addEventListener("click", addRows);
      addRows();
      table.append(body);
      wrapper.append(table);
      details.append(wrapper, more);
      return details;
    }));
  }

  function navigatePage(delta) {
    page += delta;
    syncUrl();
    loadHistory();
  }

  $("previous-page").addEventListener("click", () => navigatePage(-1));
  $("next-page").addEventListener("click", () => navigatePage(1));
  $("refresh-history").addEventListener("click", loadHistory);
  $("retry-history").addEventListener("click", loadHistory);
  $("retry-detail").addEventListener("click", () => {
    notice("Reconnecting…");
    loadDetail();
  });

  window.addEventListener("popstate", () => {
    finishReveal("scan");
    clearTimeout(timer);
    detailRequest++;
    lastSample = null;
    paused = false;
    initialize();
  });

  window.addEventListener("pagehide", () => {
    finishAllReveals();
    clearTimeout(timer);
    detailRequest++;
    historyRequest++;
  });

  window.addEventListener("pageshow", event => {
    if (event.persisted) {
      lastSample = null;
      paused = false;
      initialize();
    }
  });

  document.addEventListener("visibilitychange", () => {
    clearTimeout(timer);
    if (document.hidden) finishAllReveals();
    if (!document.hidden && !paused && lastSample &&
        ReportsData.active(lastSample)) loadDetail();
  });

  function initialize() {
    const invalid = readUrl();
    $("scan-content").hidden = true;
    notice(invalid ? "Invalid scan ID. Select a scan from history."
      : selected ? "Loading scan…"
      : "Select a scan to see its results.");
    if (selected) loadDetail();
    loadHistory();
  }

  renderAccount("account", "../index.html");
  revealInChunks("page", [
    ...document.querySelectorAll(".sidebar, .page-heading, .welcome-strip, .history, .retro-footer")
  ]);
  initialize();
})();
