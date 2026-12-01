"use strict";
// Full evidence is attributed before prompt trimming. Never infer ownership by PID/name.
const LISTS = ["processes", "network", "dns", "file_drops", "registry", "remote_threads"];
const KEYS = ["process_count", "network_count", "dns_count", "file_drops_count", "registry_count", "remote_thread_count"];
const guid = value => typeof value === "string" && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value) && value !== "00000000-0000-0000-0000-000000000000";
function attributeSample(sandbox, sha) {
  const all = sandbox?.telemetry || {};
  const empty = Object.fromEntries(LISTS.map(k => [k, []]));
  const environment = Object.fromEntries(KEYS.map((k, i) => [k, Array.isArray(all[LISTS[i]]) ? all[LISTS[i]].length : null]));
  const unavailable = () => ({ status: "unavailable", reason: "Verified sample process-tree attribution is unavailable.",
    telemetry: empty, summary: Object.fromEntries(KEYS.map(k => [k, null])), environment_summary: environment });
  const c = sandbox?.collection;
  if (!c || c.status !== "complete" || sandbox.cleanup?.status !== "complete" || c.sha256 !== sha || c.job_id !== sandbox.job_id ||
      c.attribution_schema !== "cfd-process-guid-v1" || !guid(c.sample_process_guid) ||
      !LISTS.every(k => Array.isArray(all[k]) && all[k].length <= 50000)) return unavailable();
  const start = Date.parse(c.started_at), end = Date.parse(c.finished_at);
  if (!Number.isFinite(start) || !Number.isFinite(end) || end <= start || end - start > 300000) return unavailable();
  const processes = new Map(), children = new Map();
  for (const e of all.processes) {
    const t = Date.parse(e?.timestamp);
    if (!guid(e?.process_guid) || !guid(e?.parent_process_guid) && e?.parent_process_guid !== "00000000-0000-0000-0000-000000000000" ||
        e.process_guid === e.parent_process_guid || processes.has(e.process_guid) || !Number.isFinite(t) || t < start || t > end) return unavailable();
    processes.set(e.process_guid, { event: e, time: t });
    if (!children.has(e.parent_process_guid)) children.set(e.parent_process_guid, []);
    children.get(e.parent_process_guid).push(e.process_guid);
  }
  const root = processes.get(c.sample_process_guid);
  if (!root || root.event.attribution !== "verified_sample_launch") return unavailable();
  const scope = new Set([c.sample_process_guid]), pending = [c.sample_process_guid];
  while (pending.length) {
    const parent = pending.pop();
    for (const child of children.get(parent) || []) {
      if (scope.has(child) || processes.get(child).time < processes.get(parent).time) return unavailable();
      scope.add(child); pending.push(child);
    }
  }
  const selected = Object.fromEntries(LISTS.map(k => [k, []]));
  for (const name of LISTS) for (const e of all[name]) {
    const actor = e?.[name === "remote_threads" ? "source_process_guid" : "process_guid"], t = Date.parse(e?.timestamp);
    if (!guid(actor) || !Number.isFinite(t) || t < start || t > end) return unavailable();
    if (scope.has(actor)) {
      if (t < processes.get(actor).time) return unavailable();
      selected[name].push({ ...e, attribution: "verified_sample_process_tree" });
    }
  }
  const summary = Object.fromEntries(KEYS.map((k, i) => [k, selected[LISTS[i]].length]));
  return { status: "complete", scope: "verified_sample_process_tree", telemetry: selected, summary,
    environment_summary: Object.fromEntries(KEYS.map(k => [k, environment[k] - summary[k]])) };
}
module.exports = { attributeSample };
