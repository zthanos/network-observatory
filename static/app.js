"use strict";

const $ = (id) => document.getElementById(id);
const state = { history: [], events: [], probes: null, range: 60, live: null, analysis: null, analysisDays: 10, analysisPage: "overview", rfHistory: [], rfPayload: null, configurationEvents: [], selectedConfigurationEventId: null, aiStatusLoaded: false, aiHistory: [], selectedAIAnalyses: [] };
const ANALYSIS_PAGE_SELECTORS = {
  overview: [".analysis-summary", ".analysis-charts", ".analysis-detail-grid", ".daily-ledger-card"],
  diagnosis: [".ai-analysis-card", ".correlation-card"],
  aihistory: [".ai-history-card"],
  faults: [".probe-history-card", ".incident-history-card", ".raw-probe-card"],
  rf: [".rf-timeline-card", ".rf-history-card"],
  experiments: [".configuration-card"],
};
const CONFIGURATION_EVENT_LABELS = {
  mesh_node_relocation: "Μετακίνηση mesh node", parent_node_change: "Αλλαγή parent node",
  channel_change: "Αλλαγή καναλιού", channel_width_change: "Αλλαγή πλάτους καναλιού",
  transmit_power_change: "Αλλαγή transmit power", router_restart: "Επανεκκίνηση router",
  satellite_restart: "Επανεκκίνηση satellite", firmware_update: "Firmware update",
  hardware_replacement: "Αντικατάσταση hardware", custom: "Προσαρμοσμένο event",
};

function number(value, digits = 1) {
  return value == null || !Number.isFinite(Number(value)) ? "—" : Number(value).toFixed(digits);
}
function rate(kbps) {
  return kbps >= 1000 ? `${number(kbps / 1000)} MB/s` : `${number(kbps, 0)} KB/s`;
}
function timeLabel(ts) {
  return new Intl.DateTimeFormat("el-GR", { hour: "2-digit", minute: "2-digit", second: "2-digit" }).format(new Date(ts * 1000));
}
function timelineLabel(ts) {
  return new Intl.DateTimeFormat("el-GR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }).format(new Date(ts * 1000));
}
function percentLoss(samples, field) {
  const recent = samples.slice(-30);
  if (!recent.length) return null;
  return 100 * recent.filter((x) => !x[field]).length / recent.length;
}

class LineChart {
  constructor(canvas, series, options = {}) {
    this.canvas = canvas;
    this.ctx = canvas.getContext("2d");
    this.series = series;
    this.options = options;
    new ResizeObserver(() => this.draw(state.history, state.live)).observe(canvas);
  }
  draw(data, live) {
    const rect = this.canvas.getBoundingClientRect();
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    this.canvas.width = Math.max(1, rect.width * dpr);
    this.canvas.height = Math.max(1, rect.height * dpr);
    const c = this.ctx; c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, rect.width, rect.height);
    const pad = { l: 42, r: 12, t: 12, b: 25 }, w = rect.width - pad.l - pad.r, h = rect.height - pad.t - pad.b;
    if (!data.length || w <= 0 || h <= 0) { c.fillStyle = "#8ea3aa"; c.font = "13px system-ui"; c.fillText("Αναμονή δεδομένων…", pad.l, pad.t + 25); return; }
    const values = data.flatMap((d) => this.series.map((s) => Number(d[s.key])).filter(Number.isFinite));
    if (this.options.threshold && live?.threshold_mbps) values.push(live.threshold_mbps);
    const max = Math.max(this.options.minMax || 1, ...values) * 1.12;
    c.strokeStyle = "rgba(116,159,169,.13)"; c.fillStyle = "#789098"; c.lineWidth = 1; c.font = "11px ui-monospace";
    for (let i = 0; i <= 4; i++) { const y = pad.t + h * i / 4; c.beginPath(); c.moveTo(pad.l, y); c.lineTo(pad.l + w, y); c.stroke(); c.fillText(number(max * (1 - i / 4), 0), 4, y + 4); }
    const x = (i) => pad.l + (data.length === 1 ? w : i * w / (data.length - 1));
    const y = (v) => pad.t + h - Math.max(0, Number(v) || 0) / max * h;
    if (this.options.threshold && live?.threshold_mbps) { c.save(); c.setLineDash([6, 6]); c.strokeStyle = "#ffba52"; c.beginPath(); c.moveTo(pad.l, y(live.threshold_mbps)); c.lineTo(pad.l + w, y(live.threshold_mbps)); c.stroke(); c.restore(); }
    for (const s of this.series) {
      c.beginPath(); let drawing = false;
      data.forEach((d, i) => { const val = Number(d[s.key]); if (!Number.isFinite(val) || (s.requireOk && !d[s.requireOk])) { drawing = false; return; } const px = x(i), py = y(val); if (!drawing) c.moveTo(px, py); else c.lineTo(px, py); drawing = true; });
      c.strokeStyle = s.color; c.lineWidth = 1.7; c.stroke();
    }
    if (this.options.failures) { c.fillStyle = "#ff647c"; data.forEach((d, i) => { if (!d.gateway_ok || !d.internet_ok) { c.beginPath(); c.arc(x(i), pad.t + h - 3, 2.5, 0, Math.PI * 2); c.fill(); } }); }
    c.fillStyle = "#789098"; const first = data[0], last = data[data.length - 1]; c.fillText(timeLabel(first.ts), pad.l, rect.height - 5); const label = timeLabel(last.ts); c.fillText(label, pad.l + w - c.measureText(label).width, rect.height - 5);
  }
}

const trafficChart = new LineChart($("trafficChart"), [
  { key: "rx_mbps", color: "#2de2e6" }, { key: "tx_mbps", color: "#9b7bff" }
], { threshold: true, minMax: 1 });
const latencyChart = new LineChart($("latencyChart"), [
  { key: "gateway_ms", color: "#63e6a3", requireOk: "gateway_ok" },
  { key: "internet_ms", color: "#ffba52", requireOk: "internet_ok" }
], { failures: true, minMax: 10 });

const RF_COLORS = {
  "Office|5 GHz": "#2de2e6", "Office|2.4 GHz": "#63e6a3",
  "Bedroom|5 GHz": "#9b7bff", "Bedroom|2.4 GHz": "#c8adff",
  "Living room|5 GHz": "#ff647c", "Living room|2.4 GHz": "#ffba52",
};
function rfColor(series) { return RF_COLORS[`${series.node_name}|${series.band}`] || "#8ea3aa"; }

class RfTimelineChart {
  constructor(canvas) {
    this.canvas = canvas; this.ctx = canvas.getContext("2d");
    new ResizeObserver(() => this.draw(state.rfPayload)).observe(canvas);
  }
  draw(payload) {
    const rect = this.canvas.getBoundingClientRect(), dpr = Math.min(window.devicePixelRatio || 1, 2);
    this.canvas.width = Math.max(1, rect.width * dpr); this.canvas.height = Math.max(1, rect.height * dpr);
    const c = this.ctx; c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, rect.width, rect.height);
    const timeline = payload?.timeline, network = payload?.network_context, windowData = payload?.window;
    const series = timeline?.series || [], networkPoints = network?.points || [];
    if ((!series.length && !networkPoints.length) || !windowData) { c.fillStyle = "#8ea3aa"; c.font = "13px system-ui"; c.fillText("Δεν υπάρχουν ακόμη δεδομένα για το κοινό timeline", 45, 40); return; }
    const networkTimes = networkPoints.map((point) => Number(point.ts)).filter(Number.isFinite), rfTimes = series.flatMap((item) => (item.points || []).map((point) => Number(point.ts))).filter(Number.isFinite);
    let start = Math.max(Number(windowData.requested_since), networkTimes.length ? Math.min(...networkTimes) : -Infinity, rfTimes.length ? Math.min(...rfTimes) : -Infinity);
    let end = Math.min(Number(windowData.generated_at), networkTimes.length ? Math.max(...networkTimes) : Infinity, rfTimes.length ? Math.max(...rfTimes) : Infinity);
    if (!Number.isFinite(start) || !Number.isFinite(end) || end <= start) { const observedTimes = [...networkTimes, ...rfTimes]; start = observedTimes.length ? Math.max(Number(windowData.requested_since), Math.min(...observedTimes)) : Number(windowData.requested_since); end = observedTimes.length ? Math.min(Number(windowData.generated_at), Math.max(...observedTimes)) : Number(windowData.generated_at); }
    const pad = {l: 52, r: 14, t: 24, b: 30};
    const w = Math.max(1, rect.width - pad.l - pad.r), usable = rect.height - pad.t - pad.b, gap = 14;
    const panels = {rf: {top: pad.t, h: usable * .48}, latency: {top: pad.t + usable * .48 + gap, h: usable * .24 - gap}, traffic: {top: pad.t + usable * .72 + gap, h: usable * .28 - gap}};
    const x = (ts) => pad.l + Math.max(0, Math.min(1, (Number(ts) - start) / Math.max(1, end - start))) * w;
    const grid = (panel, label, min, max, digits = 0) => {
      c.font = "10px ui-monospace"; c.strokeStyle = "rgba(116,159,169,.13)"; c.fillStyle = "#789098";
      c.fillText(label, 6, panel.top + 10);
      for (let i = 0; i <= 3; i++) { const y = panel.top + panel.h * i / 3; c.beginPath(); c.moveTo(pad.l, y); c.lineTo(pad.l + w, y); c.stroke(); c.fillText(number(max - (max - min) * i / 3, digits), 6, y + 3); }
      return (value) => panel.top + panel.h - (Number(value) - min) / Math.max(.001, max - min) * panel.h;
    };
    const yRf = grid(panels.rf, "RSSI", -95, -25);
    const latencyValues = networkPoints.flatMap((p) => [p.gateway_ms, p.internet_ms]).map(Number).filter(Number.isFinite);
    const latencyMax = Math.max(20, ...latencyValues) * 1.08, yLatency = grid(panels.latency, "ms", 0, latencyMax, latencyMax < 30 ? 1 : 0);
    const trafficValues = networkPoints.map((p) => Number(p.rx_mbps || 0) + Number(p.tx_mbps || 0));
    const trafficMax = Math.max(1, ...trafficValues) * 1.08, yTraffic = grid(panels.traffic, "Mbps", 0, trafficMax, trafficMax < 10 ? 1 : 0);

    const configurationEvents = (payload.configuration_events || []).filter((event) => Number(event.ts) >= start && Number(event.ts) <= end);
    configurationEvents.forEach((event, index) => { const px = x(event.ts); c.save(); c.setLineDash([5, 4]); c.strokeStyle = "rgba(155,123,255,.72)"; c.beginPath(); c.moveTo(px, panels.rf.top); c.lineTo(px, panels.traffic.top + panels.traffic.h); c.stroke(); c.setLineDash([]); c.fillStyle = "#c8adff"; c.beginPath(); c.arc(px, panels.rf.top + 5, 3.5, 0, Math.PI * 2); c.fill(); if (configurationEvents.length <= 8) { c.font = "9px ui-monospace"; c.fillText(`${index + 1} ${event.node_name}`, Math.min(px + 5, pad.l + w - 80), panels.rf.top + 12); } c.restore(); });
    for (const change of timeline.channel_changes || []) { const px = x(change.ts); c.save(); c.setLineDash([3, 5]); c.strokeStyle = "rgba(255,186,82,.35)"; c.beginPath(); c.moveTo(px, panels.rf.top); c.lineTo(px, panels.rf.top + panels.rf.h); c.stroke(); c.restore(); }
    const gapThreshold = Number(timeline.gap_threshold_seconds || 300);
    for (const item of series) {
      c.beginPath(); let previous = null;
      for (const point of item.points || []) { const valid = Number.isFinite(Number(point.rssi)); if (!valid) { previous = null; continue; } const px = x(point.ts), py = yRf(point.rssi); if (!previous || Number(point.ts) - Number(previous.ts) > gapThreshold) c.moveTo(px, py); else c.lineTo(px, py); previous = point; }
      c.strokeStyle = rfColor(item); c.lineWidth = 1.55; c.setLineDash(item.mapping_status === "inferred" ? [2, 3] : item.band === "2.4 GHz" ? [6, 4] : []); c.stroke(); c.setLineDash([]);
    }
    const networkLine = (key, color) => { c.beginPath(); let drawing = false; for (const point of networkPoints) { const value = Number(point[key]); if (!Number.isFinite(value)) { drawing = false; continue; } const px = x(point.ts), py = yLatency(value); if (!drawing) c.moveTo(px, py); else c.lineTo(px, py); drawing = true; } c.strokeStyle = color; c.lineWidth = 1.35; c.stroke(); };
    networkLine("gateway_ms", "#63e6a3"); networkLine("internet_ms", "#ffba52");
    c.fillStyle = "rgba(255,100,124,.72)"; for (const point of networkPoints) { const loss = Number(point.internet_loss_pct || 0); if (loss > 0) { const bar = Math.max(2, panels.latency.h * Math.min(100, loss) / 100); c.fillRect(x(point.ts) - 1, panels.latency.top + panels.latency.h - bar, 2, bar); } }
    c.beginPath(); networkPoints.forEach((point, index) => { const px = x(point.ts), py = yTraffic(Number(point.rx_mbps || 0) + Number(point.tx_mbps || 0)); if (!index) c.moveTo(px, py); else c.lineTo(px, py); }); c.strokeStyle = "#2de2e6"; c.lineWidth = 1.3; c.stroke();
    c.fillStyle = "#789098"; c.font = "10px ui-monospace"; [start, start + (end - start) / 2, end].forEach((ts, index) => { const label = timelineLabel(ts), measured = c.measureText(label).width; c.fillText(label, x(ts) - measured * index / 2, rect.height - 7); });
    c.fillStyle = "#63e6a3"; c.fillText("gateway", pad.l + 7, panels.latency.top + 12); c.fillStyle = "#ffba52"; c.fillText("internet", pad.l + 65, panels.latency.top + 12); c.fillStyle = "#ff647c"; c.fillText("loss", pad.l + 120, panels.latency.top + 12); c.fillStyle = "#2de2e6"; c.fillText("RX+TX", pad.l + 7, panels.traffic.top + 12);
  }
}
const rfTimelineChart = new RfTimelineChart($("rfTimelineChart"));

function renderLive(live) {
  state.live = live;
  $("rxNow").textContent = number(live.rx_mbps, 2); $("txNow").textContent = number(live.tx_mbps, 2); $("thresholdNow").textContent = number(live.threshold_mbps, 1);
  $("spikeBadge").classList.toggle("hidden", !live.spike);
  $("gatewayPing").textContent = number(live.gateway_ms); $("internetPing").textContent = number(live.internet_ms);
  renderMesh(live);
  $("lastUpdate").textContent = live.ts ? `Τελευταία μέτρηση: ${timeLabel(live.ts)}` : "Αναμονή πρώτης μέτρησης…";
  const warning = $("warning"); const message = live.collector_warning || (!live.process_attribution ? "Η απόδοση κίνησης ανά εφαρμογή δεν είναι ενεργή. Εκτέλεσε την εφαρμογή με sudo." : "");
  warning.textContent = message; warning.classList.toggle("hidden", !message);
  renderProcesses(live.processes || [], live.ts); trafficChart.draw(state.history, live); latencyChart.draw(state.history, live);
  renderFault(live.fault_assessment); renderProbeGrid(live.probe_targets || []);
  renderDiscovery(live.discovery_candidates || []);
  renderRfSensor(live.rf_sensor || {});
}
function renderRfSensor(sensor) {
  const root = $("rfGrid"); const status = $("rfSensorStatus"); const badge = $("rfScanBadge");
  const interfaceName = sensor.interface || "wlp194s0";
  const readings = sensor.readings || []; const expected = sensor.expected_radios || [];
  const scanState = sensor.status || (sensor.available ? "success" : "waiting");
  const networkSafe = sensor.network_state_preserved !== false && sensor.network_state_after?.associated !== true;
  badge.className = `model-badge rf-scan-${networkSafe ? scanState : "failed"}${sensor.stale ? " stale" : ""}`;
  badge.textContent = !networkSafe ? "NETWORK STATE WARNING" : sensor.stale ? "STALE DATA" : scanState === "success" ? "SCAN HEALTHY" : scanState === "failed" ? "SCAN FAILED" : scanState === "scanning" ? "SCANNING" : "SCAN WAITING";
  const lastSuccess = sensor.last_successful_scan ? timeLabel(sensor.last_successful_scan) : "καμία επιτυχής σάρωση";
  const association = sensor.network_state_after?.associated === true ? "ASSOCIATED" : sensor.network_state_after?.associated === false ? "disconnected" : "association unknown";
  status.textContent = `${interfaceName} · ${association} · ${scanState} · last success ${lastSuccess} · ${readings.length} BSSIDs · failures ${sensor.consecutive_failures || 0}`;
  if (!readings.length && !expected.length) { root.innerHTML = `<div class="empty">${escapeHtml(sensor.error || "Δεν υπάρχει ακόμη RF μέτρηση.")} Το κύριο Ethernet monitoring συνεχίζει κανονικά.</div>`; return; }
  const labels = {excellent: "ΕΞΑΙΡΕΤΙΚΟ", good: "ΚΑΛΟ", weak: "ΑΣΘΕΝΕΣ", critical: "ΠΟΛΥ ΑΣΘΕΝΕΣ", unknown: "ΑΓΝΩΣΤΟ"};
  const order = ["Office", "Bedroom", "Living room"];
  const byBssid = new Map(readings.map((item) => [String(item.bssid).toLowerCase(), item]));
  const nodes = [...new Set([...expected.map((item) => item.node_name), ...readings.filter((item) => item.node_name).map((item) => item.node_name)])].sort((a, b) => order.indexOf(a) - order.indexOf(b));
  const radioRow = (item, fallback) => {
    const observed = !!item; const source = item || fallback; const quality = item?.quality || "unknown";
    const mapping = item?.mapping_status || fallback?.verification || "unverified";
    const role = item?.network_role || fallback?.network_role || "unknown";
    return `<div class="rf-radio ${quality} ${observed ? "" : "missing"}"><div class="rf-radio-signal"><span>${escapeHtml(source?.band || "unknown band")}</span><strong>${observed ? `${number(item.signal_dbm, 0)} <small>dBm</small>` : "NOT OBSERVED"}</strong><b>${observed ? labels[quality] || "ΑΓΝΩΣΤΟ" : "MISSING THIS SCAN"}</b></div><dl><div><dt>BSSID</dt><dd>${escapeHtml(source?.bssid || "—")}</dd></div><div><dt>Mapping</dt><dd>${escapeHtml(mapping.toUpperCase())}</dd></div><div><dt>Role</dt><dd>${role === "client" ? "CLIENT-FACING" : "UNKNOWN"}</dd></div><div><dt>SSID</dt><dd>${observed ? escapeHtml(item.ssid || "HIDDEN SSID") : "—"}</dd></div><div><dt>Channel</dt><dd>${observed ? `${item.channel ?? "—"}${item.channel_width_mhz ? ` · ${item.channel_width_mhz} MHz` : ""}` : "—"}</dd></div></dl></div>`;
  };
  root.innerHTML = nodes.map((name) => {
    const configured = expected.filter((item) => item.node_name === name);
    const extras = readings.filter((item) => item.node_name === name && !configured.some((map) => String(map.bssid).toLowerCase() === String(item.bssid).toLowerCase()));
    const radios = [...configured.map((map) => [byBssid.get(String(map.bssid).toLowerCase()), map]), ...extras.map((item) => [item, null])].sort((a, b) => String(b[0]?.band || b[1]?.band).localeCompare(String(a[0]?.band || a[1]?.band)));
    return `<article class="rf-node${sensor.stale ? " stale" : ""}"><div class="rf-node-title"><span>${escapeHtml(name)}</span><small>Sensor RSSI from Office</small></div><div class="rf-radio-list">${radios.map(([item, map]) => radioRow(item, map)).join("")}</div></article>`;
  }).join("");
  const unknown = readings.filter((item) => !item.node_name || item.mapping_status === "unverified");
  $("rfUnknownCount").textContent = unknown.length; $("rfUnknownPanel").classList.toggle("hidden", !unknown.length);
  $("rfUnknownList").innerHTML = unknown.map((item) => `<div class="rf-unknown-row"><code>${escapeHtml(item.bssid)}</code><span>${escapeHtml(item.band || "unknown band")} · ${number(item.signal_dbm, 0)} dBm · ${item.hidden ? "hidden SSID" : escapeHtml(item.ssid || "no SSID")}</span><b>UNVERIFIED</b></div>`).join("");
}
function renderFault(fault) {
  const root = $("faultBanner"); if (!fault) return;
  root.className = `fault-banner ${fault.severity === "ok" ? "healthy" : fault.severity}`;
  root.querySelector("strong").textContent = fault.classification || "Χωρίς διάγνωση";
  const coverage = fault.coverage; const coverageText = coverage && !coverage.complete ? ` Coverage ${coverage.known_targets}/${coverage.total_targets}; unknown: ${coverage.unknown_targets.join(", ")}.` : "";
  root.querySelector("small").textContent = ((fault.evidence || []).join(" ") || "Όλα τα μετρούμενα σημεία αποκρίνονται φυσιολογικά.") + coverageText;
  root.querySelector("b").textContent = fault.status === "active" ? `ACTIVE #${fault.incident_id}` : "HEALTHY";
}
function renderDiscovery(candidates) {
  const root = $("discoveryCandidates");
  if (!candidates.length) { root.innerHTML = ""; return; }
  root.innerHTML = candidates.map((item) => `<span><b>${escapeHtml(item.name)}</b> ${escapeHtml(item.candidate_ip)} · ${escapeHtml(item.mac)} · ${item.verified ? "VERIFIED BY 2 SOURCES" : "CANDIDATE / NOT VERIFIED"}</span>`).join("");
}
function renderObservedNeighbors(neighbors) {
  const panel = $("observedNeighborsPanel"); const root = $("observedNeighbors");
  $("observedNeighborCount").textContent = neighbors.length;
  panel.classList.toggle("hidden", !neighbors.length);
  const labels = { exact: "EXACT KNOWN MAC", near_mac: "ΚΟΝΤΙΝΟ MAC", same_vendor_prefix: "ΙΔΙΟ XIAOMI PREFIX", other: "ΑΛΛΗ ΣΥΣΚΕΥΗ" };
  root.innerHTML = neighbors.map((item) => `<div class="neighbor ${escapeHtml(item.relationship)}"><b>${escapeHtml(item.ip)}</b><code>${escapeHtml(item.mac)}</code><span>${labels[item.relationship] || "ΑΛΛΗ ΣΥΣΚΕΥΗ"}${item.related_name ? ` · ${escapeHtml(item.related_name)}` : ""}</span></div>`).join("");
}
function renderProbeGrid(targets) {
  const root = $("probeGrid");
  if (!targets.length) { root.innerHTML = '<div class="empty">Δεν υπάρχουν ακόμη δεδομένα probes.</div>'; return; }
  root.innerHTML = targets.map((target) => { const status = target.status || "unconfigured"; return `<div class="probe ${status}"><div><span>${escapeHtml(target.type)}</span><strong>${escapeHtml(target.name)}</strong><small>${escapeHtml(target.resolved_address || "χωρίς IP")}</small></div><b>${target.latency_ms == null ? status.toUpperCase() : `${number(target.latency_ms)} ms`}</b></div>`; }).join("");
}
function renderMesh(live) {
  const nodes = live.mesh_nodes || [];
  const gateway = nodes.find((node) => String(node.role).toLowerCase() === "gateway") || nodes[0];
  const satellites = nodes.filter((node) => node !== gateway);
  const monitorName = live.monitor_node || "Office";
  const root = $("meshTopology");
  const internet = topologyNode({name: "Internet", role: "WAN", ip: "1.1.1.1 probe", configured: true, ok: live.internet_ok, latency_ms: live.internet_ms}, "NET");
  const gatewayCard = gateway ? topologyNode(gateway, "GW") : topologyNode({name: "Living room", role: "Gateway", configured: false}, "GW");
  const children = satellites.length
    ? `<div class="topo-branch"><div class="branch-bar"></div><div class="satellite-grid">${satellites.map((node) => `<div class="satellite-leg">${topologyNode(node, "SAT")}${node.name === monitorName ? pcLeaf(live.interface) : ""}</div>`).join("")}</div></div>`
    : "";
  root.innerHTML = `${internet}<div class="topo-stem"></div>${gatewayCard}${children}`;
}
function pcLeaf(networkInterface) {
  return `<div class="pc-stem"></div><div class="pc-leaf"><span>PC</span><div><strong>Ubuntu monitor</strong><small>${escapeHtml(networkInterface || "—")}</small></div><b>CONNECTED TO OFFICE</b></div>`;
}
function topologyNode(node, glyph) {
  const configured = node.configured !== false && !!node.ip;
  const statusClass = !configured ? "unset" : (node.ok ? "ok" : "bad");
  const status = !configured ? "SET IP" : (node.ok ? "ONLINE" : "FAIL");
  const mac = node.mac ? `MAC ${escapeHtml(node.mac)}` : "";
  const detail = configured ? `${escapeHtml(node.ip)}${node.latency_ms != null ? ` · ${number(node.latency_ms)} ms` : ""}` : (mac || "IP δεν έχει οριστεί");
  return `<div class="topo-node ${statusClass}"><div class="topo-icon">${glyph}</div><div class="topo-copy"><span>${escapeHtml(node.role || "Node")}</span><strong>${escapeHtml(node.name || "Mesh node")}</strong><small>${detail}</small></div><b>${status}</b></div>`;
}
function renderProcesses(processes, ts) {
  const root = $("processList");
  if (!processes.length) { root.innerHTML = '<div class="empty">Δεν υπάρχουν ακόμη στοιχεία ανά εφαρμογή.</div>'; return; }
  const max = Math.max(...processes.map((p) => p.rx_kbps + p.tx_kbps), 1);
  root.innerHTML = processes.slice(0, 7).map((p) => { const total = p.rx_kbps + p.tx_kbps; return `<div class="process"><div class="process-name"><strong>${escapeHtml(p.name)}</strong><span>${p.pid ? `PID ${p.pid}` : "χωρίς PID"} · ${ts ? timeLabel(ts) : "—"}</span></div><div class="bar"><i style="width:${Math.max(2, 100 * total / max)}%"></i></div><div class="process-rate">↓${rate(p.rx_kbps)}<br>↑${rate(p.tx_kbps)}</div></div>`; }).join("");
}
function renderHistory(payload) {
  state.history = payload.samples || []; state.events = payload.events || [];
  $("gatewayLoss").textContent = number(percentLoss(state.history, "gateway_ok")); $("internetLoss").textContent = number(percentLoss(state.history, "internet_ok"));
  renderEvents(state.events); trafficChart.draw(state.history, state.live); latencyChart.draw(state.history, state.live);
}
function renderProbes(payload) {
  state.probes = payload; const incidents = payload.incidents || [];
  $("incidentCount").textContent = `${incidents.length} incidents`;
}
function renderEvents(events) {
  $("eventCount").textContent = events.length; const root = $("eventList");
  if (!events.length) { root.innerHTML = '<div class="empty">Δεν έχουν καταγραφεί spikes σε αυτό το διάστημα.</div>'; return; }
  root.innerHTML = events.map((event) => { const processes = event.top_processes?.slice(0, 5) || []; return `<div class="event"><i class="event-mark"></i><div><strong>${number(event.total_mbps)} Mbps · ${number(event.rx_mbps)}↓ / ${number(event.tx_mbps)}↑</strong><p>Ταυτόχρονη δραστηριότητα: ${escapeHtml(processes.map((p) => p.name).join(", ") || "χωρίς αναγνώριση")}<br><b>Correlation, όχι απόδειξη αιτίας.</b></p><details><summary>Διαγνωστικές λεπτομέρειες</summary>${processes.map((p) => `<span>${escapeHtml(p.name)} · PID ${p.pid || "—"} · ↓${rate(p.rx_kbps)} ↑${rate(p.tx_kbps)}</span>`).join("")}<span>Όριο: ${number(event.threshold_mbps)} Mbps · ${timeLabel(event.ts)}</span></details></div><time>${timeLabel(event.ts)}</time></div>`; }).join("");
}
function escapeHtml(value) { const div = document.createElement("div"); div.textContent = String(value); return div.innerHTML; }

function switchView(view) {
  const analysis = view === "analysis";
  $("liveView").classList.toggle("hidden", analysis);
  $("analysisView").classList.toggle("hidden", !analysis);
  $("liveTab").classList.toggle("active", !analysis);
  $("analysisTab").classList.toggle("active", analysis);
  document.querySelector(".range-label").classList.toggle("hidden", analysis);
  $("range").classList.toggle("hidden", analysis);
  document.querySelector(".live-pill").classList.toggle("hidden", analysis);
  if (analysis) { switchAnalysisPage(state.analysisPage, false); refreshAnalysis(); }
}
function switchAnalysisPage(page, updateHash = true) {
  if (!ANALYSIS_PAGE_SELECTORS[page]) page = "overview";
  state.analysisPage = page;
  const visible = new Set(ANALYSIS_PAGE_SELECTORS[page].flatMap((selector) => [...document.querySelectorAll(selector)]));
  document.querySelectorAll(".analysis-page-content > *").forEach((element) => element.classList.toggle("analysis-section-hidden", !visible.has(element)));
  document.querySelectorAll("#analysisNavigation [data-analysis-target]").forEach((button) => {
    const active = button.dataset.analysisTarget === page;
    button.classList.toggle("active", active); button.setAttribute("aria-selected", String(active));
  });
  if (updateHash && history.replaceState) history.replaceState(null, "", `#analysis-${page}`);
  requestAnimationFrame(() => {
    if (page === "overview" && state.analysis) renderAnalysis(state.analysis);
    if (page === "rf" && state.rfPayload) renderRfTimeline(state.rfPayload);
    if (page === "aihistory") refreshAIHistory();
  });
}
function drawBars(canvas, items, valueKey, labelFn, color) {
  const rect = canvas.getBoundingClientRect();
  if (!rect.width || !rect.height) return;
  const dpr = Math.min(window.devicePixelRatio || 1, 2), ctx = canvas.getContext("2d");
  canvas.width = rect.width * dpr; canvas.height = rect.height * dpr; ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, rect.width, rect.height);
  const pad = {l: 38, r: 10, t: 10, b: 28}, w = rect.width - pad.l - pad.r, h = rect.height - pad.t - pad.b;
  if (!items.length) { ctx.fillStyle = "#8ea3aa"; ctx.font = "13px system-ui"; ctx.fillText("Δεν υπάρχουν ακόμη αρκετά δεδομένα", pad.l, 35); return; }
  const max = Math.max(0.1, ...items.map((item) => Number(item[valueKey]) || 0)) * 1.12;
  ctx.font = "10px ui-monospace"; ctx.fillStyle = "#789098"; ctx.strokeStyle = "rgba(116,159,169,.13)";
  for (let i = 0; i <= 4; i++) { const y = pad.t + h * i / 4; ctx.beginPath(); ctx.moveTo(pad.l, y); ctx.lineTo(pad.l + w, y); ctx.stroke(); ctx.fillText(number(max * (1 - i / 4), max < 10 ? 1 : 0), 2, y + 3); }
  const slot = w / items.length, barWidth = Math.max(3, Math.min(34, slot * .6));
  items.forEach((item, index) => { const val = Number(item[valueKey]) || 0, barH = val / max * h, x = pad.l + slot * index + (slot - barWidth) / 2, y = pad.t + h - barH; const gradient = ctx.createLinearGradient(0, y, 0, pad.t + h); gradient.addColorStop(0, color); gradient.addColorStop(1, `${color}33`); ctx.fillStyle = gradient; ctx.fillRect(x, y, barWidth, barH); if (items.length <= 14 || index % 3 === 0) { const label = labelFn(item); ctx.fillStyle = "#789098"; const measured = ctx.measureText(label).width; ctx.fillText(label, x + barWidth / 2 - measured / 2, rect.height - 7); } });
}
function renderAnalysis(payload) {
  state.analysis = payload; const summary = payload.summary || {};
  $("sumTraffic").textContent = number(summary.total_gb, 2); $("sumPeak").textContent = number(summary.peak_mbps); $("sumLatency").textContent = number(summary.internet_ms); $("sumLoss").textContent = number(summary.internet_loss_pct, 2); $("sumSpikes").textContent = summary.spikes ?? "—";
  $("sumLossCoverage").textContent = summary.samples ? `${summary.samples} samples · ${dateRange(summary.first_ts, summary.last_ts)}` : "χωρίς samples";
  const coverage = summary.coverage_hours || 0;
  $("coverageLabel").textContent = coverage < 24 ? `${number(coverage, 1)} ώρες πραγματικών μετρήσεων` : `${number(coverage / 24, 1)} ημέρες πραγματικών μετρήσεων`;
  drawBars($("dailyChart"), payload.daily || [], "total_gb", (item) => item.day.slice(5), "#2de2e6");
  const byHour = new Map((payload.hourly || []).map((item) => [Number(item.hour), item]));
  const hours = Array.from({length: 24}, (_, hour) => byHour.get(hour) || {hour, avg_mbps: 0});
  drawBars($("hourlyChart"), hours, "avg_mbps", (item) => String(item.hour).padStart(2, "0"), "#9b7bff");
  renderDiagnoses([...(payload.period_findings || []), ...(payload.diagnoses || []).slice(0, 8)]);
  renderRfCorrelations(payload.rf_correlations || {});
  renderAnalysisApps(payload.applications || []); renderDailyLedger(payload.daily || []);
  renderProbeStats(payload.probe_statistics || []); renderIncidentHistory(payload.network_incidents || []);
}
function renderAIAnalysis(payload) {
  const analysis = payload.analysis || {}, root = $("aiAnalysisResult");
  const refs = (values) => (values || []).map((ref) => `<code>${escapeHtml(ref)}</code>`).join(" ");
  const observations = analysis.observations || [], hypotheses = analysis.hypotheses || [];
  const summary = analysis.summary || {};
  root.innerHTML = `<header><strong>${escapeHtml(summary.text || "Χωρίς σύνοψη")}</strong><small>${refs(summary.evidence_refs)}</small><span>${escapeHtml(payload.model || "")}${payload.cached ? " · cached" : ""} · ${timelineLabel(payload.window_start)}–${timelineLabel(payload.window_end)}</span></header><div class="ai-analysis-columns"><section><h3>Παρατηρήσεις</h3>${observations.length ? `<ul>${observations.map((item) => `<li>${escapeHtml(item.text)}<small>${refs(item.evidence_refs)}</small></li>`).join("")}</ul>` : '<p>Δεν επέστρεψε τεκμηριωμένες παρατηρήσεις.</p>'}</section><section><h3>Υποθέσεις — όχι επιβεβαιωμένες αιτίες</h3>${hypotheses.length ? `<ul>${hypotheses.map((item) => `<li><b>${escapeHtml(item.confidence || "low")}</b> ${escapeHtml(item.text)}<small>${refs(item.evidence_refs)}</small>${(item.limitations || []).length ? `<em>${escapeHtml(item.limitations.join(" · "))}</em>` : ""}</li>`).join("")}</ul>` : '<p>Δεν επέστρεψε τεκμηριωμένες υποθέσεις.</p>'}</section></div><div class="ai-analysis-columns"><section><h3>Προτεινόμενοι έλεγχοι</h3>${(analysis.recommended_checks || []).length ? `<ol>${analysis.recommended_checks.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ol>` : "—"}</section><section><h3>Περιορισμοί</h3>${(analysis.limitations || []).length ? `<ul>${analysis.limitations.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>` : "—"}</section></div>`;
}
function renderAIHistory(payload) {
  state.aiHistory = payload.analyses || [];
  const root = $("aiHistoryList"); $("aiHistoryCount").textContent = state.aiHistory.length;
  const availableIds = new Set(state.aiHistory.filter((item) => item.status === "success").map((item) => Number(item.id)));
  state.selectedAIAnalyses = state.selectedAIAnalyses.filter((id) => availableIds.has(Number(id)));
  if (!state.aiHistory.length) { root.innerHTML = '<div class="empty">Δεν υπάρχουν αποθηκευμένες αναλύσεις.</div>'; $("aiCompare").disabled = true; return; }
  root.innerHTML = state.aiHistory.map((item) => {
    const selectable = item.status === "success", selected = state.selectedAIAnalyses.includes(Number(item.id));
    const sources = item.source_counts || {};
    return `<label class="ai-history-item ${item.status === "success" ? "success" : "failed"}"><input type="checkbox" data-ai-analysis-id="${Number(item.id)}" ${selectable ? "" : "disabled"} ${selected ? "checked" : ""}><span><strong>#${Number(item.id)} · ${timelineLabel(item.created_at)} <b>${escapeHtml(item.status)}</b></strong><small>${escapeHtml(item.model)} · ${escapeHtml(item.prompt_version)} · ${timelineLabel(item.window_start)}–${timelineLabel(item.window_end)}</small><em>${escapeHtml(item.summary || item.error || "Χωρίς αποτέλεσμα")}</em><small>${Number(sources.network_samples || 0)} network samples · ${Number(sources.probe_samples || 0)} probe samples · ${Number(sources.incidents || 0)} incidents</small></span></label>`;
  }).join("");
  root.querySelectorAll("input[data-ai-analysis-id]").forEach((input) => input.addEventListener("change", () => {
    const id = Number(input.dataset.aiAnalysisId);
    if (input.checked && state.selectedAIAnalyses.length >= 2) { input.checked = false; return; }
    state.selectedAIAnalyses = input.checked ? [...state.selectedAIAnalyses, id] : state.selectedAIAnalyses.filter((value) => value !== id);
    $("aiCompare").disabled = state.selectedAIAnalyses.length !== 2;
  }));
  $("aiCompare").disabled = state.selectedAIAnalyses.length !== 2;
}
function renderAIComparison(payload) {
  const root = $("aiComparison"), baseline = payload.baseline, comparison = payload.comparison;
  const delta = (item) => item.delta == null ? "—" : `${item.delta > 0 ? "+" : ""}${number(item.delta, item.key === "samples" || item.key === "spikes" ? 0 : 2)}${item.unit}`;
  const classes = payload.classifications || {};
  root.innerHTML = `<div class="ai-comparison-meta"><span><b>Baseline #${Number(baseline.id)}</b>${timelineLabel(baseline.window_start)}–${timelineLabel(baseline.window_end)}</span><span><b>Comparison #${Number(comparison.id)}</b>${timelineLabel(comparison.window_start)}–${timelineLabel(comparison.window_end)}</span></div><div class="comparison-table"><div class="comparison-row header"><span>Μέτρηση</span><span>Baseline</span><span>Comparison</span><span>Δ</span></div>${(payload.metrics || []).map((item) => `<div class="comparison-row"><strong>${escapeHtml(item.label)}</strong><span>${number(item.baseline, item.key === "samples" || item.key === "spikes" ? 0 : 2)}${item.baseline == null ? "" : item.unit}</span><span>${number(item.comparison, item.key === "samples" || item.key === "spikes" ? 0 : 2)}${item.comparison == null ? "" : item.unit}</span><span>${delta(item)}</span></div>`).join("")}</div><div class="ai-classification-diff"><div><strong>Νέες classifications</strong>${(classes.added || []).length ? `<ul>${classes.added.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>` : "—"}</div><div><strong>Δεν εμφανίζονται πλέον</strong>${(classes.removed || []).length ? `<ul>${classes.removed.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>` : "—"}</div></div><ul class="comparison-limitations">${(payload.limitations || []).map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>`;
}
async function refreshAIHistory() {
  try { renderAIHistory(await getJSON("/api/ai/history?limit=30")); }
  catch { $("aiHistoryList").innerHTML = '<div class="empty">Το ιστορικό θα είναι διαθέσιμο μετά την επανεκκίνηση.</div>'; }
}
async function loadAIComparison() {
  if (state.selectedAIAnalyses.length !== 2) return;
  const selected = state.selectedAIAnalyses.map((id) => state.aiHistory.find((item) => Number(item.id) === Number(id))).filter(Boolean).sort((a, b) => Number(a.created_at) - Number(b.created_at));
  const root = $("aiComparison"); root.innerHTML = '<div class="empty">Υπολογίζεται η σύγκριση measurements…</div>';
  try { renderAIComparison(await getJSON(`/api/ai/compare?baseline_id=${Number(selected[0].id)}&comparison_id=${Number(selected[1].id)}`)); }
  catch { root.innerHTML = '<div class="empty error-text">Η σύγκριση δεν ήταν διαθέσιμη.</div>'; }
}
async function refreshAIStatus() {
  try {
    const payload = await getJSON("/api/ai/status"); state.aiStatusLoaded = true;
    $("aiModelBadge").textContent = payload.enabled ? payload.model : "OLLAMA OFF";
    if (!payload.enabled) { $("aiStatus").textContent = payload.message; $("aiAnalyze").disabled = true; return; }
    if (!payload.reachable) { $("aiStatus").textContent = "Το Ollama δεν είναι διαθέσιμο στο configured local URL."; $("aiAnalyze").disabled = true; return; }
    if (!payload.model_available) { $("aiStatus").textContent = `Το Ollama λειτουργεί, αλλά λείπει το μοντέλο ${payload.model}.`; $("aiAnalyze").disabled = true; return; }
    $("aiStatus").textContent = `Έτοιμο για τοπική ανάλυση με ${payload.model}.`; $("aiAnalyze").disabled = false;
  } catch { $("aiStatus").textContent = "Ο έλεγχος Ollama δεν ήταν διαθέσιμος."; $("aiAnalyze").disabled = true; }
}
async function runAIAnalysis() {
  const button = $("aiAnalyze"), root = $("aiAnalysisResult"); button.disabled = true;
  root.innerHTML = '<div class="empty">Το τοπικό μοντέλο αναλύει το evidence packet…</div>';
  try {
    const response = await fetch("/api/ai/analyze", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({days: state.analysisDays})});
    const payload = await response.json(); if (!response.ok) throw new Error(payload.message || payload.error || `${response.status}`);
    renderAIAnalysis(payload); await refreshAIHistory();
  } catch (error) { root.innerHTML = `<div class="empty error-text">Η ανάλυση απέτυχε: ${escapeHtml(error.message)}</div>`; }
  finally { button.disabled = false; }
}
function renderRfHistory(payload) {
  state.rfHistory = payload.samples || []; state.rfPayload = payload; const root = $("rfHistoryStats"); const stats = payload.statistics || [];
  const summary = payload.scan_summary || {}, scans = payload.scans || [], successes = summary.successful ?? scans.filter((scan) => scan.status === "success").length, failures = summary.failed ?? (scans.length - successes);
  $("rfHistoryWindow").textContent = scans.length ? `${successes} successful scans · ${failures} failed · κάθε BSSID έχει ανεξάρτητο population` : "Δεν υπάρχουν ακόμη RF scans στην επιλεγμένη περίοδο.";
  renderRfTimeline(payload); renderConfigurationEvents(payload.configuration_events || []);
  if (!stats.length) { root.innerHTML = '<div class="empty">Δεν υπάρχουν ακόμη ιστορικές RF μετρήσεις.</div>'; return; }
  root.innerHTML = '<div class="rf-stat row header"><span>Node / radio / BSSID</span><span>Latest</span><span>Min / Max</span><span>Median / Mean</span><span>σ</span><span>Coverage</span></div>' + stats.map((item) => `<div class="rf-stat row"><strong>${escapeHtml(item.node_name || "Unknown")} · ${escapeHtml(item.band || "unknown")}<small>${escapeHtml(item.bssid)} · ${escapeHtml(item.mapping_status || "unverified")} · N=${item.samples}</small></strong><span>${number(item.latest_rssi, 0)} dBm</span><span>${number(item.minimum_rssi, 0)} / ${number(item.maximum_rssi, 0)}</span><span>${number(item.median_rssi, 1)} / ${number(item.mean_rssi, 1)}</span><span>${number(item.stddev_rssi, 1)} dB</span><span>${number(item.observation_coverage_pct, 0)}%</span></div>`).join("");
}
function renderConfigurationEvents(events) {
  state.configurationEvents = events; $("configurationEventCount").textContent = events.length;
  const root = $("configurationEventList");
  if (!events.length) { root.innerHTML = '<div class="empty">Δεν υπάρχουν configuration events στην επιλεγμένη περίοδο.</div>'; return; }
  root.innerHTML = events.map((event) => `<article class="configuration-event ${Number(event.id) === Number(state.selectedConfigurationEventId) ? "selected" : ""}"><div><strong>${escapeHtml(CONFIGURATION_EVENT_LABELS[event.event_type] || event.event_type)} · ${escapeHtml(event.node_name)}</strong><span>${timelineLabel(event.ts)}${event.previous_value || event.new_value ? ` · ${escapeHtml(event.previous_value || "—")} → ${escapeHtml(event.new_value || "—")}` : ""}</span>${event.notes ? `<small>${escapeHtml(event.notes)}</small>` : ""}</div><button type="button" data-configuration-event="${event.id}">Σύγκριση</button></article>`).join("");
  root.querySelectorAll("button[data-configuration-event]").forEach((button) => button.addEventListener("click", () => { state.selectedConfigurationEventId = Number(button.dataset.configurationEvent); renderConfigurationEvents(state.configurationEvents); loadConfigurationComparison(); }));
}
function comparisonDelta(after, before, digits = 1, suffix = "") {
  if (!Number.isFinite(Number(after)) || !Number.isFinite(Number(before))) return "—";
  const value = Number(after) - Number(before); return `${value > 0 ? "+" : ""}${number(value, digits)}${suffix}`;
}
function renderConfigurationComparison(payload) {
  const root = $("configurationComparison"), before = payload.before, after = payload.after;
  const rows = [
    ["Gateway P50", before.gateway.p50_ms, after.gateway.p50_ms, " ms"], ["Gateway P95", before.gateway.p95_ms, after.gateway.p95_ms, " ms"], ["Gateway P99", before.gateway.p99_ms, after.gateway.p99_ms, " ms"],
    ["Internet P50", before.internet.p50_ms, after.internet.p50_ms, " ms"], ["Internet P95", before.internet.p95_ms, after.internet.p95_ms, " ms"], ["Internet P99", before.internet.p99_ms, after.internet.p99_ms, " ms"],
    ["Internet loss", before.internet.loss_pct, after.internet.loss_pct, "%"], ["Internet availability", before.internet.availability_pct, after.internet.availability_pct, "%"],
    ["Μέσο traffic load", before.traffic.avg_mbps, after.traffic.avg_mbps, " Mbps"], ["Peak traffic", before.traffic.peak_mbps, after.traffic.peak_mbps, " Mbps"],
    ["Incidents", before.incidents.count, after.incidents.count, ""], ["Incident duration", before.incidents.duration_seconds, after.incidents.duration_seconds, " s"],
    ["Network samples", before.network_samples, after.network_samples, ""], ["Network coverage", before.network_coverage_pct, after.network_coverage_pct, "%"], ["RF scan coverage", before.rf_scan_coverage_pct, after.rf_scan_coverage_pct, "%"],
  ];
  const beforeRf = new Map((before.rf || []).map((item) => [`${item.node_name}|${item.band}|${item.bssid}`, item])), afterRf = new Map((after.rf || []).map((item) => [`${item.node_name}|${item.band}|${item.bssid}`, item]));
  const rfKeys = [...new Set([...beforeRf.keys(), ...afterRf.keys()])].sort();
  const status = payload.sufficient ? "Επαρκή ισοδύναμα παράθυρα" : "Ανεπαρκή δεδομένα για ασφαλή σύγκριση";
  root.innerHTML = `<div class="comparison-status ${payload.sufficient ? "sufficient" : ""}"><strong>${status}</strong><span>${number(payload.window_seconds / 60, 0)}′ πριν + ${number(payload.window_seconds / 60, 0)}′ μετά</span></div>${payload.limitations?.length ? `<ul class="comparison-limitations">${payload.limitations.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>` : ""}<div class="comparison-table"><div class="comparison-row header"><span>Metric</span><span>Πριν</span><span>Μετά</span><span>Διαφορά</span></div>${rows.map(([label, first, second, suffix]) => `<div class="comparison-row"><strong>${label}</strong><span>${number(first, label.includes("samples") || label === "Incidents" ? 0 : 1)}${first == null ? "" : suffix}</span><span>${number(second, label.includes("samples") || label === "Incidents" ? 0 : 1)}${second == null ? "" : suffix}</span><span>${comparisonDelta(second, first, label.includes("samples") || label === "Incidents" ? 0 : 1, suffix)}</span></div>`).join("")}</div><div class="comparison-rf"><h4>RSSI ανά node / band / BSSID</h4>${rfKeys.length ? rfKeys.map((key) => { const a = beforeRf.get(key), b = afterRf.get(key), source = a || b; return `<div class="comparison-rf-row"><strong>${escapeHtml(source.node_name)} · ${escapeHtml(source.band)}<small>${escapeHtml(source.bssid)}</small></strong><span>${a ? `${number(a.mean_rssi, 1)} dBm · σ ${number(a.stddev_rssi, 1)} · N=${a.samples}` : "—"}</span><span>${b ? `${number(b.mean_rssi, 1)} dBm · σ ${number(b.stddev_rssi, 1)} · N=${b.samples}` : "—"}</span><span>${comparisonDelta(b?.mean_rssi, a?.mean_rssi, 1, " dB")}</span></div>`; }).join("") : '<div class="empty">Δεν υπάρχουν RF observations και στα δύο παράθυρα.</div>'}</div><p class="rf-note">Οι διαφορές είναι χρονική σύγκριση. Η αλλαγή traffic load εμφανίζεται ρητά επειδή μπορεί να επηρεάζει latency και loss ανεξάρτητα από το configuration event.</p>`;
}
async function loadConfigurationComparison() {
  if (!state.selectedConfigurationEventId) return;
  const root = $("configurationComparison"); root.innerHTML = '<div class="empty">Υπολογίζεται η σύγκριση…</div>';
  try { renderConfigurationComparison(await getJSON(`/api/configuration-comparison?event_id=${state.selectedConfigurationEventId}&minutes=${Number($("comparisonMinutes").value)}`)); }
  catch { root.innerHTML = '<div class="empty">Η σύγκριση δεν ήταν διαθέσιμη. Χρειάζεται επανεκκίνηση του collector.</div>'; }
}
function renderRfTimeline(payload) {
  const timeline = payload.timeline || {}, network = payload.network_context || {}, series = timeline.series || [];
  rfTimelineChart.draw(payload);
  const firstTimes = [timeline.first_observation, ...(network.points || []).slice(0, 1).map((point) => point.ts)].map(Number).filter(Number.isFinite), lastTimes = [timeline.last_observation, ...(network.points || []).slice(-1).map((point) => point.ts)].map(Number).filter(Number.isFinite);
  const measuredWindow = firstTimes.length === 2 && lastTimes.length === 2 && Math.min(...lastTimes) > Math.max(...firstTimes) ? ` · common measured ${timelineLabel(Math.max(...firstTimes))}–${timelineLabel(Math.min(...lastTimes))}` : firstTimes.length && lastTimes.length ? ` · measured ${timelineLabel(Math.min(...firstTimes))}–${timelineLabel(Math.max(...lastTimes))}` : "";
  $("rfTimelineWindow").textContent = `${timeline.observations || 0} RF observations · ${network.samples || 0} network samples${measuredWindow} · gaps > ${number(timeline.gap_threshold_seconds, 0)}s δεν ενώνονται`;
  $("rfTimelineLegend").innerHTML = series.map((item) => `<span class="rf-legend-item ${item.mapping_status === "inferred" ? "mapping-inferred" : item.band === "2.4 GHz" ? "band-24" : "band-5"}" style="--series-color:${rfColor(item)}"><i></i><b>${escapeHtml(item.node_name || "Unknown")} · ${escapeHtml(item.band || "unknown")}</b><small>${escapeHtml(item.bssid)}</small></span>`).join("") || '<span class="empty">Δεν υπάρχουν mapped RF series.</span>';
  const changes = timeline.channel_changes || []; $("rfChannelChangeCount").textContent = changes.length;
  $("rfChannelChanges").innerHTML = changes.length ? [...changes].reverse().slice(0, 50).map((item) => `<div class="rf-channel-event"><time>${timelineLabel(item.ts)}</time><span>${escapeHtml(item.node_name || "Unknown")} · ${escapeHtml(item.band || "unknown")} · ${escapeHtml(item.bssid)}</span><b>ch ${item.from_channel} → ${item.to_channel}</b></div>`).join("") : '<div class="empty">Δεν έχουν παρατηρηθεί αλλαγές καναλιού.</div>';
}
function renderProbeStats(items) {
  const root = $("probeStats");
  if (!items.length) { root.innerHTML = '<div class="empty">Δεν υπάρχουν ακόμη μετρήσεις Phase 2.</div>'; return; }
  const measured = items.filter((item) => item.samples).reduce((sum, item) => sum + item.samples, 0); $("probeWindowLabel").textContent = `${measured} target-samples συνολικά · κάθε loss χρησιμοποιεί μόνο τα N της ίδιας γραμμής.`;
  root.innerHTML = '<div class="probe-stat row header"><span>Σημείο / population</span><span>P50</span><span>P95</span><span>P99</span><span>Jitter</span><span>Loss</span><span>Availability</span></div>' + items.map((item) => `<div class="probe-stat row"><strong>${escapeHtml(item.name)}<small>N=${item.samples} · ${dateRange(item.first_measured_ts, item.last_measured_ts)} · coverage ${number(item.monitoring_coverage_pct, 0)}%</small></strong><span>${number(item.p50_ms)} ms</span><span>${number(item.p95_ms)} ms</span><span>${number(item.p99_ms)} ms</span><span>${number(item.jitter_ms)} ms</span><span>${number(item.loss_pct, 2)}%</span><span>${number(item.availability_pct, 2)}%</span></div>`).join("");
}
function dateRange(first, last) { return first && last ? `${timeLabel(first)}–${timeLabel(last)}` : "χωρίς measured window"; }
function renderIncidentHistory(items) {
  $("networkIncidentCount").textContent = items.length; const root = $("incidentHistory");
  if (!items.length) { root.innerHTML = '<div class="empty">Δεν έχουν καταγραφεί network incidents.</div>'; return; }
  root.innerHTML = items.map((item) => { const legacy = !item.classifier_version; const label = legacy ? "Legacy classification — unverified" : (item.classification || item.kind); const state = item.status === "active" ? "ACTIVE" : item.status === "legacy_unverified" ? "UNVERIFIED" : `${number(item.duration_seconds, 0)}s`; return `<div class="event"><i class="event-mark"></i><div><strong>${escapeHtml(label)} · ${escapeHtml(item.severity)}</strong><p>${legacy ? "Καταγράφηκε πριν από τους explicit-evidence κανόνες και δεν χρησιμοποιείται ως επιβεβαιωμένη διάγνωση." : escapeHtml((item.evidence || []).join(" ") || "Χωρίς πρόσθετα στοιχεία")}<br>Targets: ${escapeHtml((item.affected_targets || []).join(", ") || "—")}</p></div><time>${state}<br>${timeLabel(item.started_at)}</time></div>`; }).join("");
}
function renderRawProbes(items) {
  const root = $("rawProbeResults"); if (!items.length) { root.innerHTML = '<div class="empty">Δεν υπάρχουν raw αποτελέσματα.</div>'; return; }
  root.innerHTML = items.slice(0, 120).map((item) => `<div><time>${timeLabel(item.ts)}</time><strong>${escapeHtml(item.target_id)}</strong><span>${escapeHtml(item.address || "—")}</span><b>${escapeHtml(item.status)}</b><span>${item.latency_ms == null ? "—" : `${number(item.latency_ms)} ms`}</span><span>${number(item.duration_ms)} ms execution</span></div>`).join("");
}
function renderDiagnoses(items) {
  const root = $("diagnosisList");
  if (!items.length) { root.innerHTML = '<div class="empty">Δεν υπάρχει ακόμη επαρκές μοτίβο για classification.</div>'; return; }
  const confidence = {high: "Υψηλή", medium: "Μέτρια", low: "Χαμηλή"};
  root.innerHTML = items.map((item) => `<div class="diagnosis"><i></i><div><strong>${escapeHtml(item.label)}${item.count > 1 ? ` · ${item.count} περιστατικά` : ""}</strong><span>${escapeHtml(item.evidence)}</span></div><b>${confidence[item.confidence] || item.confidence}</b></div>`).join("");
}
function renderRfCorrelations(payload) {
  const root = $("correlationList"), items = payload.findings || [], coverage = payload.coverage || {};
  $("correlationCoverage").textContent = `${coverage.anomaly_episodes || 0} anomaly episodes · ${coverage.rf_samples || 0} RF observations · freshness ≤ ${number(coverage.rf_freshness_seconds, 0)}s · χωρίς RF interpolation`;
  if (!items.length) { root.innerHTML = '<div class="empty">Δεν βρέθηκε μετρημένο network anomaly για χρονική συσχέτιση στην περίοδο.</div>'; return; }
  const confidence = {high: "Υψηλή", medium: "Μέτρια", low: "Χαμηλή"};
  root.innerHTML = items.slice(0, 20).map((item) => {
    const m = item.measurements || {}, freshness = item.data_freshness || {};
    const measurements = [
      m.gateway_peak_ms == null ? null : `Gateway peak ${number(m.gateway_peak_ms)} ms`,
      m.internet_peak_ms == null ? null : `Internet peak ${number(m.internet_peak_ms)} ms`,
      m.peak_traffic_mbps == null ? null : `Traffic peak ${number(m.peak_traffic_mbps)} Mbps`,
      m.peak_upload_mbps == null ? null : `Upload peak ${number(m.peak_upload_mbps)} Mbps`,
      `Fresh RF ${freshness.fresh_rf_count || 0} · stale ${freshness.stale_rf_count || 0}`,
      freshness.newest_rf_age_seconds == null ? null : `Νεότερο RF age ${number(freshness.newest_rf_age_seconds, 0)}s`,
    ].filter(Boolean);
    const radios = (m.rf_observations || []).map((radio) => `${radio.node_name || "Unknown"} · ${radio.band || "unknown"} · ${number(radio.rssi_dbm, 0)} dBm · age ${number(radio.age_seconds, 0)}s`);
    return `<article class="correlation-item ${escapeHtml(item.confidence || "low")}"><header><div><strong>${escapeHtml(item.label)}</strong><span>${timelineLabel(item.started_at)} · ${number(item.duration_seconds, 0)}s</span></div><b>${confidence[item.confidence] || escapeHtml(item.confidence || "—")}</b></header><div class="correlation-columns"><section><h3>Supporting evidence</h3>${(item.evidence || []).length ? `<ul>${item.evidence.map((entry) => `<li>${escapeHtml(entry)}</li>`).join("")}</ul>` : '<p>Δεν υπάρχει ειδικό supporting evidence.</p>'}</section><section><h3>Contradictory evidence</h3>${(item.contradictions || []).length ? `<ul>${item.contradictions.map((entry) => `<li>${escapeHtml(entry)}</li>`).join("")}</ul>` : '<p>Δεν καταγράφηκε ρητή αντίφαση.</p>'}</section></div><div class="correlation-measurements">${measurements.map((entry) => `<span>${escapeHtml(entry)}</span>`).join("")}</div><details><summary>Μετρήσεις RF & γνωστοί περιορισμοί</summary>${radios.length ? `<h4>Timestamp-aligned RF observations</h4><ul>${radios.map((entry) => `<li>${escapeHtml(entry)}</li>`).join("")}</ul>` : '<p>Δεν υπήρχε αρκετά πρόσφατη RF observation.</p>'}<h4>Limitations</h4><ul>${(item.known_limitations || []).map((entry) => `<li>${escapeHtml(entry)}</li>`).join("")}</ul></details></article>`;
  }).join("");
}
function renderAnalysisApps(apps) {
  const root = $("analysisApps");
  if (!apps.length) { root.innerHTML = '<div class="empty">Δεν υπάρχουν ακόμη δεδομένα εφαρμογών.</div>'; return; }
  const max = Math.max(...apps.map((app) => app.estimated_gb || 0), .001);
  root.innerHTML = apps.slice(0, 8).map((app) => `<div class="process"><div class="process-name"><strong>${escapeHtml(app.name)}</strong><span>${app.pid ? `τελευταίο PID ${app.pid}` : "χωρίς PID"}</span></div><div class="bar"><i style="width:${Math.max(2, 100 * app.estimated_gb / max)}%"></i></div><div class="process-rate">≈${number(app.estimated_gb, 3)} GB</div></div>`).join("");
}
function renderDailyLedger(days) {
  const root = $("dailyLedger");
  if (!days.length) { root.innerHTML = '<div class="empty">Δεν υπάρχουν ακόμη ημερήσιες μετρήσεις.</div>'; return; }
  const header = '<div class="daily-row header"><span>Ημερομηνία</span><span>Κίνηση</span><span>Peak</span><span>Internet ms</span><span>Loss</span><span>Spikes</span></div>';
  root.innerHTML = header + [...days].reverse().map((day) => `<div class="daily-row"><strong>${escapeHtml(day.day)}</strong><span>${number(day.total_gb, 2)} GB</span><span>${number(day.peak_mbps)} Mbps</span><span>${number(day.internet_ms)} ms</span><span>${number(day.internet_loss_pct, 2)}%</span><span>${day.spikes || 0}</span></div>`).join("");
}

async function getJSON(url) { const response = await fetch(url, { cache: "no-store" }); if (!response.ok) throw new Error(`${response.status}`); return response.json(); }
async function refreshLive() { try { renderLive(await getJSON("/api/live")); } catch { $("warning").textContent = "Χάθηκε η σύνδεση με τον collector. Γίνεται νέα προσπάθεια…"; $("warning").classList.remove("hidden"); } }
async function refreshHistory() { try { renderHistory(await getJSON(`/api/history?minutes=${state.range}`)); } catch (error) { console.error(error); } }
async function refreshProbes() { try { renderProbes(await getJSON(`/api/probes?minutes=${state.range}`)); } catch (error) { console.error(error); } }
async function refreshAnalysis() { try { const [analysis, raw, rf] = await Promise.all([getJSON(`/api/analysis?days=${state.analysisDays}`), getJSON("/api/probes/raw?minutes=60&limit=500"), getJSON(`/api/rf?minutes=${state.analysisDays * 1440}`)]); renderAnalysis(analysis); renderRawProbes(raw.results || []); renderRfHistory(rf); if (!state.aiStatusLoaded) refreshAIStatus(); } catch (error) { $("diagnosisList").innerHTML = '<div class="empty">Η ανάλυση θα ενεργοποιηθεί μετά την επανεκκίνηση του collector.</div>'; console.error(error); } }
$("range").addEventListener("change", (event) => { state.range = Number(event.target.value); refreshHistory(); });
$("liveTab").addEventListener("click", () => switchView("live")); $("analysisTab").addEventListener("click", () => switchView("analysis"));
document.querySelectorAll("#analysisNavigation [data-analysis-target]").forEach((button) => button.addEventListener("click", () => switchAnalysisPage(button.dataset.analysisTarget)));
$("analysisDays").addEventListener("change", (event) => { state.analysisDays = Number(event.target.value); refreshAnalysis(); }); $("analysisRefresh").addEventListener("click", refreshAnalysis);
$("aiAnalyze").addEventListener("click", runAIAnalysis);
$("aiCompare").addEventListener("click", loadAIComparison);
$("comparisonMinutes").addEventListener("change", loadConfigurationComparison);
function localDateTimeInputValue(date = new Date()) { return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16); }
$("configurationEventTs").value = localDateTimeInputValue();
$("configurationEventForm").addEventListener("submit", async (event) => {
  event.preventDefault(); const button = $("configurationSave"), status = $("configurationStatus");
  const timestamp = new Date($("configurationEventTs").value).getTime() / 1000;
  if (!Number.isFinite(timestamp)) { status.className = "error"; status.textContent = "Δώσε έγκυρο χρόνο event."; return; }
  button.disabled = true; status.className = ""; status.textContent = "Αποθήκευση…";
  try {
    const response = await fetch("/api/configuration-events", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({
      ts: timestamp, node_name: $("configurationEventNode").value, event_type: $("configurationEventType").value,
      previous_value: $("configurationPreviousValue").value, new_value: $("configurationNewValue").value, notes: $("configurationNotes").value,
    })});
    const payload = await response.json(); if (!response.ok) throw new Error(payload.error || `${response.status}`);
    state.selectedConfigurationEventId = payload.event.id; status.className = "success"; status.textContent = "Το event αποθηκεύτηκε και προστέθηκε στο timeline.";
    $("configurationPreviousValue").value = ""; $("configurationNewValue").value = ""; $("configurationNotes").value = ""; $("configurationEventTs").value = localDateTimeInputValue();
    await refreshAnalysis(); await loadConfigurationComparison();
  } catch (error) { status.className = "error"; status.textContent = `Δεν αποθηκεύτηκε: ${error.message}`; }
  finally { button.disabled = false; }
});
$("arpDiscovery").addEventListener("click", async () => {
  const button = $("arpDiscovery"); button.disabled = true;
  $("discoveryStatus").textContent = "Σαρώνεται το τοπικό subnet· μπορεί να χρειαστούν λίγα δευτερόλεπτα…";
  try {
    const response = await fetch("/api/discovery/arp", {method:"POST"});
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || `${response.status}`);
    const method = payload.method === "arp_scan" ? "arp-scan" : "ενσωματωμένο sweep";
    $("discoveryStatus").textContent = `${payload.message} Μέθοδος: ${method}.`;
    renderDiscovery(payload.candidates || []);
    renderObservedNeighbors(payload.observed_neighbors || []);
  } catch (error) {
    $("discoveryStatus").textContent = `Η αναζήτηση δεν ολοκληρώθηκε: ${error.message}`;
  } finally { button.disabled = false; }
});
window.addEventListener("resize", () => { if (state.analysis && !$("analysisView").classList.contains("hidden")) renderAnalysis(state.analysis); });
const initialAnalysisPage = location.hash.startsWith("#analysis-") ? location.hash.slice(10) : "overview"; switchAnalysisPage(initialAnalysisPage, false);
refreshLive(); refreshHistory(); refreshProbes(); setInterval(refreshLive, 2000); setInterval(refreshHistory, 10000); setInterval(refreshProbes, 10000);
