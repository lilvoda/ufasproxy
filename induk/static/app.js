const state = {
  uiToken: sessionStorage.getItem("muse_ui_token") || "",
  username: sessionStorage.getItem("muse_ui_user") || "",
  nodes: [],
  latestVersion: null,
  updBatch: new Map(),
  lastUpdRenderKey: "",
  vpsRefreshTimer: null,
  jobs: [],
  summary: {},
  selected: new Set(),
  comboFilename: "",
  localInputFiles: [],
  localPreviewMode: false,
  batchPerVps: null,
  logStream: [],
  logSeen: new Map(),
  tierData: { tiers: [], total_cards: 0 },
  gwData: null,
  ws: null,
  fmTab: "server",
  fmServerFiles: [],
  fmOutputFolders: [],
  fmViewer: null,
  fmRefreshTimer: null,
};

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const num = (v, d = 0) => {
  const n = Number(v);
  return Number.isFinite(n) ? n : d;
};

// Populate worker options: auto + 1..30
(() => {
  const sel = $("run-workers");
  for (let i = 1; i <= 30; i += 1) {
    const opt = document.createElement("option");
    opt.value = String(i);
    opt.textContent = String(i);
    sel.appendChild(opt);
  }
})();

function headers(extra = {}) {
  return { "X-UI-Token": state.uiToken, ...extra };
}

function setAuthUi(loggedIn) {
  $("auth-user").classList.toggle("hidden", loggedIn);
  $("auth-pass").classList.toggle("hidden", loggedIn);
  $("connect-btn").classList.toggle("hidden", loggedIn);
  $("logout-btn").classList.toggle("hidden", !loggedIn);
  $("logout-btn").textContent = state.username ? `Logout (${state.username})` : "Logout";
}

function clearAuth(label = "Login required") {
  state.uiToken = "";
  sessionStorage.removeItem("muse_ui_token");
  if (state.ws) { state.ws.close(); state.ws = null; }
  $("ws-dot").classList.remove("on");
  $("ws-label").textContent = label;
  setAuthUi(false);
}

async function api(path, opts = {}) {
  const res = await fetch(path, { ...opts, headers: headers(opts.headers || {}) });
  if (res.status === 401) clearAuth("Session expired");
  if (!res.ok) {
    const txt = await res.text();
    throw new Error(`${res.status}: ${txt}`);
  }
  const ct = res.headers.get("content-type") || "";
  return ct.includes("application/json") ? res.json() : res.text();
}

function checkedIds() {
  return [...state.selected].filter((id) => state.nodes.some((n) => n.vps_id === id));
}

function _fmtBytes(b) {
  const n = Number(b || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1048576).toFixed(2)} MB`;
}

function _fmtTs(ts) {
  const t = Number(ts || 0);
  return t ? new Date(t * 1000).toLocaleString() : "-";
}

async function _downloadBlob(path, opts = {}, fallbackName = "download.txt") {
  const res = await fetch(path, { ...opts, headers: headers(opts.headers || {}) });
  if (res.status === 401) clearAuth("Session expired");
  if (!res.ok) throw new Error(`${res.status}: ${await res.text()}`);
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = fallbackName;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function _readRunOpts() {
  const workers = ($("run-workers") && $("run-workers").value) || "auto";
  const tabsVal = ($("run-two-tab") && $("run-two-tab").value) || "auto";
  const browsersVal = ($("run-browsers") && $("run-browsers").value) || "0";
  const two_tab = tabsVal === "auto" ? null : (tabsVal === "2" || tabsVal === "3" || tabsVal === "y");
  const args = [];
  if (tabsVal === "1" || tabsVal === "2" || tabsVal === "3") args.push("--tabs", tabsVal);
  else if (tabsVal === "n") args.push("--tabs", "1");
  else if (tabsVal === "y") args.push("--tabs", "2");
  if (browsersVal !== "0") args.push("--browsers", browsersVal);
  return { workers, tabsVal, browsersVal, two_tab, args };
}

const _HIDE_LOG_RE = /\b(?:rotat(?:e|ed|ing|i|asi)|openvpn|ovpn|(?:ganti|switch)\s+vpn|vpn\b|api\s*slot|lease\b.*ufasproxy|ufasproxy\s+lease|smart\b|(?:sistem\s+pintar|smart\s+controller)|aimd|bottleneck|node\s*score)\b|\b(?:DROP\s+-?\d+%|Scale\s+[+-]\d+)/i;
const _ANSI_RE = /\x1b\[[0-9;]*m/g;

function _diffTail(prev, cur) {
  const maxK = Math.min(prev.length, cur.length);
  for (let k = maxK; k > 0; k -= 1) {
    let ok = true;
    for (let i = 0; i < k; i += 1) {
      if (prev[prev.length - k + i] !== cur[i]) { ok = false; break; }
    }
    if (ok) return cur.slice(k);
  }
  return cur;
}

function syncLogStream() {
  const seedQueue = [];
  for (const n of state.nodes) {
    const clean = ((n.telemetry && n.telemetry.log_tail) || [])
      .map((raw) => String(raw || "").replace(_ANSI_RE, "").trim())
      .filter((s) => s && !_HIDE_LOG_RE.test(s));
    const prev = state.logSeen.get(n.vps_id);
    if (!prev) {
      seedQueue.push({ vid: n.vps_id, lines: clean });
    } else {
      for (const ln of _diffTail(prev, clean)) {
        state.logStream.push({ vid: n.vps_id, text: ln });
      }
    }
    state.logSeen.set(n.vps_id, clean);
  }
  if (seedQueue.length) {
    const maxLen = Math.max(...seedQueue.map((q) => q.lines.length));
    for (let i = 0; i < maxLen; i += 1) {
      for (const q of seedQueue) {
        if (i < q.lines.length) state.logStream.push({ vid: q.vid, text: q.lines[i] });
      }
    }
  }
  if (state.logStream.length > 300) state.logStream = state.logStream.slice(-300);
}

function renderLiveLogs() {
  const ids = checkedIds();
  const hint = $("live-log-hint");
  const logBox = $("live-logs");
  if (!ids.length) {
    hint.textContent = "Check a VPS to view logs";
    logBox.textContent = "";
    return;
  }
  const allow = new Set(ids);
  hint.textContent = `${ids.length} VPS checked (${ids.join(", ")})`;
  const lines = state.logStream
    .filter((entry) => allow.has(entry.vid))
    .slice(-150)
    .map((entry) => `[${entry.vid}] ${entry.text}`);
  const atBottom = (logBox.scrollHeight - logBox.scrollTop - logBox.clientHeight) < 24;
  logBox.textContent = lines.join("\n");
  if (atBottom) logBox.scrollTop = logBox.scrollHeight;
}

function renderAll() {
  const s = state.summary || {};
  $("k-proc").textContent = `${num(s.checked).toLocaleString()} / ${num(s.total).toLocaleString()}`;
  $("k-valid").textContent = num(s.valid).toLocaleString();
  $("k-otp").textContent = num(s.otp).toLocaleString();
  $("k-rate").textContent = `${num(s.rate_per_sec).toFixed(1)}/s`;
  $("k-waf").textContent = `${num(s.waf_solved)}/${num(s.waf)}`;
  $("k-vps").textContent = `${num(s.online_nodes)} / ${num(s.total_nodes)}`;
  $("k-wrk").textContent = `${num(s.workers_live)} / ${num(s.workers_total)}`;

  const tb = $("vps-tbody");
  tb.innerHTML = state.nodes.map((n) => {
    const p = (n.telemetry && n.telemetry.progress) || {};
    const vpn = (n.telemetry && n.telemetry.vpn) || {};
    const host = (n.telemetry && n.telemetry.host) || {};
    const bench = n.benchmark || {};
    const pChecked = num(p.checked);
    const pTotal = num(p.total);
    const pct = pTotal > 0 ? Math.min(100, (pChecked / pTotal) * 100) : 0;
    const chk = state.selected.has(n.vps_id) ? "checked" : "";
    const defW = num(n.default_workers, 4);
    const benchTxt = bench.cpu_cores ? `${num(bench.cpu_cores)}c/${Math.round(num(bench.ram_mb) / 1024)}G` : `w${defW}`;
    let vpnTxt = "-";
    if (vpn.mode === "ufasproxy") {
      vpnTxt = `ufasproxy (${num(vpn.proxy_live)} live)`;
    } else if (vpn.ovpn) {
      vpnTxt = `${esc(vpn.provider)}/${esc(vpn.ovpn)} (${esc(vpn.exit_ip || "-")})`;
    }
    return `<tr>
      <td><input type="checkbox" class="row-chk" data-id="${esc(n.vps_id)}" ${chk} /></td>
      <td><strong>${esc(n.vps_id)}</strong>${n.name && n.name !== n.vps_id ? ` <span class="muted">(${esc(n.name)})</span>` : ""}<div class="muted">${esc(n.os_info || "linux")} · ${esc(benchTxt)}</div></td>
      <td><span class="badge ${esc(n.effective_state)}">${esc(n.effective_state)}</span><div class="muted">CPU ${num(host.cpu_pct)}% · RAM ${num(host.ram_pct)}%</div></td>
      <td><div class="pbar"><span style="width:${pct.toFixed(1)}%"></span></div>${pChecked}/${pTotal} (${pct.toFixed(1)}%)</td>
      <td>${num(p.rate_per_sec).toFixed(1)}/s<div class="muted">ETA ${num(p.eta_sec)}s</div></td>
      <td><span class="ok">${num(p.valid)}</span> / <span class="warn">${num(p.otp)}</span></td>
      <td>${num(p.waf_solved)}/${num(p.waf)}</td>
      <td>${num(p.workers_live)}/${num(p.workers_total, defW)}</td>
      <td>${vpnTxt}</td>
      <td><button class="rep-vps-btn" data-id="${esc(n.vps_id)}" title="Replace with a new VPS while restoring saved state, output/, &amp; last job">Replace</button> <button class="del-vps-btn" data-id="${esc(n.vps_id)}">Delete</button></td>
    </tr>`;
  }).join("");

  document.querySelectorAll(".row-chk").forEach((el) => {
    el.onchange = () => {
      if (el.checked) state.selected.add(el.dataset.id);
      else state.selected.delete(el.dataset.id);
      renderLiveLogs();
      updateOutNote();
      loadCollectors();
    };
  });
  document.querySelectorAll(".rep-vps-btn").forEach((el) => {
    el.onclick = () => window.startReplaceVps(el.dataset.id);
  });
  document.querySelectorAll(".del-vps-btn").forEach((el) => {
    el.onclick = () => window.delVps(el.dataset.id);
  });
  syncLogStream();
  renderLiveLogs();
  updateOutNote();
  renderUpdateBoard();
  const chkAll = $("chk-all");
  if (chkAll) {
    const total = state.nodes.length;
    const sel = state.nodes.filter((n) => state.selected.has(n.vps_id)).length;
    chkAll.checked = total > 0 && sel === total;
    chkAll.indeterminate = sel > 0 && sel < total;
  }
}

function updateOutNote() {
  const ids = checkedIds();
  $("out-scope-note").textContent = ids.length
    ? `Target output.zip: ${ids.length} checked VPS (${ids.join(", ")}) — all folders under output/`
    : "Target output.zip: All registered VPS — all folders under output/";
  renderFmVpsOptions();
  if (state.fmTab === "vps") renderFmVps();
}

function _nodeVerStatus(n, latestCommit) {
  const av = (n.telemetry && n.telemetry.agent_version) || null;
  const commit = av && av.commit ? String(av.commit).slice(0, 7) : "";
  const latest = latestCommit ? String(latestCommit).slice(0, 7) : "";
  if (n.effective_state === "OFFLINE") return { code: "OFFLINE", label: "OFFLINE", verTxt: commit || "legacy" };
  if (!commit || commit === "unknown") return { code: "OUTDATED", label: "OUTDATED", verTxt: "legacy (version not reported)" };
  const body = `${commit}${av.subject ? " · " + av.subject : ""}`;
  if (latest && commit === latest) return { code: "UP_TO_DATE", label: "UP-TO-DATE", verTxt: body };
  if (latest && commit !== latest) return { code: "OUTDATED", label: "OUTDATED", verTxt: body };
  return { code: "UP_TO_DATE", label: "ACTIVE", verTxt: body };
}

function scheduleVpsRefresh(delayMs = 2500) {
  if (state.vpsRefreshTimer) clearTimeout(state.vpsRefreshTimer);
  state.vpsRefreshTimer = setTimeout(() => {
    state.vpsRefreshTimer = null;
    if (state.uiToken) loadVps();
  }, delayMs);
}

function _renderUpdBatchSummary() {
  const el = $("upd-msg");
  if (!el || !state.updBatch.size) return;
  const entries = [...state.updBatch.entries()];
  const errs = entries.filter(([, v]) => v.state === "err");
  const oks = entries.filter(([, v]) => v.state === "ok");
  const pend = entries.filter(([, v]) => v.state === "pending");
  if (errs.length) {
    el.textContent = `Update: ${oks.length} ok, ${pend.length} pending, FAILED (${errs.map(([k, v]) => `${k}: ${v.msg}`).join("; ")})`;
    if (!pend.length) state.updBatch.clear();
  } else if (pend.length) {
    el.textContent = `Update: ${oks.length}/${entries.length} done, waiting for ${pend.map(([k]) => k).join(", ")}...`;
  } else {
    el.textContent = `Update complete (${oks.length} VPS): ${oks.map(([k, v]) => `${k} [${v.msg}]`).join(" · ")}`;
    state.updBatch.clear();
  }
}

async function triggerAgentUpdate(targetIds) {
  if (!targetIds.length) {
    if ($("upd-msg")) $("upd-msg").textContent = "All VPS nodes are already up-to-date or offline.";
    return;
  }
  state.updBatch = new Map(targetIds.map((id) => [id, { state: "pending", msg: "queued" }]));
  try {
    if ($("upd-msg")) $("upd-msg").textContent = `Sending update (UPDATE_CODE) to: ${targetIds.join(", ")}...`;
    const res = await api("/api/v1/commands/bulk", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ vps_ids: targetIds, type: "UPDATE_CODE", payload: {} }),
    });
    const anyAcked = [...state.updBatch.values()].some((v) => v.state !== "pending");
    if (!anyAcked && state.updBatch.size && $("upd-msg")) {
      $("upd-msg").textContent = `Update sent to ${res.queued.length} VPS, waiting for agent reload...`;
    }
    scheduleVpsRefresh(3500);
  } catch (e) {
    state.updBatch.clear();
    if ($("upd-msg")) $("upd-msg").textContent = `Update failed: ${e.message}`;
    alert(e.message);
  }
}

function renderUpdateBoard() {
  const tbody = $("upd-tbody");
  if (!tbody) return;
  const lv = state.latestVersion || {};
  const latestCommit = lv.commit || "";
  if ($("latest-ver-note")) {
    $("latest-ver-note").textContent = latestCommit
      ? `Latest: ${latestCommit}${lv.subject ? " — " + lv.subject : ""}`
      : "Latest: -";
  }
  const rows = state.nodes.map((n) => ({ n, vs: _nodeVerStatus(n, latestCommit) }));
  const key = latestCommit + "|" + rows.map(({ n, vs }) => `${n.vps_id}:${n.effective_state}:${n.os_info}:${vs.code}:${vs.verTxt}`).join("|");
  if (key === state.lastUpdRenderKey) return;
  state.lastUpdRenderKey = key;
  tbody.innerHTML = rows.map(({ n, vs }) => {
    const dis = n.effective_state === "OFFLINE" ? "disabled" : "";
    return `<tr>
      <td><strong>${esc(n.vps_id)}</strong><div class="muted">${esc(n.os_info || "linux")}</div></td>
      <td><span class="badge ${esc(n.effective_state)}">${esc(n.effective_state)}</span></td>
      <td class="ver-cell"><code>${esc(vs.verTxt)}</code></td>
      <td><span class="badge ${esc(vs.code)}">${esc(vs.label)}</span></td>
      <td><button class="upd-one-btn" data-id="${esc(n.vps_id)}" ${dis}>Update</button></td>
    </tr>`;
  }).join("");
}

if ($("upd-tbody")) {
  $("upd-tbody").onclick = (ev) => {
    const btn = ev.target && ev.target.closest ? ev.target.closest(".upd-one-btn") : null;
    if (btn && !btn.disabled && btn.dataset.id) triggerAgentUpdate([btn.dataset.id]);
  };
}

function renderTierCounts() {
  const d = state.tierData || {};
  const tiers = d.tiers || [];
  const rjobs = d.running_jobs || [];
  $("tier-total-note").textContent = rjobs.length
    ? `Running Full Info: ${num(d.total_cards).toLocaleString()} (${rjobs.length} jobs)`
    : `Running Full Info: ${num(d.total_cards).toLocaleString()} (no running jobs)`;
  $("tier-kpis").innerHTML = tiers.map((t) =>
    `<div class="kpi"><span class="k-lbl">${esc(t.label)}</span><strong>${num(t.count).toLocaleString()}</strong></div>`
  ).join("");
}

async function loadCollectors() {
  if (!state.uiToken) return;
  try {
    const res = await api("/api/v1/results/collectors", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ vps_ids: checkedIds() }),
    });
    state.tierData = res;
    renderTierCounts();
  } catch (_) {}
}

function _fmtSec(sec) {
  const s = Math.max(0, Math.round(num(sec)));
  if (s >= 3600) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  if (s >= 60) return `${Math.floor(s / 60)}m`;
  return `${s}s`;
}

function renderGateway() {
  const d = state.gwData;
  const relAllBtn = $("gw-rel-all-btn");
  if (!d || !d.ok) {
    $("gw-meta").textContent = d && d.configured === false ? "Gateway not configured" : "Gateway offline / disconnected";
    $("gw-providers").innerHTML = "";
    $("gw-leases").textContent = "";
    if (relAllBtn) relAllBtn.classList.add("hidden");
    return;
  }
  const act = num(d.active_slots);
  const mx = num(d.max_slots);
  const pct = mx > 0 ? Math.round((act / mx) * 100) : 0;
  const fresh = d.fresh_configs != null ? `${num(d.fresh_configs).toLocaleString()}/${num(d.unique_configs).toLocaleString()} fresh` : "";
  const nodes = state.nodes || [];
  const anyActiveNode = nodes.some((n) => ["RUNNING", "STARTING", "ROTATING"].includes(String(n.effective_state || "").toUpperCase()));
  const orphanWarn = act > 0 && nodes.length > 0 && !anyActiveNode ? " · ⚠ All VPS IDLE (stuck lease?)" : "";
  $("gw-meta").textContent = `Slots ${act}/${mx} (${pct}%) · up ${_fmtSec(d.uptime_s)}${fresh ? " · " + fresh : ""}${orphanWarn}`;
  const provs = d.providers || [];
  $("gw-providers").innerHTML = provs.map((p) => {
    const cap = num(p.cap);
    const pa = num(p.active);
    const w = cap > 0 ? Math.min(100, (pa / cap) * 100) : 0;
    const sub = num(p.ready) > 0
      ? `fresh ${num(p.ready).toLocaleString()}/${num(p.total).toLocaleString()}`
      : (num(p.next_cd_s) > 0 ? `cd ${num(p.total).toLocaleString()} (${_fmtSec(p.next_cd_s)})` : `cd ${num(p.total).toLocaleString()}`);
    return `<div class="kpi">
      <span class="k-lbl">${esc(String(p.provider || "").toUpperCase())}</span>
      <strong>${pa}${cap > 0 ? "/" + cap : ""}</strong>
      <div class="pbar" style="width:100%;margin:2px 0"><span style="width:${w.toFixed(0)}%"></span></div>
      <span class="muted">${esc(sub)}</span>
    </div>`;
  }).join("");
  const ls = d.leases || [];
  if (relAllBtn) relAllBtn.classList.toggle("hidden", !ls.length);
  $("gw-leases").innerHTML = ls.length
    ? ls.map((x) => `• <code>${esc(x.client || x.lease_id)}</code>: <b>${num(x.active_proxies)}/${num(x.count)}</b> ok · slot ${x.slots && x.slots.length ? `${x.slots[0]}-${x.slots[x.slots.length - 1]}` : "-"} · ${num(x.rem_ttl_s)}s <button type="button" class="gw-rel-btn" data-lease-id="${esc(x.lease_id)}" style="padding:1px 6px;font-size:11px;margin-left:6px">Release</button>`).join("<br>")
    : "Leases: empty";
  document.querySelectorAll(".gw-rel-btn").forEach((b) => {
    b.onclick = () => window.releaseGwLease(b.dataset.leaseId);
  });
}

window.releaseGwLease = async (leaseId) => {
  if (!leaseId || !confirm(`Release VPN lease ${leaseId.slice(0, 8)}..?`)) return;
  try {
    const res = await api("/api/v1/vpn/gateway/release", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ lease_id: leaseId }),
    });
    $("sys-msg").textContent = `Lease ${leaseId.slice(0, 8)} released (${res.released_slots} slots).`;
    await loadGateway();
  } catch (e) { alert(e.message); }
};

$("gw-rel-all-btn").onclick = async () => {
  if (!confirm("Release ALL active VPN leases on the gateway?")) return;
  const btn = $("gw-rel-all-btn");
  btn.disabled = true;
  try {
    const res = await api("/api/v1/vpn/gateway/release", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ all: true }),
    });
    $("sys-msg").textContent = `Released ${res.released_leases.length} leases (${res.released_slots} slots).`;
    await loadGateway();
  } catch (e) { alert(e.message); }
  finally { btn.disabled = false; }
};

async function loadGateway() {
  if (!state.uiToken) return;
  try {
    state.gwData = await api("/api/v1/vpn/gateway");
    renderGateway();
  } catch (_) {}
}

function renderJobs() {
  updateOutNote();
}

if ($("dl-combo-btn")) {
  $("dl-combo-btn").onclick = () => {
    const txt = $("combo-text").value || "";
    if (!txt.trim()) return alert("Combo is empty.");
    const blob = new Blob([txt], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = state.comboFilename || "combo.txt";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
}

window.delVps = async (vid) => {
  if (!confirm(`Delete ${vid}?`)) return;
  try {
    await api(`/api/v1/vps/${encodeURIComponent(vid)}`, { method: "DELETE" });
    state.selected.delete(vid);
    await loadVps();
  } catch (e) { alert(e.message); }
};

window.bulkCmd = async (type) => {
  const vps_ids = checkedIds();
  if (!vps_ids.length) return alert("Check at least 1 VPS.");
  try {
    const res = await api("/api/v1/commands/bulk", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ vps_ids, type, payload: {} }),
    });
    $("sys-msg").textContent = `Command ${type} sent to ${res.queued.length} VPS.`;
  } catch (e) { alert(e.message); }
};

async function loadJobs() {
  try {
    const data = await api("/api/v1/jobs");
    state.jobs = data.jobs || [];
    renderJobs();
  } catch (_) {}
}

async function loadVps() {
  const data = await api("/api/v1/vps");
  state.nodes = data.nodes || [];
  state.summary = data.summary || {};
  state.latestVersion = data.latest_version || null;
  renderAll();
  await Promise.all([loadJobs(), loadCollectors(), loadGateway(), loadFileManager(true)]);
}

async function connectWs() {
  if (state.ws) state.ws.close();
  let ticket = "";
  try {
    const tokRes = await api("/api/v1/ui/ws-ticket", { method: "POST" });
    ticket = tokRes.ticket || "";
  } catch (_) {
    if (state.uiToken) setTimeout(() => { if (state.uiToken) connectWs(); }, 3000);
    return;
  }
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(`${proto}//${location.host}/ws/ui?ticket=${encodeURIComponent(ticket)}`);
  state.ws = ws;
  ws.onopen = () => { $("ws-dot").classList.add("on"); $("ws-label").textContent = "Live 2-Way"; };
  ws.onclose = () => {
    $("ws-dot").classList.remove("on");
    $("ws-label").textContent = state.uiToken ? "Reconnecting..." : "Disconnected";
    if (state.uiToken) setTimeout(() => { if (state.ws === ws && state.uiToken) connectWs(); }, 3000);
  };
  ws.onmessage = (ev) => {
    let msg;
    try { msg = JSON.parse(ev.data); } catch (_) { return; }
    if (msg.type === "snapshot") {
      state.nodes = msg.nodes || [];
      state.summary = msg.summary || {};
      if (msg.latest_version !== undefined) state.latestVersion = msg.latest_version;
      renderAll();
    }
    else if (msg.type === "hits_added") { loadJobs(); }
    else if (msg.type === "job_output_ready") {
      if (msg.job_id === "output.zip" && msg.vps_id) $("sys-msg").textContent = `Archive output/ for VPS ${msg.vps_id} synced ✓`;
      loadJobs();
      loadCollectors();
      if (state.fmTab === "outputs") loadFileManager(true);
    }
    else if (msg.type === "provision_log") { $("prov-log").textContent += msg.line + "\n"; $("prov-log").scrollTop = $("prov-log").scrollHeight; }
    else if (msg.type === "cmd_ack" && (msg.cmd_type === "PUT_FILE" || msg.cmd_type === "DELETE_FILE" || msg.cmd_type === "RENAME_FILE")) {
      if ($("fm-msg")) $("fm-msg").textContent = `${msg.vps_id}: ${msg.cmd_type} ${msg.ok ? "OK" : "FAILED"} (${msg.message || ""})`;
      if (state.fmRefreshTimer) clearTimeout(state.fmRefreshTimer);
      state.fmRefreshTimer = setTimeout(() => { state.fmRefreshTimer = null; if (state.uiToken) loadFileManager(true); }, 1500);
    }
    else if (msg.type === "cmd_ack" && msg.cmd_type === "UPDATE_CODE") {
      const m = msg.message || (msg.ok ? "OK" : "FAILED");
      if (state.updBatch.has(msg.vps_id)) {
        state.updBatch.set(msg.vps_id, { state: msg.ok ? "ok" : "err", msg: m });
        _renderUpdBatchSummary();
      } else if ($("upd-msg")) {
        $("upd-msg").textContent = `${msg.vps_id}: ${m}`;
      }
      if (msg.ok) scheduleVpsRefresh(2500);
    }
  };
}

$("auth-user").value = state.username;
$("auth-form").onsubmit = async (e) => {
  e.preventDefault();
  try {
    const username = $("auth-user").value.trim();
    const password = $("auth-pass").value;
    const res = await fetch("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    if (!res.ok) throw new Error(`${res.status}: ${await res.text()}`);
    const data = await res.json();
    state.uiToken = data.token;
    state.username = data.username || username;
    sessionStorage.setItem("muse_ui_token", state.uiToken);
    sessionStorage.setItem("muse_ui_user", state.username);
    $("auth-pass").value = "";
    $("sys-msg").textContent = "";
    setAuthUi(true);
    await loadVps();
    await connectWs();
  } catch (err) { $("sys-msg").textContent = `Login failed: ${err.message}`; }
};
$("logout-btn").onclick = async () => {
  await fetch("/api/v1/auth/logout", { method: "POST", headers: headers() }).catch(() => {});
  clearAuth("Disconnected");
};

$("chk-all").onchange = (e) => {
  state.nodes.forEach((n) => (e.target.checked ? state.selected.add(n.vps_id) : state.selected.delete(n.vps_id)));
  renderAll();
  loadCollectors();
};

function _fmtBytes(b) {
  const n = num(b);
  if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
  if (n >= 1024) return `${Math.round(n / 1024)} KB`;
  return `${n} B`;
}

$("check-input-btn").onclick = async () => {
  const btn = $("check-input-btn");
  btn.disabled = true;
  try {
    await loadVps();
    const ids = checkedIds();
    const pool = ids.length ? state.nodes.filter((n) => ids.includes(n.vps_id)) : state.nodes;
    const map = new Map();
    for (const n of pool) {
      for (const raw of ((n.telemetry && n.telemetry.local_inputs) || [])) {
        const path = typeof raw === "string" ? raw : String((raw && raw.path) || "");
        const size = typeof raw === "object" && raw ? num(raw.size) : 0;
        if (!path) continue;
        if (!map.has(path)) map.set(path, { path, size, vps: [n.vps_id] });
        else map.get(path).vps.push(n.vps_id);
      }
    }
    const list = [...map.values()].sort((a, b) => a.path.localeCompare(b.path));
    state.localInputFiles = list;
    state.localPreviewMode = true;
    state.batchPerVps = null;
    state.comboFilename = "";
    $("combo-file").value = "";
    $("combo-fname").textContent = list.length ? `${list.length} files in input/` : "";
    if ($("dl-combo-btn")) $("dl-combo-btn").classList.add("hidden");
    $("input-num").value = "";
    if (!list.length) {
      $("combo-text").value = "No .txt files in VPS input/ folder yet (or run Git Pull on the target VPS first).";
    } else {
      const hdrTxt = ids.length ? ids.join(", ") : "all VPS";
      $("combo-text").value = `=== input/ List (${hdrTxt}) ===\n` +
        list.map((it, i) => `${i + 1}. ${it.path}${it.size ? ` (${_fmtBytes(it.size)})` : ""} [${it.vps.join(",")}]`).join("\n");
      $("input-num").focus();
    }
  } catch (e) { alert(e.message); }
  finally { btn.disabled = false; }
};
$("input-num").oninput = () => {
  const n = parseInt($("input-num").value, 10);
  if (n >= 1 && state.localInputFiles[n - 1]) {
    $("combo-fname").textContent = `Selected #${n}: ${state.localInputFiles[n - 1].path}`;
  }
};
function _pairBatchFiles(filesList, targets, allNodes = state.nodes) {
  const norm = (s) => String(s || "").toLowerCase().replace(/[^a-z0-9]/g, "");
  const escRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const nodeKeys = [];
  for (const n of (allNodes || [])) {
    const vid = String(n.vps_id || "").trim();
    const lbl = String(n.name || "").trim();
    for (const rawK of [vid, lbl]) {
      const rl = rawK.toLowerCase();
      const nk = norm(rawK);
      if (rl) nodeKeys.push({ vid, label: lbl, raw: rl, normK: nk, len: Math.max(rl.length, nk.length) });
    }
  }
  for (const vid of targets) {
    if (!nodeKeys.some((x) => x.vid === vid)) {
      const rl = String(vid).toLowerCase();
      nodeKeys.push({ vid, label: vid, raw: rl, normK: norm(vid), len: rl.length });
    }
  }
  nodeKeys.sort((a, b) => b.len - a.len);

  const matchFileToVid = (fname) => {
    const stem = String(fname || "").replace(/\.[^.]+$/, "").trim().toLowerCase();
    const mDate = stem.match(/^\d{1,8}(?:[-_]\d{1,4})*[-_\s]+(.+)$/);
    const afterDate = mDate ? mDate[1] : stem;
    const afterDateNorm = norm(afterDate);
    const stemNorm = norm(stem);
    const tokens = stem.split(/[_\s.]+/).filter(Boolean);
    const afterTokens = afterDate.split(/[_\s.]+/).filter(Boolean);
    for (const k of nodeKeys) {
      if (afterDateNorm === k.normK || stemNorm === k.normK) return { vid: k.vid, via: k.raw };
    }
    for (const k of nodeKeys) {
      if (tokens.includes(k.raw) || afterTokens.includes(k.raw)) return { vid: k.vid, via: k.raw };
    }
    for (const k of nodeKeys) {
      const reRaw = new RegExp(`(^|[^a-z0-9])${escRe(k.raw)}([^a-z0-9]|$)`);
      if (reRaw.test(afterDate) || reRaw.test(stem)) return { vid: k.vid, via: k.raw };
      if (k.normK && k.normK !== k.raw) {
        const reNorm = new RegExp(`(^|[^a-z0-9])${escRe(k.normK)}([^a-z0-9]|$)`);
        if (reNorm.test(afterDate) || reNorm.test(stem)) return { vid: k.vid, via: k.raw };
      }
    }
    return null;
  };

  const combos = {};
  const names = {};
  const viaMap = {};
  const unmatched = [];
  const targetSet = new Set(targets);
  for (const f of filesList) {
    const hit = matchFileToVid(f.name);
    if (!hit) {
      unmatched.push(f);
      continue;
    }
    if (!targetSet.has(hit.vid)) {
      return { error: `File "${f.name}" matches "${hit.vid}" (${hit.via}), which is not checked.` };
    }
    if (combos[hit.vid]) {
      return { error: `Two files ("${names[hit.vid]}" and "${f.name}") both match "${hit.vid}".` };
    }
    combos[hit.vid] = f.text;
    names[hit.vid] = f.name;
    viaMap[hit.vid] = hit.via;
  }
  for (const u of unmatched) {
    const freeVid = targets.find((vid) => !combos[vid]);
    if (!freeVid) break;
    combos[freeVid] = u.text;
    names[freeVid] = u.name;
    viaMap[freeVid] = "order";
  }
  return { combos, names, viaMap, error: "" };
}

$("combo-file").onchange = async (e) => {
  const files = Array.from(e.target.files || []);
  if (!files.length) return;
  if (files.length === 1) {
    state.localPreviewMode = false;
    state.batchPerVps = null;
    $("input-num").value = "";
    const f = files[0];
    state.comboFilename = f.name || "";
    $("combo-fname").textContent = `Loading ${state.comboFilename}...`;
    $("dispatch-btn").disabled = true;
    try {
      $("combo-text").value = await f.text();
      $("combo-fname").textContent = `${state.comboFilename} (1 file -> 1 VPS)`;
      if ($("dl-combo-btn")) $("dl-combo-btn").classList.add("hidden");
    } finally {
      $("dispatch-btn").disabled = false;
    }
    return;
  }
  let targets = checkedIds();
  if (targets.length === 0 && (state.nodes || []).length >= files.length) {
    const allIds = state.nodes.map((n) => n.vps_id);
    const dummy = files.map((f) => ({ name: f.name, text: "" }));
    const probe = _pairBatchFiles(dummy, allIds, state.nodes);
    const matchedVids = Object.keys(probe.combos).filter((v) => probe.viaMap[v] !== "order");
    if (!probe.error && matchedVids.length === files.length) {
      matchedVids.forEach((v) => state.selected.add(v));
      renderAll();
      targets = checkedIds();
    }
  }
  if (targets.length !== files.length) {
    e.target.value = "";
    return alert(`Multi-file mode requires 1 file per 1 VPS (no splitting).\nSelected ${files.length} files, checked VPS: ${targets.length}. Check exactly ${files.length} VPS first.`);
  }
  $("dispatch-btn").disabled = true;
  $("combo-fname").textContent = `Loading ${files.length} batch files...`;
  try {
    const texts = await Promise.all(files.map((f) => f.text()));
    const filesList = files.map((f, idx) => ({ name: f.name, text: texts[idx] }));
    const paired = _pairBatchFiles(filesList, targets);
    if (paired.error) {
      e.target.value = "";
      $("combo-fname").textContent = "";
      return alert(paired.error);
    }
    state.localPreviewMode = false;
    $("input-num").value = "";
    const { combos, names, viaMap } = paired;
    state.batchPerVps = { files: filesList, combos, names };
    state.comboFilename = `batch_${files.length}_files`;
    if ($("dl-combo-btn")) $("dl-combo-btn").classList.add("hidden");
    const preview = targets.map((vid, i) => {
      const lc = (combos[vid] || "").split(/\r?\n/).filter((x) => x.trim()).length;
      return `${i + 1}. ${vid} <- ${names[vid]} (${lc} lines) [${viaMap[vid]}]`;
    });
    $("combo-text").value = `Multi-file batch ready (${preview.length} files -> ${preview.length} VPS):\n` + preview.join("\n");
    $("combo-fname").textContent = `${preview.length} files -> ${preview.length} VPS ✓`;
  } finally {
    $("dispatch-btn").disabled = false;
  }
};
$("combo-text").oninput = () => {
  state.localPreviewMode = false;
  state.batchPerVps = null;
  $("input-num").value = "";
  state.comboFilename = "";
  $("combo-fname").textContent = "";
  if ($("dl-combo-btn")) $("dl-combo-btn").classList.toggle("hidden", !$("combo-text").value.trim());
};

$("dispatch-btn").onclick = async () => {
  const btn = $("dispatch-btn");
  if (btn.disabled) return;
  btn.disabled = true;
  try {
    const vps_ids = checkedIds();
    if (!vps_ids.length) return alert("Check at least 1 VPS.");
    const { workers, tabsVal, browsersVal, two_tab, args: runArgs } = _readRunOpts();
    const pickNum = parseInt($("input-num").value, 10);
    let body;
    if ($("input-num").value.trim() !== "") {
      if (!Number.isFinite(pickNum) || pickNum < 1 || pickNum > state.localInputFiles.length) {
        return alert("Invalid list number. Click 'Check input/' and enter a matching number.");
      }
      body = {
        vps_ids,
        mode: "local",
        split_strategy: "weighted",
        local_combo_path: state.localInputFiles[pickNum - 1].path,
        workers,
        two_tab,
        filename: state.comboFilename,
        args: runArgs,
      };
    } else if (state.batchPerVps) {
      const filesList = state.batchPerVps.files || [];
      if (vps_ids.length !== filesList.length) {
        return alert(`Multi-file mode requires checked VPS count to match file count (${filesList.length} files, ${vps_ids.length} VPS checked). Splitting is disabled.`);
      }
      const paired = _pairBatchFiles(filesList, vps_ids);
      if (paired.error) return alert(paired.error);
      body = {
        vps_ids,
        mode: "per_vps",
        per_vps_combos: paired.combos,
        per_vps_filenames: paired.names,
        workers,
        two_tab,
        filename: state.comboFilename,
        args: runArgs,
      };
    } else if (state.localPreviewMode) {
      return alert("Enter a list number from the 'Check input/' field (or paste/upload a combo first).");
    } else {
      if (vps_ids.length !== 1) {
        return alert("1-file mode only supports 1 VPS (no splitting). Check exactly 1 VPS, or upload multiple files for multi-VPS.");
      }
      const singleVid = vps_ids[0];
      body = {
        vps_ids: [singleVid],
        mode: "per_vps",
        per_vps_combos: { [singleVid]: $("combo-text").value },
        per_vps_filenames: state.comboFilename ? { [singleVid]: state.comboFilename } : {},
        workers,
        two_tab,
        filename: state.comboFilename,
        args: runArgs,
      };
    }
    const res = await api("/api/v1/jobs/dispatch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    $("sys-msg").textContent = `Job ${res.job_id} started on ${res.queued.length} VPS (${workers}w, tabs=${tabsVal}, browsers=${browsersVal === "0" ? "auto" : browsersVal}).`;
    $("combo-text").value = "";
    $("combo-file").value = "";
    $("combo-fname").textContent = "";
    $("input-num").value = "";
    state.comboFilename = "";
    state.localPreviewMode = false;
    state.batchPerVps = null;
    if ($("dl-combo-btn")) $("dl-combo-btn").classList.add("hidden");
    await Promise.all([loadJobs(), loadCollectors()]);
  } catch (e) { alert(e.message); }
  finally { btn.disabled = false; }
};

let provPollTimer = null;
function stopProvPoll() {
  if (provPollTimer) { clearInterval(provPollTimer); provPollTimer = null; }
}
function startProvPoll(vid) {
  stopProvPoll();
  const poll = async () => {
    try {
      const st = await api(`/api/v1/vps/provision/${encodeURIComponent(vid)}/logs`);
      if (st.lines && st.lines.length) {
        $("prov-log").textContent = `Auto-setup client ${vid}...\n` + st.lines.join("\n") + "\n";
        $("prov-log").scrollTop = $("prov-log").scrollHeight;
      }
      if (st.status === "ok" || st.status === "error" || st.status === "idle") {
        stopProvPoll();
        $("prov-btn").disabled = false;
        if (st.status === "ok") await loadVps();
      }
    } catch (_) {}
  };
  provPollTimer = setInterval(poll, 1500);
  setTimeout(poll, 350);
}

function setReplaceMode(vid) {
  state.replaceTarget = vid || "";
  const bar = $("replace-bar");
  const pidEl = $("prov-id");
  const modeEl = $("prov-mode");
  if (state.replaceTarget) {
    const node = (state.nodes || []).find((n) => n.vps_id === state.replaceTarget);
    pidEl.value = state.replaceTarget;
    pidEl.readOnly = true;
    $("prov-name").value = (node && node.name) || "";
    modeEl.value = "ssh";
    modeEl.disabled = true;
    $("ssh-fields").classList.remove("hidden");
    if ($("replace-label")) $("replace-label").textContent = `Replace ${state.replaceTarget}: restores saved state, output/, & last job to new VPS`;
    if (bar) bar.classList.remove("hidden");
    $("prov-btn").textContent = `Replace VPS (${state.replaceTarget})`;
    $("prov-host").scrollIntoView({ behavior: "smooth", block: "center" });
    $("prov-host").focus();
  } else {
    pidEl.readOnly = false;
    modeEl.disabled = false;
    if (bar) bar.classList.add("hidden");
    $("prov-btn").textContent = "Setup Client VPS";
  }
}
window.startReplaceVps = (vid) => setReplaceMode(vid);
if ($("replace-cancel-btn")) $("replace-cancel-btn").onclick = () => { $("prov-id").value = ""; $("prov-name").value = ""; setReplaceMode(""); };

$("prov-mode").onchange = (e) => {
  $("ssh-fields").classList.toggle("hidden", e.target.value !== "ssh");
  if ($("prov-copy-btn")) $("prov-copy-btn").classList.add("hidden");
};
if ($("prov-copy-btn")) $("prov-copy-btn").onclick = async () => {
  const txt = ($("prov-log").textContent || "").trim();
  if (!txt) return;
  try { await navigator.clipboard.writeText(txt); $("prov-copy-btn").textContent = "Copied ✓"; }
  catch (_) {
    const r = document.createRange(); r.selectNodeContents($("prov-log"));
    const s = window.getSelection(); s.removeAllRanges(); s.addRange(r);
    document.execCommand("copy"); $("prov-copy-btn").textContent = "Copied ✓";
  }
  setTimeout(() => { if ($("prov-copy-btn")) $("prov-copy-btn").textContent = "Copy Command"; }, 1800);
};
$("prov-btn").onclick = async () => {
  const repVid = state.replaceTarget || "";
  const vid = repVid || $("prov-id").value.trim();
  const mode = repVid ? "ssh" : $("prov-mode").value;
  const host = $("prov-host").value.trim();
  if (!vid) { $("prov-log").textContent = "ERROR: VPS ID is required (e.g. vps-4)."; return; }
  if (mode === "ssh" && !host) { $("prov-log").textContent = "ERROR: VPS IP / Host is required."; return; }
  const btn = $("prov-btn");
  btn.disabled = true;
  if ($("prov-copy-btn")) $("prov-copy-btn").classList.add("hidden");
  stopProvPoll();
  $("prov-log").textContent = mode === "ssh" ? `${repVid ? "Replacing" : "Auto-setup client"} ${vid} running...\n` : "";
  try {
    const url = repVid ? `/api/v1/vps/${encodeURIComponent(repVid)}/replace` : "/api/v1/vps/provision";
    const payload = repVid ? {
      name: $("prov-name").value.trim(),
      host,
      port: Number($("prov-port").value || 22),
      username: $("prov-user").value.trim() || "root",
      password: $("prov-pass").value,
      private_key: $("prov-key").value,
      auto_resume: $("prov-auto-resume") ? $("prov-auto-resume").checked : true,
    } : {
      vps_id: vid,
      name: $("prov-name").value.trim(),
      mode,
      host,
      port: Number($("prov-port").value || 22),
      username: $("prov-user").value.trim() || "root",
      password: $("prov-pass").value,
      private_key: $("prov-key").value,
    };
    const res = await api(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (res.bootstrap_script) {
      $("prov-log").textContent = res.bootstrap_script;
      if ($("prov-copy-btn")) $("prov-copy-btn").classList.remove("hidden");
      btn.disabled = false;
    } else {
      startProvPoll(res.vps_id || vid);
    }
    if (repVid) setReplaceMode("");
    $("prov-id").value = "";
    $("prov-name").value = "";
    $("prov-host").value = "";
    $("prov-pass").value = "";
    $("prov-key").value = "";
  } catch (e) {
    $("prov-log").textContent = `ERROR: ${e.message}`;
    btn.disabled = false;
  }
};

$("sync-out-btn").onclick = async () => {
  const btn = $("sync-out-btn");
  btn.disabled = true;
  try {
    const ids = checkedIds();
    const target = ids.length ? ids : state.nodes.map((n) => n.vps_id);
    if (!target.length) return alert("No VPS registered yet.");
    const res = await api("/api/v1/commands/bulk", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ vps_ids: target, type: "COLLECT_OUTPUTS", payload: {} }),
    });
    $("sys-msg").textContent = `Sync output/ requested for ${res.queued.length} VPS...`;
  } catch (e) { alert(e.message); }
  finally { btn.disabled = false; }
};

$("download-zip-btn").onclick = async () => {
  const btn = $("download-zip-btn");
  btn.disabled = true;
  try {
    await _downloadBlob(
      "/api/v1/results/output.zip",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ vps_ids: checkedIds() }) },
      "output.zip"
    );
  } catch (e) { alert(e.message); }
  finally { btn.disabled = false; }
};

$("send-tg-btn").onclick = async () => {
  const btn = $("send-tg-btn");
  btn.disabled = true;
  try {
    const res = await api("/api/v1/results/output-zip/telegram", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ vps_ids: checkedIds() }),
    });
    if (!res.ok) throw new Error("Telegram API failed");
    $("sys-msg").textContent = `output.zip (${res.counts.folders} folders) sent to Telegram ✓`;
  } catch (e) { alert(e.message); }
  finally { btn.disabled = false; }
};

async function runFileManagerRecheck(url, payload, label) {
  const res = await api(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...payload, run_now: false }),
  });
  await loadFileManager(true);
  const targets = checkedIds().length
    ? checkedIds()
    : state.nodes.filter((n) => n.effective_state !== "OFFLINE").map((n) => n.vps_id);
  $("sys-msg").textContent = `${label}: ${res.count} unique combos saved -> ${res.filename}`;
  if (!targets.length) return;
  if (confirm(`Extracted ${res.count} unique combos (saved to Server Library: ${res.filename}).\n\nRun recheck NOW on ${targets.length} VPS (${targets.join(", ")})?`)) {
    const opts = _readRunOpts();
    const jobRes = await api("/api/v1/files/server/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        filename: res.filename,
        vps_ids: targets,
        workers: opts.workers,
        two_tab: opts.two_tab,
        args: opts.args,
      }),
    });
    $("sys-msg").textContent = `Recheck job ${jobRes.job_id} started on ${jobRes.queued.length} VPS (${res.count} combos ✓).`;
    await Promise.all([loadJobs(), loadCollectors()]);
  }
}

$("recheck-valid-btn").onclick = async () => {
  const btn = $("recheck-valid-btn");
  btn.disabled = true;
  try {
    await runFileManagerRecheck("/api/v1/results/recheck-valid", { vps_ids: checkedIds() }, "Recheck All Valid");
  } catch (e) { alert(e.message); }
  finally { btn.disabled = false; }
};

$("reset-all-btn").onclick = async () => {
  const ids = checkedIds();
  const scopeTxt = ids.length ? `${ids.length} checked VPS (${ids.join(", ")})` : "ALL VPS & Server";
  if (!confirm(`RESET BATCH (${scopeTxt})?\n\nThis will STOP running jobs and delete ALL output/, progress (invalid/2FA/err), job cache, and hits database to start fresh from zero!`)) return;
  const btn = $("reset-all-btn");
  btn.disabled = true;
  try {
    const res = await api("/api/v1/results/clear", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ vps_ids: ids, clear_server: true, stop_running: true, mode: "all" }),
    });
    $("sys-msg").textContent = `Reset Batch OK ✓ Client: ${res.queued.length} VPS | Server zip: ${res.server.vps_zips}, jobs: ${res.server.job_dirs}`;
    loadCollectors();
  } catch (e) { alert(e.message); }
  finally { btn.disabled = false; }
};

$("backup-btn").onclick = async () => {
  try {
    const res = await fetch("/api/v1/system/backup", { headers: headers() });
    if (res.status === 401) clearAuth("Session expired");
    if (!res.ok) throw new Error(`${res.status}: ${await res.text()}`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "induk-backup.tar.gz";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (e) { alert(e.message); }
};

$("restore-btn").onclick = async () => {
  try {
    const f = $("restore-file").files[0];
    if (!f) return alert("Select a backup .tar.gz file first.");
    const fd = new FormData();
    fd.append("bundle", f);
    const res = await api("/api/v1/system/restore", { method: "POST", body: fd });
    $("sys-msg").textContent = `Restore succeeded (${res.restored_nodes} VPS).`;
    await loadVps();
  } catch (e) { alert(e.message); }
};

$("update-outdated-btn").onclick = () => {
  const latestCommit = (state.latestVersion && state.latestVersion.commit) || "";
  const ids = state.nodes
    .filter((n) => n.effective_state !== "OFFLINE" && _nodeVerStatus(n, latestCommit).code === "OUTDATED")
    .map((n) => n.vps_id);
  triggerAgentUpdate(ids);
};
$("update-all-btn").onclick = () => {
  const ids = state.nodes.filter((n) => n.effective_state !== "OFFLINE").map((n) => n.vps_id);
  triggerAgentUpdate(ids);
};

// --- Web File Manager ---
function renderFmVpsOptions() {
  const sel = $("fm-vps-select");
  if (!sel) return;
  const prev = sel.value;
  const opts = ['<option value="">All VPS</option>'].concat(
    state.nodes.map((n) => `<option value="${esc(n.vps_id)}">${esc(n.vps_id)} (${esc(n.effective_state || "-")})</option>`)
  );
  sel.innerHTML = opts.join("");
  if ([...sel.options].some((o) => o.value === prev)) sel.value = prev;
}

function renderFmServer() {
  const tb = $("fm-srv-tbody");
  if (!tb) return;
  const files = state.fmServerFiles || [];
  if (!files.length) {
    tb.innerHTML = '<tr><td colspan="5" class="muted">No files in Server Library yet. Upload a .txt file or run Recheck All Valid.</td></tr>';
    return;
  }
  tb.innerHTML = files.map((f) => `
    <tr>
      <td><strong>${esc(f.name)}</strong></td>
      <td>${esc(_fmtBytes(f.size))}</td>
      <td>${esc(f.lines)}</td>
      <td class="muted">${esc(_fmtTs(f.mtime))}</td>
      <td class="bulk-bar">
        <button type="button" class="btn-sm" data-fm-act="srv-view" data-fn="${esc(f.name)}">View/Edit</button>
        <button type="button" class="btn-sm" data-fm-act="srv-dl" data-fn="${esc(f.name)}">DL</button>
        <button type="button" class="btn-sm" data-fm-act="srv-push" data-fn="${esc(f.name)}">Push->VPS</button>
        <button type="button" class="btn-sm primary" data-fm-act="srv-run" data-fn="${esc(f.name)}">Run</button>
        <button type="button" class="btn-sm" data-fm-act="srv-ren" data-fn="${esc(f.name)}">Rename</button>
        <button type="button" class="btn-sm danger" data-fm-act="srv-del" data-fn="${esc(f.name)}">Del</button>
      </td>
    </tr>
  `).join("");
}

function renderFmVps() {
  const tb = $("fm-vps-tbody");
  if (!tb) return;
  const filterVid = ($("fm-vps-select") && $("fm-vps-select").value) || "";
  const nodes = filterVid ? state.nodes.filter((n) => n.vps_id === filterVid) : state.nodes;
  const rows = [];
  for (const n of nodes) {
    const inputs = (n.telemetry && n.telemetry.local_inputs) || [];
    for (const f of inputs) {
      const p = String(f.path || "");
      const bn = p.startsWith("input/") ? p.slice(6) : p;
      rows.push(`
        <tr>
          <td><strong>${esc(n.vps_id)}</strong> <span class="badge ${esc(n.effective_state)}">${esc(n.effective_state || "-")}</span></td>
          <td>${esc(bn)}</td>
          <td>${esc(_fmtBytes(f.size))}</td>
          <td class="muted">${esc(_fmtTs(f.mtime))}</td>
          <td class="bulk-bar">
            <button type="button" class="btn-sm" data-fm-act="vps-view" data-vid="${esc(n.vps_id)}" data-path="${esc(p)}" data-fn="${esc(bn)}">View/Edit</button>
            <button type="button" class="btn-sm" data-fm-act="vps-dl" data-vid="${esc(n.vps_id)}" data-path="${esc(p)}" data-fn="${esc(bn)}">DL</button>
            <button type="button" class="btn-sm primary" data-fm-act="vps-run" data-vid="${esc(n.vps_id)}" data-path="${esc(p)}" data-fn="${esc(bn)}">Run</button>
            <button type="button" class="btn-sm" data-fm-act="vps-ren" data-vid="${esc(n.vps_id)}" data-path="${esc(p)}" data-fn="${esc(bn)}">Rename</button>
            <button type="button" class="btn-sm danger" data-fm-act="vps-del" data-vid="${esc(n.vps_id)}" data-path="${esc(p)}" data-fn="${esc(bn)}">Del</button>
          </td>
        </tr>
      `);
    }
  }
  tb.innerHTML = rows.length
    ? rows.join("")
    : '<tr><td colspan="5" class="muted">No files reported in VPS input/. Upload or push from Server Library.</td></tr>';
}

function renderFmOutputs() {
  const tb = $("fm-out-tbody");
  if (!tb) return;
  const folders = state.fmOutputFolders || [];
  if (!folders.length) {
    tb.innerHTML = '<tr><td colspan="5" class="muted">No synced output folders found yet. Click Sync VPS Output first.</td></tr>';
    return;
  }
  const recheckable = new Set(["hit_valid.txt", "full_info_upas_valid.txt", "hit_2fa.txt", "err.txt", "invalid.txt"]);
  tb.innerHTML = folders.map((fd) => {
    const filePills = (fd.files || []).map((f) => `
      <div class="fm-file-pill">
        <span>${esc(f.name)}</span>
        <span class="muted">(${esc(f.count)}, ${esc(_fmtBytes(f.bytes))})</span>
        <button type="button" class="btn-sm" data-fm-act="out-view" data-fd="${esc(fd.folder)}" data-fn="${esc(f.name)}">View</button>
        <button type="button" class="btn-sm" data-fm-act="out-dl" data-fd="${esc(fd.folder)}" data-fn="${esc(f.name)}">DL</button>
        ${recheckable.has(f.name) || f.name.startsWith("full_info_by_collector/") ? `<button type="button" class="btn-sm primary" data-fm-act="out-recheck" data-fd="${esc(fd.folder)}" data-fn="${esc(f.name)}">Recheck</button>` : ""}
        <button type="button" class="btn-sm danger" data-fm-act="out-del-file" data-fd="${esc(fd.folder)}" data-fn="${esc(f.name)}">Del</button>
      </div>
    `).join("");
    return `
      <tr>
        <td><strong>${esc(fd.folder)}</strong></td>
        <td class="ok">${esc(fd.valid)} / ${esc(fd.full_info)}</td>
        <td class="muted">${esc(fd.otp)} / ${esc(fd.invalid)} / ${esc(fd.err)}</td>
        <td class="fm-files-cell">${filePills || '<span class="muted">-</span>'}</td>
        <td class="bulk-bar">
          <button type="button" class="btn-sm" data-fm-act="out-zip" data-fd="${esc(fd.folder)}">ZIP</button>
          <button type="button" class="btn-sm danger" data-fm-act="out-del-folder" data-fd="${esc(fd.folder)}">Delete Folder</button>
        </td>
      </tr>
    `;
  }).join("");
}

function fmOpenViewer(cfg) {
  state.fmViewer = cfg;
  const v = $("fm-viewer");
  if (!v) return;
  v.classList.remove("hidden");
  $("fm-view-title").textContent = cfg.title || "File Viewer";
  $("fm-view-meta").textContent = cfg.meta || "";
  $("fm-view-fname").classList.toggle("hidden", !cfg.isNew);
  $("fm-view-fname").value = cfg.isNew ? (cfg.filename || "") : "";
  $("fm-view-dl").classList.toggle("hidden", Boolean(cfg.isNew));
  $("fm-view-save").classList.toggle("hidden", !cfg.editable);
  const ta = $("fm-view-text");
  ta.value = cfg.content || "";
  ta.readOnly = !cfg.editable;
}

function fmCloseViewer() {
  state.fmViewer = null;
  if ($("fm-viewer")) $("fm-viewer").classList.add("hidden");
}

async function loadFileManager(silent = false) {
  if (!$("file-mgr-card") || !state.uiToken) return;
  try {
    renderFmVpsOptions();
    if (state.fmTab === "server") {
      const res = await api("/api/v1/files/server");
      state.fmServerFiles = res.files || [];
      renderFmServer();
    } else if (state.fmTab === "vps") {
      renderFmVps();
    } else if (state.fmTab === "outputs") {
      const res = await api("/api/v1/files/outputs");
      state.fmOutputFolders = res.folders || [];
      renderFmOutputs();
    }
  } catch (e) {
    if (!silent) alert(e.message);
  }
}

document.querySelectorAll("[data-fm-tab]").forEach((btn) => {
  btn.onclick = () => {
    state.fmTab = btn.dataset.fmTab;
    document.querySelectorAll("[data-fm-tab]").forEach((b) => b.classList.toggle("active", b === btn));
    $("fm-panel-server").classList.toggle("hidden", state.fmTab !== "server");
    $("fm-panel-vps").classList.toggle("hidden", state.fmTab !== "vps");
    $("fm-panel-outputs").classList.toggle("hidden", state.fmTab !== "outputs");
    loadFileManager(false);
  };
});

if ($("fm-refresh-btn")) $("fm-refresh-btn").onclick = () => loadFileManager(false);
if ($("fm-vps-select")) $("fm-vps-select").onchange = () => renderFmVps();

if ($("fm-srv-upload-btn")) $("fm-srv-upload-btn").onclick = async () => {
  const f = $("fm-srv-upload").files[0];
  if (!f) return alert("Select a .txt file first.");
  const btn = $("fm-srv-upload-btn");
  btn.disabled = true;
  try {
    const fd = new FormData();
    fd.append("file", f);
    const res = await api("/api/v1/files/server/upload", { method: "POST", body: fd });
    $("fm-srv-upload").value = "";
    $("fm-msg").textContent = `Uploaded ${res.filename} (${res.lines} lines, ${_fmtBytes(res.size)})`;
    await loadFileManager(true);
  } catch (e) { alert(e.message); }
  finally { btn.disabled = false; }
};

if ($("fm-srv-new-btn")) $("fm-srv-new-btn").onclick = () => {
  fmOpenViewer({
    kind: "server",
    isNew: true,
    editable: true,
    filename: "custom_combo.txt",
    title: "New Server Library File (.txt)",
    meta: "Paste user:pass lines and click Save.",
    content: "",
  });
};

if ($("fm-vps-upload-btn")) $("fm-vps-upload-btn").onclick = async () => {
  const f = $("fm-vps-upload").files[0];
  if (!f) return alert("Select a .txt file first.");
  const selVid = $("fm-vps-select").value;
  const targets = selVid ? [selVid] : checkedIds();
  if (!targets.length) return alert("Select a target VPS in the dropdown or check VPS boxes in the table.");
  const btn = $("fm-vps-upload-btn");
  btn.disabled = true;
  try {
    const fd = new FormData();
    fd.append("file", f);
    fd.append("vps_ids", targets.join(","));
    fd.append("save_to_server", $("fm-vps-also-srv").checked ? "true" : "false");
    const res = await api("/api/v1/files/vps/input/upload", { method: "POST", body: fd });
    $("fm-vps-upload").value = "";
    $("fm-msg").textContent = `Queued upload ${res.filename} to ${res.queued.length} VPS...`;
    setTimeout(() => { if (state.uiToken) loadFileManager(true); }, 1500);
  } catch (e) { alert(e.message); }
  finally { btn.disabled = false; }
};

if ($("fm-view-close")) $("fm-view-close").onclick = fmCloseViewer;
if ($("fm-view-dl")) $("fm-view-dl").onclick = async () => {
  const v = state.fmViewer;
  if (!v) return;
  try {
    if (v.kind === "server") await _downloadBlob(`/api/v1/files/server/${encodeURIComponent(v.filename)}/download`, {}, v.filename);
    else if (v.kind === "vps") await _downloadBlob(`/api/v1/files/vps/file?vps_id=${encodeURIComponent(v.vpsId)}&scope=input&path=${encodeURIComponent(v.path)}&download=true`, {}, v.filename);
    else if (v.kind === "output") await _downloadBlob(`/api/v1/files/outputs/file?folder=${encodeURIComponent(v.folder)}&filename=${encodeURIComponent(v.filename)}&download=true`, {}, `${v.folder}_${v.filename}`);
  } catch (e) { alert(e.message); }
};

if ($("fm-view-save")) $("fm-view-save").onclick = async () => {
  const v = state.fmViewer;
  if (!v || !v.editable) return;
  const btn = $("fm-view-save");
  btn.disabled = true;
  try {
    const content = $("fm-view-text").value;
    if (v.kind === "server") {
      const fn = v.isNew ? $("fm-view-fname").value.trim() : v.filename;
      if (!fn) return alert("Enter filename (e.g. combo.txt).");
      const res = await api("/api/v1/files/server/save", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filename: fn, content, overwrite: true }),
      });
      $("fm-msg").textContent = `Saved ${res.filename} (${res.lines} lines)`;
      v.filename = res.filename;
      v.isNew = false;
      fmOpenViewer({ ...v, title: `Server: ${res.filename}`, meta: `${_fmtBytes(res.size)} · Editable` });
      await loadFileManager(true);
    } else if (v.kind === "vps") {
      await api(`/api/v1/files/vps/input/save?vps_id=${encodeURIComponent(v.vpsId)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filename: v.filename, content, overwrite: true }),
      });
      $("fm-msg").textContent = `Queued save ${v.filename} -> ${v.vpsId} input/...`;
      setTimeout(() => { if (state.uiToken) loadFileManager(true); }, 1500);
    }
  } catch (e) { alert(e.message); }
  finally { btn.disabled = false; }
};

if ($("file-mgr-card")) $("file-mgr-card").addEventListener("click", async (ev) => {
  const btn = ev.target.closest("[data-fm-act]");
  if (!btn) return;
  const act = btn.dataset.fmAct;
  const fn = btn.dataset.fn || "";
  const vid = btn.dataset.vid || "";
  const path = btn.dataset.path || "";
  const fd = btn.dataset.fd || "";
  try {
    if (act === "srv-view") {
      const res = await api(`/api/v1/files/server/${encodeURIComponent(fn)}/content`);
      fmOpenViewer({
        kind: "server",
        isNew: false,
        editable: res.editable,
        filename: res.filename,
        title: `Server: ${res.filename}`,
        meta: `${_fmtBytes(res.size)}${res.truncated ? " · Truncated preview only (Download for full edit)" : " · Editable"}`,
        content: res.content,
      });
    } else if (act === "srv-dl") {
      await _downloadBlob(`/api/v1/files/server/${encodeURIComponent(fn)}/download`, {}, fn);
    } else if (act === "srv-push") {
      const targets = checkedIds();
      if (!targets.length) return alert("Check target VPS boxes in the table above first.");
      const res = await api("/api/v1/files/server/push", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filename: fn, vps_ids: targets, overwrite: true }),
      });
      $("fm-msg").textContent = `Pushed ${res.filename} -> ${res.queued.length} VPS input/`;
    } else if (act === "srv-run") {
      const targets = checkedIds();
      if (!targets.length) return alert("Check target VPS boxes in the table above first.");
      const opts = _readRunOpts();
      const res = await api("/api/v1/files/server/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filename: fn, vps_ids: targets, workers: opts.workers, two_tab: opts.two_tab, args: opts.args }),
      });
      $("fm-msg").textContent = `Dispatched ${fn} -> job ${res.job_id} (${res.queued.length} VPS)`;
      await Promise.all([loadJobs(), loadCollectors()]);
    } else if (act === "srv-ren") {
      const nn = prompt(`Rename ${fn} to:`, fn);
      if (!nn || nn.trim() === fn) return;
      await api("/api/v1/files/server/rename", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ old_name: fn, new_name: nn.trim() }),
      });
      await loadFileManager(true);
    } else if (act === "srv-del") {
      if (!confirm(`Delete Server Library file ${fn}?`)) return;
      await api(`/api/v1/files/server/${encodeURIComponent(fn)}`, { method: "DELETE" });
      await loadFileManager(true);
    } else if (act === "vps-view") {
      $("fm-msg").textContent = `Fetching ${fn} from ${vid}...`;
      const res = await api(`/api/v1/files/vps/file?vps_id=${encodeURIComponent(vid)}&scope=input&path=${encodeURIComponent(path)}`);
      fmOpenViewer({
        kind: "vps",
        isNew: false,
        editable: res.editable,
        vpsId: vid,
        path: res.path,
        filename: res.filename,
        title: `${vid} input/: ${res.filename}`,
        meta: `${_fmtBytes(res.size)}${res.truncated ? " · Truncated preview only" : " · Editable"}`,
        content: res.content,
      });
      $("fm-msg").textContent = "";
    } else if (act === "vps-dl") {
      await _downloadBlob(`/api/v1/files/vps/file?vps_id=${encodeURIComponent(vid)}&scope=input&path=${encodeURIComponent(path)}&download=true`, {}, fn);
    } else if (act === "vps-run") {
      const opts = _readRunOpts();
      const res = await api("/api/v1/jobs/dispatch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ vps_ids: [vid], mode: "local", local_combo_path: path, filename: fn, workers: opts.workers, two_tab: opts.two_tab, args: opts.args }),
      });
      $("fm-msg").textContent = `Started ${vid}:${path} -> job ${res.job_id}`;
      await Promise.all([loadJobs(), loadCollectors()]);
    } else if (act === "vps-ren") {
      const nn = prompt(`Rename ${vid} input/${fn} to:`, fn);
      if (!nn || nn.trim() === fn) return;
      await api("/api/v1/files/vps/rename", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ vps_id: vid, src: path, dst: nn.trim() }),
      });
      $("fm-msg").textContent = `Queued rename ${fn} -> ${nn.trim()} on ${vid}`;
    } else if (act === "vps-del") {
      if (!confirm(`Delete ${vid} ${path}?`)) return;
      await api(`/api/v1/files/vps?vps_id=${encodeURIComponent(vid)}&scope=input&path=${encodeURIComponent(path)}`, { method: "DELETE" });
      $("fm-msg").textContent = `Queued delete ${path} on ${vid}`;
    } else if (act === "out-view") {
      const res = await api(`/api/v1/files/outputs/file?folder=${encodeURIComponent(fd)}&filename=${encodeURIComponent(fn)}`);
      fmOpenViewer({
        kind: "output",
        isNew: false,
        editable: false,
        folder: fd,
        filename: fn,
        title: `Output: ${fd}/${fn}`,
        meta: `${_fmtBytes(res.size)}${res.truncated ? " · Truncated preview" : ""} · Read-only`,
        content: res.content,
      });
    } else if (act === "out-dl") {
      await _downloadBlob(`/api/v1/files/outputs/file?folder=${encodeURIComponent(fd)}&filename=${encodeURIComponent(fn)}&download=true`, {}, `${fd}_${fn}`);
    } else if (act === "out-zip") {
      await _downloadBlob(`/api/v1/files/outputs/folder/${encodeURIComponent(fd)}/zip`, {}, `${fd}.zip`);
    } else if (act === "out-recheck") {
      await runFileManagerRecheck("/api/v1/files/outputs/recheck", { folder: fd, filename: fn }, `Recheck ${fd}/${fn}`);
    } else if (act === "out-del-file") {
      if (!confirm(`Delete ${fd}/${fn} from Server & VPS?`)) return;
      const res = await api(`/api/v1/files/outputs?folder=${encodeURIComponent(fd)}&filename=${encodeURIComponent(fn)}`, { method: "DELETE" });
      $("fm-msg").textContent = `Deleted ${fd}/${fn} (zips updated: ${res.modified_zips}, db hits deleted: ${res.deleted_hits})`;
      await Promise.all([loadFileManager(true), loadCollectors(), loadJobs()]);
    } else if (act === "out-del-folder") {
      if (!confirm(`Delete ENTIRE output folder ${fd}/ from Server & VPS?`)) return;
      const res = await api(`/api/v1/files/outputs?folder=${encodeURIComponent(fd)}`, { method: "DELETE" });
      $("fm-msg").textContent = `Deleted folder ${fd}/ (zips updated: ${res.modified_zips}, db hits deleted: ${res.deleted_hits})`;
      await Promise.all([loadFileManager(true), loadCollectors(), loadJobs()]);
    }
  } catch (e) { alert(e.message); }
});

setAuthUi(Boolean(state.uiToken));
if (state.uiToken) { loadVps().then(connectWs).catch(() => {}); }
setInterval(() => { if (state.uiToken) { loadCollectors(); loadGateway(); } }, 5000);
