const state = {
  authed: false,
  csrfToken: "",
  turnstileEnabled: false,
  turnstileSiteKey: "",
  turnstileToken: "",
  turnstileWidgetId: null,
  turnstileConfigLoaded: false,
  username: "",
  role: "",
  tier: "",
  maxVpnSlots: 0,
  maxVps: 0,
  users: [],
  vpsOwnerFilter: "all",
  doPollTimer: null,
  doLastDroplets: [],
  doChecked: null,
  nodes: [],
  latestVersion: null,
  latestClientVersion: null,
  updBatch: new Map(),
  lastUpdRenderKey: "",
  vpsRefreshTimer: null,
  jobs: [],
  summary: {},
  selected: new Set(),
  comboFilename: "",
  batchPerVps: null,
  logStream: [],
  logSeen: new Map(),
  bwSample: { key: "", t: 0, bytes: 0, kbps: 0, rateT: 0 },
  lastJobProbeAt: 0,
  gwData: null,
  vipProxyData: null,
  ws: null,
  wsReconnectTimer: null,
  wsPingTimer: null,
  lastWsSnapAt: 0,
  provTarget: "",
  provQueue: [],
  provQueueAutoResume: true,
  provActive: new Map(),
  provUseIndukKey: false,
  provBootUnix: "",
  provBootWin: "",
  provMode: "ssh",
  replaceTarget: "",
  pollInFlight: false,
  fmTab: "bank",
  fmServerFiles: [],
  fmSrvSelected: [],
  fmOutputFolders: [],
  fmViewer: null,
  fmRefreshTimer: null,
  fmLoadSeq: 0,
  bankStatus: "valid",
  bankSummary: null,
  bankItems: [],
  bankOffset: 0,
  bankTotal: 0,
  bankLoadSeq: 0,
  bankFilterTimer: null,
  genJobs: [],
  autoIdleCfg: null,
  autoIdlePollTimer: null,
  doActiveJobId: "",
  lastVpsRenderKey: "",
  bankSelCols: new Set(),
  bankSelRanks: new Set(),
  bankRcUpload: null,
};

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const num = (v, d = 0) => {
  const n = Number(v);
  return Number.isFinite(n) ? n : d;
};
const nodeRate = (n) => {
  const t = (n && n.telemetry) || {};
  const sm = t.smart || {};
  const p = t.progress || {};
  return (sm.cur_rate !== undefined && sm.cur_rate !== null) ? Math.max(0, num(sm.cur_rate)) : Math.max(0, num(p.rate_per_sec));
};

function headers(extra = {}) {
  return state.csrfToken ? { "X-CSRF-Token": state.csrfToken, ...extra } : { ...extra };
}

const LAYOUT_KEY = "ufas_layout_v1";
const DEFAULT_CARD_ORDER = ["kpi", "traffic3d", "live", "vps", "autoloop", "files", "outputs", "gw", "vpn-gw", "vip-proxy", "setup", "users", "updates"];
const DEFAULT_CARD_SPANS = { kpi: 2, traffic3d: 2, files: 2 };
let dragCardId = "";
let _masonryRaf = 0;
let _cardRO = null;

function _syncMasonry() {
  _masonryRaf = 0;
  const grid = $("dash-grid");
  if (!grid || !state.authed) return;
  const mob = _isMobileView();
  const cards = [...grid.querySelectorAll(".dash-card[data-card-id]")];
  if (mob) {
    for (const card of cards) {
      if (card.style.gridRowEnd) card.style.gridRowEnd = "";
    }
    return;
  }
  const heights = cards.map((card) => Math.ceil(card.offsetHeight));
  cards.forEach((card, i) => {
    const h = heights[i];
    if (h <= 0) return;
    const target = `span ${h + 12}`;
    if (card.style.gridRowEnd !== target) card.style.gridRowEnd = target;
  });
}

function scheduleMasonry() {
  if (_masonryRaf) return;
  _masonryRaf = requestAnimationFrame(_syncMasonry);
}

function _ensureCardObserver() {
  const grid = $("dash-grid");
  if (!grid || _cardRO || typeof ResizeObserver === "undefined") return;
  _cardRO = new ResizeObserver(() => scheduleMasonry());
  grid.querySelectorAll(".dash-card[data-card-id]").forEach((card) => _cardRO.observe(card));
}

function _isMobileView() {
  return typeof window !== "undefined" && window.matchMedia("(max-width: 1080px)").matches;
}

function _loadLayoutPref() {
  const valid = new Set(DEFAULT_CARD_ORDER);
  let parsed = {};
  try { parsed = JSON.parse(localStorage.getItem(LAYOUT_KEY) || "{}") || {}; } catch (_) {}
  const sanitizeOrder = (arr) => {
    const out = [];
    const seen = new Set();
    if (Array.isArray(arr)) {
      for (const id of arr) {
        if (valid.has(id) && !seen.has(id)) { out.push(id); seen.add(id); }
      }
    }
    for (const id of DEFAULT_CARD_ORDER) {
      if (!seen.has(id)) { out.push(id); seen.add(id); }
    }
    return out;
  };
  const spans = {};
  const rawSpans = (parsed && typeof parsed.desktopSpans === "object" && parsed.desktopSpans) || {};
  for (const id of DEFAULT_CARD_ORDER) {
    const v = Number(rawSpans[id]);
    spans[id] = (v === 1 || v === 2) ? v : (DEFAULT_CARD_SPANS[id] || 1);
  }
  return {
    desktopOrder: sanitizeOrder(parsed.desktopOrder),
    mobileOrder: sanitizeOrder(parsed.mobileOrder),
    desktopSpans: spans,
  };
}

function _saveLayoutPref(pref) {
  if (!state.authed) return;
  try { localStorage.setItem(LAYOUT_KEY, JSON.stringify(pref)); } catch (_) {}
}

function applyCardLayout() {
  if (!state.authed) return;
  const grid = $("dash-grid");
  if (!grid) return;
  const pref = _loadLayoutPref();
  const mob = _isMobileView();
  const order = mob ? pref.mobileOrder : pref.desktopOrder;
  const cards = new Map();
  grid.querySelectorAll(".dash-card[data-card-id]").forEach((el) => cards.set(el.dataset.cardId, el));
  for (const id of order) {
    const card = cards.get(id);
    if (!card) continue;
    const span = mob ? 1 : (pref.desktopSpans[id] || 1);
    card.dataset.span = String(span);
    const sBtn = card.querySelector('[data-card-act="span"]');
    if (sBtn) sBtn.textContent = span === 2 ? "2W" : "1W";
    grid.appendChild(card);
  }
  _ensureCardObserver();
  _syncMasonry();
  scheduleMasonry();
}

function setAuthUi(loggedIn) {
  state.authed = Boolean(loggedIn);
  document.body.classList.toggle("authed", state.authed);
  const isOwner = state.authed && state.role === "owner";
  const isVip = state.authed && state.role !== "owner";
  document.querySelectorAll('[data-owner-only="1"]').forEach((el) => {
    el.classList.toggle("hidden", !isOwner);
  });
  document.querySelectorAll('[data-vip-only="1"]').forEach((el) => {
    el.classList.toggle("hidden", !isVip);
  });
  $("logout-btn").classList.toggle("hidden", !state.authed);
  $("logout-btn").textContent = state.username ? `Logout (${state.username})` : "Logout";
  if ($("prov-mode")) {
    if (state.authed && !isOwner) {
      $("prov-mode").value = "bootstrap";
      state.provMode = "bootstrap";
    } else if ($("ssh-fields")) {
      $("ssh-fields").classList.toggle("hidden", $("prov-mode").value !== "ssh");
    }
  }
  if (state.authed) {
    if ($("auth-msg")) $("auth-msg").textContent = "";
    applyCardLayout();
    if (isOwner && !state.autoIdlePollTimer) {
      state.autoIdlePollTimer = setInterval(() => {
        if (state.authed && state.role === "owner") loadAutoIdle(false);
      }, 10000);
    } else if (!isOwner && state.autoIdlePollTimer) {
      clearInterval(state.autoIdlePollTimer);
      state.autoIdlePollTimer = null;
    }
    if (window.Traffic3D) {
      window.Traffic3D.mount();
      syncTraffic3D();
    }
  }
}

function syncTraffic3D() {
  if (!window.Traffic3D || !state.authed) return;
  window.Traffic3D.sync({
    nodes: state.nodes,
    summary: state.summary,
    gwData: state.role === "owner" ? state.gwData : null,
    genJobs: state.genJobs,
    role: state.role,
    authed: state.authed,
  });
}

function clearAuth(label = "Login required") {
  state.authed = false;
  state.csrfToken = "";
  state.username = "";
  state.role = "";
  state.tier = "";
  state.maxVpnSlots = 0;
  state.maxVps = 0;
  state.users = [];
  try {
    sessionStorage.removeItem("muse_ui_token");
    sessionStorage.removeItem("muse_ui_user");
  } catch (_) {}
  if (state.wsReconnectTimer) { clearTimeout(state.wsReconnectTimer); state.wsReconnectTimer = null; }
  if (state.wsPingTimer) { clearInterval(state.wsPingTimer); state.wsPingTimer = null; }
  if (state.vpsRefreshTimer) { clearTimeout(state.vpsRefreshTimer); state.vpsRefreshTimer = null; }
  if (state.fmRefreshTimer) { clearTimeout(state.fmRefreshTimer); state.fmRefreshTimer = null; }
  if (state.bankFilterTimer) { clearTimeout(state.bankFilterTimer); state.bankFilterTimer = null; }
  if (state.autoIdlePollTimer) { clearInterval(state.autoIdlePollTimer); state.autoIdlePollTimer = null; }
  if (state.doPollTimer) { clearTimeout(state.doPollTimer); state.doPollTimer = null; }
  state.genJobs = [];
  state.autoIdleCfg = null;
  state.doLastDroplets = [];
  state.doActiveJobId = "";
  state.doChecked = null;
  if (typeof _syncDoBtn === "function") _syncDoBtn();
  state.vpsOwnerFilter = "all";
  state.provMode = "ssh";
  stopProvPoll();
  if (typeof stopGwProvPoll === "function") stopGwProvPoll();
  if (state.ws) { state.ws.close(); state.ws = null; }
  state.nodes = [];
  state.jobs = [];
  state.summary = {};
  state.selected.clear();
  state.comboFilename = "";
  state.batchPerVps = null;
  state.gwData = null;
  state.vipProxyData = null;
  state.latestVersion = null;
  state.latestClientVersion = null;
  state.updBatch.clear();
  state.lastUpdRenderKey = "";
  state.lastVpsRenderKey = "";
  state.provTarget = "";
  state.provQueue = [];
  state.provQueueAutoResume = true;
  if (state.provActive) state.provActive.clear();
  state.provUseIndukKey = false;
  state.provBootUnix = "";
  state.provBootWin = "";
  state.replaceTarget = "";
  state.fmServerFiles = [];
  state.fmSrvSelected = [];
  state.fmOutputFolders = [];
  state.fmViewer = null;
  state.bankSummary = null;
  state.bankItems = [];
  state.bankOffset = 0;
  state.bankTotal = 0;
  state.bankSelCols.clear();
  state.bankSelRanks.clear();
  state.bankRcUpload = null;
  state.logStream = [];
  state.logSeen.clear();
  _lastLogRenderKey = "";
  if (typeof fmCloseViewer === "function") fmCloseViewer();
  if (typeof setReplaceMode === "function") setReplaceMode("");
  for (const id of ["prov-log", "prov-queue-box", "vps-tbody", "upd-tbody", "users-tbody", "gw-providers", "gw-leases", "gw-pool-list", "gw-logs", "gw-msg", "vpngw-leases", "vpngw-logs", "vpngw-msg", "gw-prov-log", "gw-auth-msg", "gw-auth-list", "vip-proxy-stats", "vip-proxy-msg", "bank-tbody", "fm-srv-tbody", "fm-out-tbody", "sk-top-hits", "live-logs", "sys-msg", "fm-msg", "upd-msg", "user-msg", "bank-rc-note", "do-msg", "do-log", "do-result", "auto-idle-msg", "auto-idle-timers", "auto-idle-tbody"]) {
    const el = $(id);
    if (el) el.innerHTML = "";
  }
  for (const id of ["prov-pass", "prov-key", "bank-rc-file", "bank-search", "bank-min-skins", "user-new-name", "user-new-pass", "do-token", "hyb-proxies", "vip-proxy-text", "gw-tok-in", "gw-url-in", "gw-prov-pass", "gw-prov-key", "gw-auth-user", "gw-auth-pass", "gw-auth-txt", "gw-auth-file"]) {
    const el = $(id);
    if (el) el.value = "";
  }
  if ($("gw-auth-days")) $("gw-auth-days").value = "0";
  if ($("gw-auth-box")) $("gw-auth-box").open = false;
  _hybHydrated = false;
  _vipProxyHydrated = false;
  for (const bid of ["do-create-btn", "prov-btn", "gw-prov-btn"]) {
    if ($(bid)) $(bid).disabled = false;
  }
  if ($("prov-mode")) $("prov-mode").value = "ssh";
  if ($("prov-owner")) {
    $("prov-owner").innerHTML = '<option value="">Owner (self)</option>';
    $("prov-owner").value = "";
    $("prov-owner").disabled = false;
  }
  if ($("vps-owner-filter")) {
    $("vps-owner-filter").innerHTML = '<option value="all">All Owners (0)</option>';
    $("vps-owner-filter").value = "all";
  }
  if ($("do-relay")) {
    $("do-relay").innerHTML = '<option value="auto" selected>Relay: Auto PC (Windows)</option><option value="direct">Direct (IP Induk)</option>';
    $("do-relay").value = "auto";
    delete $("do-relay").dataset.key;
  }
  if ($("bank-full-only")) $("bank-full-only").checked = false;
  if ($("bank-rc-preset")) $("bank-rc-preset").value = "amateur_to_world";
  if (typeof _syncBankRcMode === "function") _syncBankRcMode();
  for (const hid of ["do-log", "do-copy-all-btn", "do-use-all-btn", "do-replace-all-btn", "prov-queue-box", "prov-copy-btn", "prov-os-unix", "prov-os-win"]) {
    if ($(hid)) $(hid).classList.add("hidden");
  }
  if ($("prov-btn")) $("prov-btn").textContent = "Setup VPS";
  if ($("bank-rc-pick-btn")) $("bank-rc-pick-btn").textContent = "Upload .txt";
  if ($("live-logs")) delete $("live-logs").dataset.pinned;
  $("ws-dot").classList.remove("on");
  $("ws-label").textContent = label;
  if (window.Traffic3D) window.Traffic3D.destroy();
  setAuthUi(false);
  if (typeof resetTurnstile === "function") resetTurnstile();
  if (typeof initTurnstile === "function") initTurnstile();
}

async function api(path, opts = {}) {
  const hdrs = headers(opts.headers || {});
  if (typeof opts.body === "string" && !Object.keys(hdrs).some((k) => k.toLowerCase() === "content-type")) {
    hdrs["Content-Type"] = "application/json";
  }
  const res = await fetch(path, { credentials: "same-origin", ...opts, headers: hdrs });
  if (res.status === 401) clearAuth("Session expired");
  if (!res.ok) {
    const txt = await res.text();
    throw new Error(`${res.status}: ${txt}`);
  }
  const ct = res.headers.get("content-type") || "";
  return ct.includes("application/json") ? res.json() : res.text();
}

function checkedIds() {
  const isOwnerF = state.role === "owner" && state.vpsOwnerFilter && state.vpsOwnerFilter !== "all";
  return [...state.selected].filter((id) => state.nodes.some((n) => {
    if (n.vps_id !== id) return false;
    return !isOwnerF || String(n.owner_user || state.username) === state.vpsOwnerFilter;
  }));
}

async function _copyText(txt) {
  if (!txt) return false;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(txt);
      return true;
    }
  } catch (_) {}
  try {
    const ta = document.createElement("textarea");
    ta.value = txt;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = Boolean(document.execCommand("copy"));
    document.body.removeChild(ta);
    return ok;
  } catch (_) {
    return false;
  }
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
  const res = await fetch(path, { credentials: "same-origin", ...opts, headers: headers(opts.headers || {}) });
  if (res.status === 401) clearAuth("Session expired");
  if (!res.ok) throw new Error(`${res.status}: ${await res.text()}`);
  let dlName = fallbackName;
  const cd = res.headers.get("content-disposition") || "";
  const m = /filename="?([^";\r\n]+)"?/i.exec(cd);
  if (m && m[1]) dlName = m[1];
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = dlName;
  a.style.display = "none";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
  return res;
}

function _readRunOpts() {
  const defW = ($("auto-idle-workers") && $("auto-idle-workers").value) || (state.autoIdleCfg && state.autoIdleCfg.default_workers) || "4";
  const defT = ($("auto-idle-tabs") && $("auto-idle-tabs").value) || (state.autoIdleCfg && state.autoIdleCfg.default_tabs) || "2";
  const defB = ($("auto-idle-browsers") && $("auto-idle-browsers").value !== "")
    ? $("auto-idle-browsers").value
    : ((state.autoIdleCfg && state.autoIdleCfg.default_browsers !== undefined) ? String(state.autoIdleCfg.default_browsers) : "4");
  const workers = ($("run-workers") && $("run-workers").value) || String(defW);
  const tabsVal = ($("run-two-tab") && $("run-two-tab").value) || String(defT);
  const browsersVal = ($("run-browsers") && $("run-browsers").value) || String(defB);
  const tNum = Number(tabsVal);
  const two_tab = tabsVal === "auto" ? null : (tabsVal === "y" || (Number.isInteger(tNum) && tNum >= 2 && tNum <= 6));
  const args = [];
  if (Number.isInteger(tNum) && tNum >= 1 && tNum <= 6) args.push("--tabs", String(tNum));
  else if (tabsVal === "n") args.push("--tabs", "1");
  else if (tabsVal === "y") args.push("--tabs", "2");
  if (browsersVal !== "0") args.push("--browsers", browsersVal);
  return { workers, tabsVal, browsersVal, two_tab, args };
}

const _HIDE_LOG_RE = /\b(?:rotat(?:e|ed|ing|i|asi)|openvpn|ovpn|(?:ganti|switch)\s+vpn|vpn\b|api\s*slot|lease\b.*ufasproxy|ufasproxy\s+lease|smart\b|(?:sistem\s+pintar|smart\s+controller)|aimd|bottleneck|node\s*score)\b|\b(?:DROP\s+-?\d+%|Scale\s+[+-]\d+)/i;
const _ANSI_RE = /\x1b\[[0-9;]*m/g;

function _tailOverlap(a, b) {
  const maxK = Math.min(a.length, b.length);
  for (let k = maxK; k > 0; k -= 1) {
    let ok = true;
    for (let i = 0; i < k; i += 1) {
      if (a[a.length - k + i] !== b[i]) { ok = false; break; }
    }
    if (ok) return k;
  }
  return 0;
}

function _diffTail(prev, cur) {
  const k = _tailOverlap(prev, cur);
  if (k > 0) return cur.slice(k);
  const revK = _tailOverlap(cur, prev);
  if (revK >= Math.min(2, prev.length) || (prev.length === 1 && revK === 1)) return null;
  return cur;
}

function syncLogStream() {
  const seedQueue = [];
  const checkedSet = new Set(checkedIds());
  if (!checkedSet.size) {
    state.logSeen.clear();
    state.logStream = [];
    return;
  }
  state.logStream = state.logStream.filter((e) => checkedSet.has(e.vid));
  for (const vid of [...state.logSeen.keys()]) {
    if (!checkedSet.has(vid)) state.logSeen.delete(vid);
  }
  for (const n of state.nodes) {
    if (!checkedSet.has(n.vps_id)) continue;
    const eff = String(n.effective_state || "").toUpperCase();
    if (eff === "OFFLINE") {
      state.logSeen.delete(n.vps_id);
      continue;
    }
    const clean = ((n.telemetry && n.telemetry.log_tail) || [])
      .map((raw) => String(raw || "").replace(_ANSI_RE, "").trim())
      .filter((s) => s && !_HIDE_LOG_RE.test(s));
    if (!clean.length) continue;
    const prev = state.logSeen.get(n.vps_id);
    if (!prev) {
      seedQueue.push({ vid: n.vps_id, lines: clean });
      state.logSeen.set(n.vps_id, clean);
    } else {
      const delta = _diffTail(prev, clean);
      if (delta === null) continue;
      for (const ln of delta) {
        const last = state.logStream[state.logStream.length - 1];
        if (!last || last.vid !== n.vps_id || last.text !== ln) {
          state.logStream.push({ vid: n.vps_id, text: ln });
        }
      }
      state.logSeen.set(n.vps_id, clean);
    }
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

function _liveScope() {
  const nodes = state.nodes || [];
  const ids = checkedIds();
  if (!ids.length) {
    return {
      mode: "none",
      label: "0 VPS selected",
      nodes: [],
    };
  }
  const allow = new Set(ids);
  return {
    mode: "checked",
    label: `${ids.length} VPS selected`,
    nodes: nodes.filter((n) => allow.has(n.vps_id)),
  };
}

function _fmtClock(sec) {
  const s = Math.max(0, Math.floor(num(sec)));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(rem).padStart(2, "0")}`;
}

function _fmtEtaFull(sec) {
  const s = Math.max(0, Math.round(num(sec)));
  if (s <= 0) return "--";
  if (s >= 3600) return `${Math.floor(s / 3600)}h ${String(Math.floor((s % 3600) / 60)).padStart(2, "0")}m`;
  return `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, "0")}s`;
}

function _feedLineClass(text) {
  if (/^\d+\s+✓\b|\[VALID\]/i.test(text)) return "ok";
  if (/^\d+\s+\*\b|\[OTP\]|2fa/i.test(text)) return "warn";
  if (/^\d+\s+x\b|Error_PasswdError|\[INVALID\]|\[405 BLOCKED\]/i.test(text)) return "err";
  if (/^\d+\s+!\b|waf_challenge|\[ERR\]/i.test(text)) return "sk-purple";
  return "";
}

function _renderKvRows(rows) {
  return rows.map((r) => `<div class="sk-kv"><span class="sk-k ${esc(r.kCls || "")}">${esc(r.k)}</span><span class="sk-v">${r.vHtml}</span></div>`).join("");
}

const _fmtNum = (v) => num(v).toLocaleString("en-US");

function renderSeeker(scope) {
  const shell = $("sec-live");
  if (!shell) return;
  const list = scope.nodes || [];
  let ck = 0; let tot = 0; let valid = 0; let otp = 0; let inv = 0; let err = 0;
  let waf = 0; let wafSolved = 0; let wafBlocked = 0; let wrkLive = 0; let wrkTot = 0; let bytes = 0;
  let rM = 0; let rL = 0; let rE = 0; let rO = 0; let peakSkins = 0; let peakLvl = 0;
  let rate = 0.0; let maxEta = 0; let maxNodeElapsed = 0; let proxyLive = 0; let runCnt = 0; let rotCnt = 0; let errCnt = 0;
  const modes = new Set();
  const activeJobIds = new Set();
  const hitPool = [];
  const seenHit = new Set();

  for (const n of list) {
    const eff = String(n.effective_state || "").toUpperCase();
    const tel = n.telemetry || {};
    const p = tel.progress || {};
    const vpn = tel.vpn || {};
    const isRun = eff === "RUNNING" || eff === "ROTATING" || eff === "STARTING";
    if (isRun) runCnt += 1;
    if (eff === "ROTATING") rotCnt += 1;
    if (eff === "ERROR") errCnt += 1;
    ck += num(p.checked);
    tot += num(p.total);
    valid += num(p.valid);
    otp += num(p.otp);
    inv += num(p.invalid);
    err += num(p.error);
    waf += num(p.waf);
    wafSolved += num(p.waf_solved);
    wafBlocked += num(p.waf_blocked);
    wrkLive += num(p.workers_live);
    wrkTot += num(p.workers_total);
    bytes += num(p.bytes_used);
    rM += num(p.rank_mythic);
    rL += num(p.rank_legend);
    rE += num(p.rank_epic);
    rO += num(p.rank_other);
    peakSkins = Math.max(peakSkins, num(p.peak_skins));
    peakLvl = Math.max(peakLvl, num(p.peak_lvl));
    maxNodeElapsed = Math.max(maxNodeElapsed, num(p.elapsed_sec));
    if (isRun) {
      rate += nodeRate(n);
      if (num(p.eta_sec) > 0) maxEta = Math.max(maxEta, num(p.eta_sec));
      if (num(n.job_created_at) > 0) {
        maxNodeElapsed = Math.max(maxNodeElapsed, Math.max(0, Math.floor(Date.now() / 1000 - num(n.job_created_at))));
      }
      const jid = n.job_id || tel.job_id || "";
      if (jid) activeJobIds.add(jid);
    }
    if (vpn.mode) modes.add(String(vpn.mode));
    if (vpn.mode === "ufasproxy" && eff !== "OFFLINE") proxyLive += num(vpn.proxy_live);
    for (const rawH of (tel.top_hits || [])) {
      const h = String(rawH || "").trim();
      if (!h) continue;
      const tagged = `[${n.vps_id}] ${h}`;
      if (!seenHit.has(tagged)) {
        seenHit.add(tagged);
        const lm = /Lv(\d+)/i.exec(h);
        const sm = /(\d+)Sk/i.exec(h);
        hitPool.push({ text: tagged, sk: sm ? Number(sm[1]) : 0, lv: lm ? Number(lm[1]) : 0 });
      }
    }
  }

  const nowMs = Date.now();
  let elSec = maxNodeElapsed;
  const jobs = state.jobs || [];
  let hasAllRunningJobs = true;
  if (activeJobIds.size) {
    let minStart = Infinity;
    for (const jid of activeJobIds) {
      const jm = jobs.find((j) => j.job_id === jid);
      if (jm && num(jm.created_at) > 0) minStart = Math.min(minStart, num(jm.created_at));
      else hasAllRunningJobs = false;
    }
    if (Number.isFinite(minStart)) elSec = Math.max(elSec, Math.floor(nowMs / 1000 - minStart));
    if (!hasAllRunningJobs && nowMs - state.lastJobProbeAt > 10000 && state.authed) {
      state.lastJobProbeAt = nowMs;
      loadJobs();
    }
  }

  const bw = state.bwSample;
  if (bw.key !== scope.label || bytes < bw.bytes) {
    state.bwSample = { key: scope.label, t: nowMs, bytes, kbps: 0, rateT: nowMs };
  } else {
    const dt = (nowMs - bw.t) / 1000.0;
    if (bytes > bw.bytes && dt >= 0.8) {
      bw.kbps = (bytes - bw.bytes) / dt / 1024.0;
      bw.bytes = bytes;
      bw.t = nowMs;
      bw.rateT = nowMs;
    } else if ((nowMs - bw.rateT) > 10000) {
      bw.kbps = 0;
    }
  }

  const pct = tot > 0 ? Math.min(100, (ck / tot) * 100) : 0.0;
  const vPct = ck > 0 ? (valid / ck) * 100 : 0.0;
  const oPct = ck > 0 ? (otp / ck) * 100 : 0.0;
  const iPct = ck > 0 ? (inv / ck) * 100 : 0.0;
  const ePct = ck > 0 ? (err / ck) * 100 : 0.0;
  const etaS = maxEta > 0 ? maxEta : (rate > 0.05 && tot > ck ? Math.round((tot - ck) / rate) : 0);
  const etaStr = (tot > 0 && ck >= tot) ? "0m 00s" : _fmtEtaFull(etaS);
  const cpm = Math.round(rate * 60);

  $("sk-scope").textContent = `(${scope.label})`;
  $("sk-uptime").textContent = _fmtClock(elSec);
  const sp = $("sk-status-pill");
  sp.className = "sk-status" + (errCnt && !runCnt ? " err" : (rotCnt ? " warn" : (!runCnt ? " idle" : "")));
  sp.innerHTML = `<span aria-hidden="true">&#9679;</span> ${wrkLive}/${wrkTot}w ${rate.toFixed(1)}/s`;

  $("sk-k-proc").textContent = _fmtNum(ck);
  $("sk-k-proc-sub").textContent = `of ${_fmtNum(tot)}`;
  $("sk-k-valid").textContent = _fmtNum(valid);
  $("sk-k-valid-pct").textContent = `${vPct.toFixed(1)}%`;
  $("sk-k-otp").textContent = _fmtNum(otp);
  $("sk-k-otp-pct").textContent = `${oPct.toFixed(1)}% of chk`;
  $("sk-k-rate").textContent = `${rate.toFixed(1)}/s`;
  $("sk-k-eta").textContent = `ETA ${etaStr}`;
  $("sk-k-wrk").textContent = `${wrkLive}/${wrkTot}`;
  const modeTag = modes.size ? [...modes].join("/") : (list.length ? "Proxy" : "-");
  $("sk-k-mode").textContent = `${runCnt}/${list.length} VPS · ${modeTag}`;

  $("sk-prog-pct").textContent = `${pct.toFixed(1)}%`;
  $("sk-prog-fill").style.width = `${pct.toFixed(1)}%`;
  $("sk-prog-cnt").textContent = `${_fmtNum(ck)}/${_fmtNum(tot)}`;
  $("sk-prog-eta").textContent = etaStr;

  const slTot = wafSolved + waf;
  const slPct = slTot > 0 ? (wafSolved / slTot) * 100 : 0.0;
  $("sk-acc-results").innerHTML = _renderKvRows([
    { k: "> Valid", kCls: "ok", vHtml: `<span class="ok">${_fmtNum(valid)}</span> <span class="sk-muted">(${vPct.toFixed(1)}%)</span>` },
    { k: "> Invalid", kCls: "err", vHtml: `<span class="err">${_fmtNum(inv)}</span> <span class="sk-muted">(${iPct.toFixed(1)}%)</span>` },
    { k: "* 2FA / OTP", kCls: "warn", vHtml: `<span class="warn">${_fmtNum(otp)}</span> <span class="sk-muted">(${oPct.toFixed(1)}%)</span>` },
    { k: "o Error", kCls: "sk-muted", vHtml: `<span class="sk-muted">${_fmtNum(err)} (${ePct.toFixed(1)}%)</span>` },
    { k: "* Slider Pass Rate", kCls: "sk-purple", vHtml: slTot > 0 ? `<span class="sk-purple">${slPct.toFixed(1)}%</span> <span class="sk-muted">(${_fmtNum(wafSolved)}/${_fmtNum(slTot)})</span>` : `<span class="sk-muted">-</span>` },
    { k: "o Nodes", kCls: "sk-cyan", vHtml: `<span>${runCnt}/${list.length}</span> <span class="warn">${esc(_fmtBytes(bytes))}</span>` },
  ]);

  const rSum = rM + rL + rE + rO;
  const _tierHtml = (cnt, color) => {
    const tp = rSum > 0 ? (cnt / rSum) * 100 : 0.0;
    const bwPct = cnt > 0 ? Math.max(6, Math.min(100, tp)) : 0;
    return `<span>${_fmtNum(cnt)}</span> <span class="sk-muted">(${tp.toFixed(1)}%)</span> <span class="sk-tbar"><span style="width:${bwPct.toFixed(0)}%;background:${color}"></span></span>`;
  };
  $("sk-tiers-peaks").innerHTML = _renderKvRows([
    { k: "Mythic+", kCls: "ok", vHtml: _tierHtml(rM, "var(--ok)") },
    { k: "Legend", kCls: "warn", vHtml: _tierHtml(rL, "var(--warn)") },
    { k: "Epic", kCls: "sk-purple", vHtml: _tierHtml(rE, "#c084fc") },
    { k: "Other", kCls: "err", vHtml: _tierHtml(rO, "var(--err)") },
    { k: "* Peak Skins", kCls: "warn", vHtml: `<span class="warn">${_fmtNum(peakSkins)}</span>` },
    { k: "* Peak Level", kCls: "ok", vHtml: `<span class="ok">Lv ${peakLvl}</span>` },
    { k: "* Sliders Ok", kCls: "sk-muted", vHtml: `<span>${_fmtNum(wafSolved)}${wafBlocked > 0 ? ` <span class="err">(${_fmtNum(wafBlocked)}×405)</span>` : ""}</span>` },
  ]);

  hitPool.sort((a, b) => (b.sk - a.sk) || (b.lv - a.lv));
  const topBox = $("sk-top-hits");
  topBox.innerHTML = hitPool.length
    ? hitPool.slice(0, 5).map((h) => `<div class="sk-hit-line">${esc(h.text)}</div>`).join("")
    : '<span class="sk-muted">No valid hits yet</span>';

  const pxTxt = proxyLive > 0 ? `ufasproxy (${proxyLive} live)` : (modeTag || "-");
  $("sk-sys-stats").innerHTML = _renderKvRows([
    { k: "o Workers", kCls: "sk-cyan", vHtml: `<span class="sk-cyan">${wrkLive}/${wrkTot}</span> <span class="sk-muted">(${runCnt} run)</span>` },
    { k: "* Bandwidth", kCls: "sk-cyan", vHtml: `<span class="warn">${esc(_fmtBytes(bytes))}</span> <span class="sk-muted">(${state.bwSample.kbps.toFixed(1)} KB/s)</span>` },
    { k: "> Speed", kCls: "ok", vHtml: `<span class="ok">${rate.toFixed(1)}/s</span>` },
    { k: "* CPM", kCls: "warn", vHtml: `<span class="warn">${_fmtNum(cpm)}</span>` },
    { k: "o Elapsed", kCls: "sk-cyan", vHtml: `<span>${esc(elSec > 0 ? _fmtEtaFull(elSec) : "0m 00s")}</span>` },
    { k: "o Proxy", kCls: "sk-muted", vHtml: `<span class="sk-cyan">${esc(pxTxt)}</span>` },
  ]);
}

let _lastLogRenderKey = "";

function renderLiveLogs(scope = _liveScope()) {
  const hint = $("live-log-hint");
  const logBox = $("live-logs");
  const nodes = scope.nodes || [];
  const allow = new Set(nodes.map((n) => n.vps_id));
  if (hint) hint.textContent = scope.label;
  if (!logBox) return;
  const entries = allow.size ? state.logStream.filter((entry) => allow.has(entry.vid)).slice(-150) : [];
  const tail = entries.length ? entries[entries.length - 1] : null;
  const emptyMsg = nodes.length ? "Waiting for live feed..." : "Check VPS to view live feed...";
  const rKey = `${[...allow].join(",")}|${entries.length}|${tail ? `${tail.vid}:${tail.text}` : ""}|${nodes.length ? 1 : 0}`;
  if (rKey === _lastLogRenderKey) return;
  _lastLogRenderKey = rKey;
  const wasUnset = !logBox.dataset.pinned;
  const atBottom = wasUnset || (logBox.scrollHeight - logBox.scrollTop - logBox.clientHeight) < 32;
  logBox.innerHTML = entries.length
    ? entries.map((entry) => {
        const cls = _feedLineClass(entry.text);
        return `<div class="sk-feed-ln"><span class="sk-muted">[${esc(entry.vid)}]</span> <span class="${esc(cls)}">${esc(entry.text)}</span></div>`;
      }).join("")
    : `<div class="sk-feed-empty">${emptyMsg}</div>`;
  logBox.dataset.pinned = entries.length ? "1" : "";
  if (atBottom) logBox.scrollTop = logBox.scrollHeight;
}

function renderAll() {
  const s = state.summary || {};
  $("k-proc").textContent = `${_fmtNum(s.checked)} / ${_fmtNum(s.total)}`;
  $("k-valid").textContent = _fmtNum(s.valid);
  $("k-otp").textContent = _fmtNum(s.otp);
  $("k-rate").textContent = `${num(s.rate_per_sec).toFixed(1)}/s`;
  $("k-waf").textContent = num(s.waf_blocked) > 0
    ? `${_fmtNum(s.waf)} (${_fmtNum(s.waf_solved)} ok · ${_fmtNum(s.waf_blocked)} blk)`
    : `${_fmtNum(s.waf)} (${_fmtNum(s.waf_solved)} ok)`;
  $("k-vps").textContent = `${num(s.online_nodes)} / ${num(s.total_nodes)}`;
  $("k-wrk").textContent = `${num(s.workers_live)} / ${num(s.workers_total)}`;

  const isOwnerUi = state.role === "owner";
  const ownerSet = new Set();
  (state.users || []).forEach((u) => { if (u && u.username && u.role !== "owner") ownerSet.add(u.username); });
  state.nodes.forEach((n) => { if (n && n.owner_user && n.owner_user !== state.username) ownerSet.add(n.owner_user); });
  const vipNames = [...ownerSet].sort((a, b) => a.localeCompare(b));
  if (isOwnerUi && $("prov-owner")) {
    const po = $("prov-owner");
    const curPo = po.value || "";
    po.innerHTML = `<option value="">Owner (${esc(state.username || "self")})</option>` +
      vipNames.map((u) => `<option value="${esc(u)}">VIP: ${esc(u)}</option>`).join("");
    po.value = vipNames.includes(curPo) ? curPo : "";
  }
  if (isOwnerUi && $("vps-owner-filter")) {
    const vf = $("vps-owner-filter");
    const curVf = state.vpsOwnerFilter || "all";
    vf.innerHTML = `<option value="all">All Owners (${state.nodes.length})</option>` +
      `<option value="${esc(state.username || "lilvoda")}">Owner (${esc(state.username || "self")})</option>` +
      vipNames.map((u) => `<option value="${esc(u)}">VIP: ${esc(u)}</option>`).join("");
    vf.value = (curVf === "all" || curVf === state.username || vipNames.includes(curVf)) ? curVf : "all";
    state.vpsOwnerFilter = vf.value || "all";
  }

  const visNodes = (isOwnerUi && state.vpsOwnerFilter && state.vpsOwnerFilter !== "all")
    ? state.nodes.filter((n) => String(n.owner_user || state.username) === state.vpsOwnerFilter)
    : state.nodes;

  const tb = $("vps-tbody");
  const vpsKey = `${state.role}|${state.vpsOwnerFilter}|` + visNodes.map((n) => {
    const p = (n.telemetry && n.telemetry.progress) || {};
    const vpn = (n.telemetry && n.telemetry.vpn) || {};
    const host = (n.telemetry && n.telemetry.host) || {};
    const bench = n.benchmark || {};
    return [
      n.vps_id, n.name || "", n.owner_user || "", n.os_info || "", n.effective_state || "", n.default_workers || 4,
      bench.cpu_cores || 0, bench.ram_mb || 0, host.cpu_pct || 0, host.ram_pct || 0,
      p.checked || 0, p.total || 0, nodeRate(n), p.eta_sec || 0,
      p.valid || 0, p.otp || 0, p.waf_solved || 0, p.waf || 0, p.waf_blocked || 0,
      p.workers_live || 0, p.workers_total || 0,
      vpn.mode || "", vpn.proxy_live || 0, vpn.provider || "", vpn.ovpn || "", vpn.exit_ip || "",
      state.selected.has(n.vps_id) ? 1 : 0,
    ].join("\x1f");
  }).join("\x1e");

  const syncChkAll = () => {
    const chkAll = $("chk-all");
    if (!chkAll) return;
    const total = visNodes.length;
    const sel = visNodes.filter((n) => state.selected.has(n.vps_id)).length;
    chkAll.checked = total > 0 && sel === total;
    chkAll.indeterminate = sel > 0 && sel < total;
  };

  if (vpsKey !== state.lastVpsRenderKey) {
    state.lastVpsRenderKey = vpsKey;
    tb.innerHTML = visNodes.map((n) => {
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
      const ownerBadge = (isOwnerUi && n.owner_user && n.owner_user !== state.username)
        ? ` <span class="badge" style="font-size:10px;padding:1px 5px;margin-left:4px">${esc(n.owner_user)}</span>`
        : "";
      let vpnTxt = "-";
      if (vpn.mode === "ufasproxy") {
        vpnTxt = `ufasproxy (${num(vpn.proxy_live)} live)`;
      } else if (vpn.ovpn) {
        vpnTxt = `${esc(vpn.provider)}/${esc(vpn.ovpn)} (${esc(vpn.exit_ip || "-")})`;
      }
      const actBtns = isOwnerUi
        ? `<button class="rep-vps-btn" data-id="${esc(n.vps_id)}" title="Replace with a new VPS while restoring saved state, output/, &amp; last job">Replace</button> <button class="del-vps-btn" data-id="${esc(n.vps_id)}">Delete</button>`
        : '<span class="muted">—</span>';
      return `<tr>
      <td><input type="checkbox" class="row-chk" data-id="${esc(n.vps_id)}" ${chk} /></td>
      <td><strong>${esc(n.vps_id)}</strong>${ownerBadge}${n.name && n.name !== n.vps_id ? ` <span class="muted">(${esc(n.name)})</span>` : ""}<div class="muted">${esc(n.os_info || "linux")} · ${esc(benchTxt)}</div></td>
      <td><span class="badge ${esc(n.effective_state)}">${esc(n.effective_state)}</span><div class="muted">CPU ${num(host.cpu_pct)}% · RAM ${num(host.ram_pct)}%</div></td>
      <td><div class="pbar"><span style="width:${pct.toFixed(1)}%"></span></div>${pChecked}/${pTotal} (${pct.toFixed(1)}%)</td>
      <td>${nodeRate(n).toFixed(1)}/s<div class="muted">ETA ${num(p.eta_sec)}s</div></td>
      <td><span class="ok">${num(p.valid)}</span> / <span class="warn">${num(p.otp)}</span></td>
      <td>${num(p.waf_solved)}/${num(p.waf)}${num(p.waf_blocked) > 0 ? ` <span class="err">(${num(p.waf_blocked)}×405)</span>` : ""}</td>
      <td>${num(p.workers_live)}/${num(p.workers_total, defW)}</td>
      <td>${vpnTxt}</td>
      <td>${actBtns}</td>
    </tr>`;
    }).join("");

    document.querySelectorAll(".row-chk").forEach((el) => {
      el.onchange = () => {
        if (el.checked) state.selected.add(el.dataset.id);
        else state.selected.delete(el.dataset.id);
        syncLogStream();
        const scope = _liveScope();
        renderSeeker(scope);
        renderLiveLogs(scope);
        syncChkAll();
        updateOutNote();
      };
    });
    document.querySelectorAll(".rep-vps-btn").forEach((el) => {
      el.onclick = () => window.startReplaceVps(el.dataset.id);
    });
    document.querySelectorAll(".del-vps-btn").forEach((el) => {
      el.onclick = () => window.delVps(el.dataset.id);
    });
  }
  syncLogStream();
  const scope = _liveScope();
  renderSeeker(scope);
  renderLiveLogs(scope);
  updateOutNote();
  renderUpdateBoard();
  syncChkAll();
  _syncDoRelayOptions();
  syncTraffic3D();
  if (isOwnerUi && (state.users || []).length) renderUsers();
}

function _syncDoRelayOptions() {
  const sel = $("do-relay");
  if (!sel || state.role !== "owner") return;
  const winNodes = (state.nodes || [])
    .filter((n) => /win/i.test(`${n.os_info || ""} ${(n.telemetry && n.telemetry.os_info) || ""}`))
    .map((n) => ({
      vid: String(n.vps_id || ""),
      label: String(n.name || n.vps_id || ""),
      online: String(n.effective_state || "OFFLINE").toUpperCase() !== "OFFLINE",
    }))
    .filter((x) => x.vid)
    .sort((a, b) => (b.online - a.online) || a.vid.localeCompare(b.vid));
  const key = winNodes.map((x) => `${x.vid}:${x.label}:${x.online ? 1 : 0}`).join("|");
  if (sel.dataset.key === key) return;
  sel.dataset.key = key;
  const prev = sel.value || "auto";
  const firstOn = winNodes.find((x) => x.online);
  const autoLbl = firstOn
    ? `Relay: Auto PC (${firstOn.label})`
    : (winNodes.length ? "Relay: Auto PC (Windows offline)" : "Relay: Auto PC (Windows)");
  const opts = [`<option value="auto">${esc(autoLbl)}</option>`];
  for (const w of winNodes) {
    opts.push(`<option value="${esc(w.vid)}">PC: ${esc(w.label)} (${w.online ? "online" : "offline"})</option>`);
  }
  opts.push('<option value="direct">Direct (IP Induk)</option>');
  sel.innerHTML = opts.join("");
  const validVals = new Set(["auto", "direct", ...winNodes.map((w) => w.vid)]);
  sel.value = validVals.has(prev) ? prev : "auto";
}

function updateOutNote() {
  if ($("out-scope-note")) {
    const ids = checkedIds();
    $("out-scope-note").textContent = ids.length
      ? `Target output.zip: ${ids.length} checked VPS (${ids.join(", ")}) — all folders under output/`
      : "Target output.zip: All registered VPS — all folders under output/";
  }
}

function _targetLatestForNode(n) {
  const mainCommit = (state.latestVersion && state.latestVersion.commit) || "";
  if (state.role !== "owner") return mainCommit;
  const av = (n.telemetry && n.telemetry.agent_version) || null;
  const isClient = (av && av.track === "client") || (n.owner_user && n.owner_user !== state.username);
  const clientCommit = (state.latestClientVersion && state.latestClientVersion.commit) || "";
  return (isClient && clientCommit) ? clientCommit : mainCommit;
}

function _nodeVerStatus(n, latestCommit) {
  const av = (n.telemetry && n.telemetry.agent_version) || null;
  const commit = av && av.commit ? String(av.commit).slice(0, 7) : "";
  const target = latestCommit !== undefined ? String(latestCommit || "").slice(0, 7) : _targetLatestForNode(n);
  if (n.effective_state === "OFFLINE") return { code: "OFFLINE", label: "OFFLINE", verTxt: commit || "legacy" };
  if (!commit || commit === "unknown") return { code: "OUTDATED", label: "OUTDATED", verTxt: "legacy (version not reported)" };
  const body = `${commit}${av.subject ? " · " + av.subject : ""}`;
  if (target && commit === target) return { code: "UP_TO_DATE", label: "UP-TO-DATE", verTxt: body };
  if (target && commit !== target) return { code: "OUTDATED", label: "OUTDATED", verTxt: body };
  return { code: "UP_TO_DATE", label: "ACTIVE", verTxt: body };
}

function scheduleVpsRefresh(delayMs = 2500) {
  if (state.vpsRefreshTimer) clearTimeout(state.vpsRefreshTimer);
  state.vpsRefreshTimer = setTimeout(() => {
    state.vpsRefreshTimer = null;
    if (state.authed) loadVps().catch(() => {});
  }, delayMs);
}

function _syncBatchFromSnapshot() {
  if (!state.updBatch.size) return;
  let changed = false;
  for (const n of state.nodes || []) {
    const b = state.updBatch.get(n.vps_id);
    if (b && b.state === "ok") {
      const vs = _nodeVerStatus(n);
      if (vs.code === "UP_TO_DATE") {
        state.updBatch.delete(n.vps_id);
        changed = true;
      }
    }
  }
  if (changed) _renderUpdBatchSummary();
}

function _renderUpdBatchSummary() {
  const el = $("upd-msg");
  if (!el) return;
  if (!state.updBatch.size) return;
  const entries = [...state.updBatch.entries()];
  const errs = entries.filter(([, v]) => v.state === "err");
  const oks = entries.filter(([, v]) => v.state === "ok");
  const pend = entries.filter(([, v]) => v.state === "pending");
  if (errs.length) {
    el.textContent = `Update: ${oks.length} ok, ${pend.length} pending, FAILED (${errs.map(([k, v]) => `${k}: ${v.msg}`).join("; ")})`;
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
  targetIds.forEach((id) => state.updBatch.set(id, { state: "pending", msg: "queued" }));
  renderUpdateBoard();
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
    if (!state.ws || state.ws.readyState !== 1) scheduleVpsRefresh(4000);
  } catch (e) {
    targetIds.forEach((id) => state.updBatch.delete(id));
    renderUpdateBoard();
    if ($("upd-msg")) $("upd-msg").textContent = `Update failed: ${e.message}`;
    alert(e.message);
  }
}

function renderUpdateBoard() {
  const tbody = $("upd-tbody");
  if (!tbody) return;
  const lv = state.latestVersion || {};
  const lcv = state.latestClientVersion || {};
  const mainCommit = lv.commit || "";
  const clientCommit = lcv.commit || "";
  if ($("latest-ver-note")) {
    let note = mainCommit ? `Latest: ${mainCommit}${lv.subject ? " — " + lv.subject : ""}` : "Latest: -";
    if (state.role === "owner" && clientCommit && clientCommit !== mainCommit) {
      note += ` · Client: ${clientCommit}`;
    }
    $("latest-ver-note").textContent = note;
  }
  const rows = state.nodes.map((n) => {
    const targetC = _targetLatestForNode(n);
    const vs = _nodeVerStatus(n, targetC);
    const b = state.updBatch.get(n.vps_id) || null;
    return { n, vs, targetC, b };
  });
  if ($("upd-stats-note")) {
    let nOut = 0, nUp = 0, nOff = 0;
    for (const { vs } of rows) {
      if (vs.code === "OFFLINE") nOff++;
      else if (vs.code === "OUTDATED") nOut++;
      else nUp++;
    }
    $("upd-stats-note").textContent = rows.length ? `${nOut} outdated · ${nUp} up-to-date · ${nOff} offline` : "";
  }
  const key = mainCommit + "|" + clientCommit + "|" + state.role + "|" + rows.map(({ n, vs, b }) =>
    `${n.vps_id}:${n.owner_user || ""}:${n.effective_state}:${n.os_info}:${vs.code}:${vs.verTxt}:${b ? b.state + ":" + b.msg : ""}`
  ).join("|");
  if (key === state.lastUpdRenderKey) return;
  state.lastUpdRenderKey = key;
  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="muted">No VPS registered yet</td></tr>';
    return;
  }
  tbody.innerHTML = rows.map(({ n, vs, b }) => {
    let badgeCode = vs.code;
    let badgeLbl = vs.label;
    let btnLbl = "Update";
    let dis = n.effective_state === "OFFLINE" ? "disabled" : "";
    if (b) {
      if (b.state === "pending") {
        badgeCode = "RUNNING";
        badgeLbl = "UPDATING...";
        btnLbl = "Updating...";
        dis = "disabled";
      } else if (b.state === "err") {
        badgeCode = "ERROR";
        badgeLbl = "FAILED";
        btnLbl = "Retry";
      } else if (b.state === "ok" && vs.code !== "UP_TO_DATE") {
        badgeCode = "ROTATING";
        badgeLbl = "RELOADING...";
        btnLbl = "Reloading...";
        dis = "disabled";
      }
    }
    const ownerTag = (state.role === "owner" && n.owner_user && n.owner_user !== state.username)
      ? ` <span class="muted">(${esc(n.owner_user)})</span>`
      : "";
    return `<tr>
      <td><strong>${esc(n.vps_id)}</strong>${ownerTag}<div class="muted">${esc(n.os_info || "linux")}</div></td>
      <td><span class="badge ${esc(n.effective_state)}">${esc(n.effective_state)}</span></td>
      <td class="ver-cell"><code>${esc(vs.verTxt)}</code></td>
      <td><span class="badge ${esc(badgeCode)}">${esc(badgeLbl)}</span></td>
      <td><button type="button" class="upd-one-btn" data-id="${esc(n.vps_id)}" ${dis}>${btnLbl}</button></td>
    </tr>`;
  }).join("");
}

if ($("upd-tbody")) {
  $("upd-tbody").onclick = (ev) => {
    const btn = ev.target && ev.target.closest ? ev.target.closest(".upd-one-btn") : null;
    if (btn && !btn.disabled && btn.dataset.id) triggerAgentUpdate([btn.dataset.id]);
  };
}

function _fmtSec(sec) {
  const s = Math.max(0, Math.round(num(sec)));
  if (s >= 86400) return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
  if (s >= 3600) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  if (s >= 60) return `${Math.floor(s / 60)}m`;
  return `${s}s`;
}

function _renderGwLogs(logs, targetId = "gw-logs") {
  const el = $(targetId);
  if (!el) return;
  const arr = Array.isArray(logs) ? logs : [];
  if (!arr.length) {
    el.innerHTML = `<span class="muted">No warnings yet.</span>`;
    return;
  }
  el.innerHTML = arr.slice().reverse().map((item) => {
    const ts = num(item && item.ts);
    const dt = ts > 0 ? new Date(ts * 1000) : null;
    const tStr = dt ? [dt.getHours(), dt.getMinutes(), dt.getSeconds()].map((n) => String(n).padStart(2, "0")).join(":") : "--:--:--";
    const lvl = String((item && item.lvl) || "INFO").toUpperCase();
    const lvlCls = (lvl === "ERR" || lvl === "WARN" || lvl === "INFO") ? lvl : "INFO";
    return `<div><span class="muted">${esc(tStr)}</span> <span class="gw-log-lvl ${lvlCls}">[${esc(lvl)}]</span> ${esc(item && item.msg)}</div>`;
  }).join("");
}

function _renderGwLeases(leases, emptyText, targetId = "gw-leases") {
  const el = $(targetId);
  if (!el) return;
  const ls = Array.isArray(leases) ? leases : [];
  if (!ls.length) {
    el.innerHTML = `<span class="muted">${esc(emptyText || "No active leases.")}</span>`;
    return;
  }
  el.innerHTML = ls.map((x) => {
    const modeTxt = x.mode === "dataimpulse"
      ? "<b>Full Proxy</b>"
      : x.mode === "hybrid"
        ? `<b>Hybrid (${num(x.vpn_count)} VPN + ${num(x.di_count)} Proxy)</b>`
        : `slot ${x.slots && x.slots.length ? `${num(x.slots[0])}-${num(x.slots[x.slots.length - 1])}` : "-"}`;
    return `<div class="gw-lease-row">
      <div class="gw-lease-main">
        <code>${esc(x.client || x.lease_id)}</code>
        <span class="gw-lease-meta"><b>${num(x.active_proxies)}/${num(x.count)}</b> ok · ${modeTxt}</span>
      </div>
      <div class="gw-lease-right">
        <span class="al-seen-pill gw-ttl-chip">exp ${esc(_fmtSec(x.rem_ttl_s))}</span>
        <button type="button" class="gw-rel-btn btn-sm danger" data-lease-id="${esc(x.lease_id)}">Release</button>
      </div>
    </div>`;
  }).join("");
  el.querySelectorAll(".gw-rel-btn").forEach((b) => {
    b.onclick = () => window.releaseGwLease(b.dataset.leaseId);
  });
}

function _setGwStatus(isOn, txt, pillId = "gw-status-pill", txtId = "gw-status-txt") {
  const pill = $(pillId);
  const pillTxt = $(txtId);
  if (pill) {
    pill.classList.toggle("on", Boolean(isOn));
    pill.classList.toggle("off", !isOn);
  }
  if (pillTxt) pillTxt.textContent = txt || (isOn ? "ONLINE" : "OFFLINE");
}

function _renderGwPool(d) {
  const poolEl = $("gw-pool-list");
  if (!poolEl) return;
  const gws = d && Array.isArray(d.gateways) ? d.gateways : [];
  poolEl.innerHTML = gws.length > 1
    ? gws.map((g) => `<div class="gw-pool-row">
        <div class="gw-pool-info">
          <code>${esc(g.url)}</code>
          <span class="muted"><b>${num(g.active_slots)}/${num(g.max_slots)}</b> · ${g.ok ? `<span class="ok">ok</span>` : `<span class="err gw-fw">OFFLINE${g.error ? " (" + esc(g.error) + ")" : ""}</span>`}</span>
        </div>
        <button type="button" class="gw-rm-btn btn-sm danger" data-gw-url="${esc(g.url)}">Remove</button>
      </div>`).join("")
    : "";
  poolEl.querySelectorAll(".gw-rm-btn").forEach((b) => {
    b.onclick = () => window.removeGwFromPool(b.dataset.gwUrl);
  });
}

function _syncGwLogsVisibility(hasLogs) {
  if ($("gw-logs-panel")) $("gw-logs-panel").classList.toggle("hidden", !hasLogs);
  if ($("gw-panels")) $("gw-panels").classList.toggle("single", !hasLogs);
}

function renderGateway() {
  const d = state.gwData;
  const relAllBtn = $("gw-rel-all-btn");
  if (!d || !d.hybrid) {
    _setGwStatus(false, "OFFLINE");
    if ($("gw-meta")) $("gw-meta").textContent = "Proxy broker offline";
    const offLs = ((d && d.leases) || []).filter((x) => x && (x.mode === "dataimpulse" || x.mode === "hybrid"));
    _renderGwLeases(offLs, "No active proxy leases.", "gw-leases");
    if (relAllBtn) relAllBtn.classList.toggle("hidden", !offLs.length);
    const offLogs = (d && Array.isArray(d.logs)) ? d.logs : [];
    _syncGwLogsVisibility(offLogs.length > 0);
    _renderGwLogs(offLogs, "gw-logs");
    scheduleMasonry();
    return;
  }
  const hyb = d.hybrid;
  const ls = (d.leases || []).filter((x) => x && (x.mode === "dataimpulse" || x.mode === "hybrid"));
  const logs = Array.isArray(d.logs) ? d.logs : [];
  const regLbl = String(hyb.region_mode || "all").toLowerCase() === "sea" ? "SEA" : "ALL REGIONS";
  const protoLbl = _normProxyProto(hyb.protocol).toUpperCase();
  const hybOn = Boolean(hyb.enabled);
  const hybLbl = !hybOn ? "PROXY OFF" : (num(hyb.max_vpn_slots, 0) < 0 ? "PURE PROXY" : "HYBRID");
  _setGwStatus(hybOn, hybLbl);
  _syncGwLogsVisibility(logs.length > 0);
  const actPx = num(hyb.active_hybrid_slots);
  const actLs = num(hyb.active_hybrid_leases);
  const totMbps = num(hyb.total_mbps);
  const limMbps = num(hyb.plan_limit_mbps);
  const rateTxt = (totMbps > 0 || limMbps > 0)
    ? ` · ${totMbps.toFixed(2)}${limMbps > 0 ? `/${Number.isInteger(limMbps) ? limMbps.toFixed(0) : limMbps.toFixed(1)}` : ""} Mbps`
    : "";
  if ($("gw-meta")) {
    $("gw-meta").textContent = `${protoLbl} · ${regLbl} · ${actPx} slots (${actLs} leases)${rateTxt}`;
  }
  if (relAllBtn) relAllBtn.classList.toggle("hidden", !ls.length);
  _renderGwLeases(ls, "No active proxy leases.", "gw-leases");
  renderHybridBox(hyb);
  _renderGwLogs(logs, "gw-logs");
  scheduleMasonry();
}

function renderVpnGateway() {
  const d = state.gwData;
  const relAllBtn = $("vpngw-rel-all-btn");
  if ($("gw-url-in") && d && d.gateway_url && document.activeElement !== $("gw-url-in")) {
    $("gw-url-in").value = d.gateway_url;
  }
  const allLs = (d && Array.isArray(d.leases)) ? d.leases : [];
  const vpnLs = allLs.filter((x) => x && x.mode !== "dataimpulse");
  if (!d || !d.ok || d.configured === false) {
    const unconf = Boolean(d && d.configured === false);
    _setGwStatus(false, unconf ? "UNCONFIGURED" : "OFFLINE", "vpngw-status-pill", "vpngw-status-txt");
    if ($("vpngw-meta")) {
      $("vpngw-meta").textContent = unconf
        ? "Gateway not configured (isi URL atau Provision VPS baru)"
        : `Gateway offline${d && d.error ? ": " + d.error : ""}`;
    }
    if ($("gw-providers")) $("gw-providers").innerHTML = "";
    _renderGwPool(d);
    _renderGwLeases(vpnLs, "No active VPN leases.", "vpngw-leases");
    if (relAllBtn) relAllBtn.classList.toggle("hidden", !vpnLs.length);
    _renderGwLogs(d && d.logs, "vpngw-logs");
    scheduleMasonry();
    return;
  }
  _setGwStatus(true, "ONLINE", "vpngw-status-pill", "vpngw-status-txt");
  const act = num(d.active_slots);
  const mx = num(d.max_slots);
  const pct = mx > 0 ? Math.round((act / mx) * 100) : 0;
  const fresh = d.fresh_configs != null ? `${num(d.fresh_configs).toLocaleString()}/${num(d.unique_configs).toLocaleString()} fresh` : "";
  const nodes = state.nodes || [];
  const anyActiveNode = nodes.some((n) => ["RUNNING", "STARTING", "ROTATING"].includes(String(n.effective_state || "").toUpperCase()));
  const orphanWarn = act > 0 && nodes.length > 0 && !anyActiveNode ? " · ⚠ All VPS IDLE (stuck lease?)" : "";
  const blkTot = num(d.waf_blocked_configs);
  const blkTag = blkTot > 0 ? ` · ${blkTot.toLocaleString()} 405blk` : "";
  if ($("vpngw-meta")) {
    $("vpngw-meta").textContent = `Slots ${act}/${mx} (${pct}%) · up ${_fmtSec(d.uptime_s)}${fresh ? " · " + fresh : ""}${blkTag}${orphanWarn}`;
  }
  const provs = d.providers || [];
  if ($("gw-providers")) {
    $("gw-providers").innerHTML = provs.map((p) => {
      const cap = num(p.cap);
      const pa = num(p.active);
      const w = cap > 0 ? Math.min(100, (pa / cap) * 100) : 0;
      const provKey = String(p.provider || "").trim().toLowerCase();
      const blk405 = num(p.blocked_405);
      const sub = (num(p.ready) > 0
        ? `fresh ${num(p.ready).toLocaleString()}/${num(p.total).toLocaleString()}`
        : (num(p.next_cd_s) > 0 ? `cd ${num(p.total).toLocaleString()} (${_fmtSec(p.next_cd_s)})` : `cd ${num(p.total).toLocaleString()}`))
        + (blk405 > 0 ? ` · 405:${blk405}` : "");
      let expHtml = `<span class="muted">exp —</span>`;
      if (num(p.expires_at) > 0) {
        const rem = num(p.rem_expire_s);
        const dt = new Date(num(p.expires_at) * 1000).toLocaleDateString("en-GB", { day: "2-digit", month: "short" });
        if (rem <= 0) {
          expHtml = `<span class="err gw-fw">EXPIRED (${esc(dt)})</span>`;
        } else if (rem <= 86400) {
          expHtml = `<span class="warn">exp ${esc(_fmtSec(rem))} (${esc(dt)})</span>`;
        } else {
          expHtml = `<span class="muted">exp ${esc(_fmtSec(rem))} (${esc(dt)})</span>`;
        }
      }
      return `<div class="kpi gw-prov-kpi">
        <div class="gw-prov-top">
          <span class="k-lbl">${esc(String(p.provider || "").toUpperCase())}</span>
          <button type="button" class="gw-exp-btn" data-prov="${esc(provKey)}">Set</button>
        </div>
        <strong>${pa}${cap > 0 ? "/" + cap : ""}</strong>
        <div class="pbar gw-pbar"><span style="width:${w.toFixed(0)}%"></span></div>
        <span class="muted gw-prov-sub">${esc(sub)}</span>
        <div class="gw-prov-exp">${expHtml}</div>
      </div>`;
    }).join("");
    document.querySelectorAll(".gw-exp-btn").forEach((b) => {
      b.onclick = () => window.setGwProviderExpiry(b.dataset.prov);
    });
  }
  if (relAllBtn) relAllBtn.classList.toggle("hidden", !vpnLs.length);
  _renderGwPool(d);
  _renderGwLeases(vpnLs, "No active VPN leases.", "vpngw-leases");
  _renderGwLogs(d.logs, "vpngw-logs");
  scheduleMasonry();
}

function _normProxyProto(v) {
  const s = String(v || "socks5").toLowerCase();
  return (s === "auto" || s === "http" || s === "https" || s === "socks5") ? s : "socks5";
}

let _hybHydrated = false;
let _hybPerNodeVpnPct = 0;
function _fmtCountryStats(cs) {
  if (!cs || typeof cs !== "object") return "";
  const entries = Object.entries(cs)
    .map(([cc, st]) => {
      const s = st && typeof st === "object" ? st : {};
      return {
        cc: String(cc || "").toUpperCase(),
        mints: num(s.mints, 0),
        rots: num(s.rotations, 0),
        e405: num(s.errors_405, 0),
      };
    })
    .filter((e) => e.cc && (e.mints > 0 || e.rots > 0 || e.e405 > 0))
    .sort((a, b) => (b.mints - a.mints) || (a.rots - b.rots) || a.cc.localeCompare(b.cc));
  if (!entries.length) return "";
  const chips = entries.map((e) => {
    const rotPart = e.rots > 0 ? ` · ${num(e.rots)}r` : "";
    const wPart = e.e405 > 0 ? `/${num(e.e405)}x405` : "";
    return `<span class="hyb-cc-chip"><b>${esc(e.cc)}</b> ${num(e.mints)}${rotPart}${wPart}</span>`;
  }).join("");
  return `<div class="hyb-country-row"><span class="muted">Regions:</span>${chips}</div>`;
}

function renderHybridBox(h) {
  const stEl = $("hyb-stats");
  if (!stEl || !h) return;
  _hybPerNodeVpnPct = Math.max(0, Math.min(100, num(h.per_node_vpn_pct, 0)));
  const usedTot = num(h.used_bytes_total);
  const txB = num(h.used_bytes_tx);
  const rxB = num(h.used_bytes_rx);
  const limGb = Number(h.quota_limit_gb || 0);
  const limTxt = limGb > 0 ? ` / ${limGb} GB (${Math.min(100, (usedTot / (limGb * 1e9)) * 100).toFixed(1)}%)` : " (unlimited)";
  const regionMode = String(h.region_mode || "all").toLowerCase() === "sea" ? "sea" : "all";
  const protocol = _normProxyProto(h.protocol);
  if ($("hyb-summary")) {
    $("hyb-summary").textContent = `Proxy Settings (${protocol.toUpperCase()} · ${num(h.proxy_count)} proxy · ${regionMode === "sea" ? "SEA" : "ALL"})`;
  }
  const isPureProxy = num(h.max_vpn_slots, 0) < 0;
  const badge = h.enabled
    ? (h.quota_exceeded
      ? `<span class="err gw-fw">QUOTA LIMIT</span>`
      : `<span class="ok gw-fw">${isPureProxy ? "PURE PROXY ON" : "HYBRID ON"}</span>`)
    : `<span class="muted gw-fw">OFF</span>`;
  const modePill = `<span class="hyb-mode-pill">${esc(protocol.toUpperCase())} · ${regionMode === "sea" ? "SEA" : "ALL REGIONS"}</span>`;
  const txMbps = num(h.tx_mbps);
  const rxMbps = num(h.rx_mbps);
  const totMbps = num(h.total_mbps, txMbps + rxMbps);
  const limMbps = Math.max(0, num(h.plan_limit_mbps, 0));
  const bwPct = num(h.bw_pct, limMbps > 0 ? (totMbps / limMbps) * 100 : 0);
  const bwCls = limMbps > 0 ? (bwPct >= 90 ? "err" : bwPct >= 75 ? "warn" : "ok") : "muted";
  const limMbpsLbl = limMbps > 0 ? ` / ${Number.isInteger(limMbps) ? limMbps.toFixed(0) : limMbps.toFixed(1)} Mbps (${bwPct.toFixed(0)}%)` : "";
  const liveLine = `Live: <b>${txMbps.toFixed(1)} + ${rxMbps.toFixed(1)} = <span class="${bwCls}">${totMbps.toFixed(2)} Mbps</span></b>${esc(limMbpsLbl)}`;
  const pList = (h.proxies_masked || []).map((x) => `<code>${esc(x)}</code>`).join(", ") || "none";
  const ccHtml = _fmtCountryStats(h.country_stats);
  stEl.innerHTML = `${badge} ${modePill} · Active Proxy: <b>${num(h.active_hybrid_slots)}</b> slots (${num(h.active_hybrid_leases)} leases) · Traffic: <b>${esc(_fmtBytes(usedTot))}</b>${esc(limTxt)} <span class="muted">(TX ${esc(_fmtBytes(txB))} / RX ${esc(_fmtBytes(rxB))})</span><br>${liveLine} · Proxies (${num(h.proxy_count)}): ${pList}${ccHtml}`;
  if (!_hybHydrated) {
    _hybHydrated = true;
    if ($("hyb-enabled")) $("hyb-enabled").checked = !!h.enabled;
    if ($("hyb-region-mode")) $("hyb-region-mode").value = regionMode;
    if ($("hyb-protocol")) $("hyb-protocol").value = protocol;
    if ($("hyb-max-vpn")) $("hyb-max-vpn").value = String(num(h.max_vpn_slots, 0));
    if ($("hyb-quota-gb")) $("hyb-quota-gb").value = String(limGb);
    if ($("hyb-plan-mbps")) $("hyb-plan-mbps").value = String(limMbps);
  }
}

window.releaseGwLease = async (leaseId) => {
  if (!leaseId || !confirm(`Release proxy lease ${leaseId.slice(0, 8)}..?`)) return;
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

if ($("gw-rel-all-btn")) {
  $("gw-rel-all-btn").onclick = async () => {
    if (!confirm("Release ALL active proxy leases?")) return;
    const btn = $("gw-rel-all-btn");
    btn.disabled = true;
    try {
      const res = await api("/api/v1/vpn/gateway/release", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ all: true, scope: "proxy" }),
      });
      $("sys-msg").textContent = `Released ${res.released_leases.length} leases (${res.released_slots} slots).`;
      await loadGateway();
    } catch (e) { alert(e.message); }
    finally { btn.disabled = false; }
  };
}

async function loadGateway() {
  if (!state.authed || state.role !== "owner") return;
  try {
    state.gwData = await api("/api/v1/vpn/gateway");
    renderGateway();
    renderVpnGateway();
    syncTraffic3D();
  } catch (_) {}
}

window.setGwProviderExpiry = async (prov) => {
  if (!prov) return;
  const raw = prompt(`Set expire untuk ${prov.toUpperCase()}:\n• Jumlah hari (contoh: 3, 7, 30)\n• Atau tanggal (YYYY-MM-DD / YYYY-MM-DD HH:MM)\n• 0 atau kosong untuk hapus`, "");
  if (raw === null) return;
  const s = raw.trim();
  const payload = { provider: prov };
  if (!s || s === "0") {
    payload.days = 0;
  } else if (/^\d+(?:\.\d+)?$/.test(s)) {
    const d = Number(s);
    if (!Number.isFinite(d) || d < 0 || d > 3650) { alert("Hari harus 0..3650"); return; }
    payload.days = d;
  } else if (/^\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?)?$/.test(s)) {
    const ms = Date.parse(s.includes("T") || s.includes(" ") ? s.replace(" ", "T") : `${s}T23:59:59`);
    if (!Number.isFinite(ms)) { alert("Format tanggal tidak valid"); return; }
    payload.expires_at = Math.round(ms / 1000);
  } else {
    alert("Input tidak valid. Masukkan angka hari (contoh 7) atau YYYY-MM-DD.");
    return;
  }
  try {
    await api("/api/v1/vpn/gateway/expiry", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    await loadGateway();
  } catch (e) { alert(e.message); }
};

if ($("vpngw-rel-all-btn")) {
  $("vpngw-rel-all-btn").onclick = async () => {
    if (!confirm("Release ALL active leases on the gateway?")) return;
    const btn = $("vpngw-rel-all-btn");
    btn.disabled = true;
    try {
      const res = await api("/api/v1/vpn/gateway/release", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ all: true, scope: "vpn" }),
      });
      $("sys-msg").textContent = `Released ${res.released_leases.length} leases (${res.released_slots} slots).`;
      await loadGateway();
    } catch (e) { alert(e.message); }
    finally { btn.disabled = false; }
  };
}

if ($("gw-switch-btn")) {
  $("gw-switch-btn").onclick = async () => {
    const u = ($("gw-url-in") && $("gw-url-in").value || "").trim();
    const t = ($("gw-tok-in") && $("gw-tok-in").value || "").trim();
    if (!u) {
      if ($("vpngw-msg")) $("vpngw-msg").textContent = "Enter new Gateway URL first.";
      return;
    }
    const btn = $("gw-switch-btn");
    btn.disabled = true;
    try {
      const res = await api("/api/v1/vpn/gateway/switch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ gateway_url: u, gateway_token: t, verify: true }),
      });
      if ($("gw-tok-in")) $("gw-tok-in").value = "";
      if ($("vpngw-msg")) $("vpngw-msg").textContent = `Switched to ${res.gateway_url} ✓`;
      await loadGateway();
    } catch (e) {
      if ($("vpngw-msg")) $("vpngw-msg").textContent = `Switch failed: ${e.message}`;
    } finally {
      btn.disabled = false;
    }
  };
}

window.removeGwFromPool = async (gwUrl) => {
  if (!gwUrl || !confirm(`Remove ${gwUrl} from gateway pool?`)) return;
  try {
    await api("/api/v1/vpn/gateway/remove", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ gateway_url: gwUrl, decommission: false }),
    });
    if ($("vpngw-msg")) $("vpngw-msg").textContent = `Removed ${gwUrl} from pool.`;
    await loadGateway();
  } catch (e) {
    if ($("vpngw-msg")) $("vpngw-msg").textContent = `Remove failed: ${e.message}`;
  }
};

if ($("gw-add-btn")) {
  $("gw-add-btn").onclick = async () => {
    const u = ($("gw-url-in") && $("gw-url-in").value || "").trim();
    const t = ($("gw-tok-in") && $("gw-tok-in").value || "").trim();
    if (!u) {
      if ($("vpngw-msg")) $("vpngw-msg").textContent = "Enter Gateway URL to add.";
      return;
    }
    const btn = $("gw-add-btn");
    btn.disabled = true;
    try {
      const res = await api("/api/v1/vpn/gateway/add", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ gateway_url: u, gateway_token: t, verify: true }),
      });
      if ($("gw-tok-in")) $("gw-tok-in").value = "";
      if ($("vpngw-msg")) $("vpngw-msg").textContent = `Pool updated (${res.count} gateways) ✓`;
      await loadGateway();
    } catch (e) {
      if ($("vpngw-msg")) $("vpngw-msg").textContent = `Add failed: ${e.message}`;
    } finally {
      btn.disabled = false;
    }
  };
}

function _readFileAsBase64(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => {
      const s = String(r.result || "");
      const idx = s.indexOf(",");
      resolve(idx >= 0 ? s.slice(idx + 1) : s);
    };
    r.onerror = () => reject(new Error("Gagal membaca file"));
    r.readAsDataURL(file);
  });
}

function _renderGwAuthList(auths) {
  const el = $("gw-auth-list");
  if (!el) return;
  const rows = Array.isArray(auths) ? auths : [];
  if (!rows.length) {
    el.innerHTML = `<span class="muted">Belum ada auth VPN aktif.</span>`;
    scheduleMasonry();
    return;
  }
  const stCls = { OK: "RUNNING", AUTH_FAILED: "ERROR", EXPIRED: "ERROR", TIMEOUT: "DROP" };
  el.innerHTML = `<div class="table-wrap" role="region" aria-label="VPN Auth List" tabindex="0">
    <table>
      <thead>
        <tr>
          <th>Folder</th>
          <th>Provider</th>
          <th>User</th>
          <th>OVPN</th>
          <th>Slot</th>
          <th>Status</th>
          <th>Expire</th>
          <th>Aksi</th>
        </tr>
      </thead>
      <tbody>${rows.map((a) => {
        const st = String(a && a.status || "UNKNOWN").toUpperCase();
        const badgeCls = stCls[st] || "IDLE";
        const expAt = num(a && a.expire_at);
        const rem = num(a && a.rem_expire_s);
        const expTxt = expAt > 0
          ? (rem <= 0 ? `<span class="err gw-fw">expired</span>` : `<span>exp ${esc(_fmtSec(rem))}</span>`)
          : `<span class="muted">—</span>`;
        const gwTag = a && a.gateway_url ? `<div class="muted gw-auth-gw">${esc(a.gateway_url)}</div>` : "";
        return `<tr>
          <td><code>${esc(a && a.name)}</code>${gwTag}</td>
          <td><b>${esc(String(a && a.provider || "").toUpperCase())}</b></td>
          <td><code>${esc(a && a.user_masked || "***")}</code></td>
          <td>${num(a && a.ovpn_count)}</td>
          <td><b>${num(a && a.active)}/${num(a && a.cap)}</b></td>
          <td><span class="badge ${badgeCls}">${esc(st)}</span></td>
          <td>${expTxt}</td>
          <td><button type="button" class="gw-auth-rm-btn btn-sm danger" data-auth-name="${esc(a && a.name)}" data-gw-url="${esc((a && a.gateway_url) || "")}">Hapus</button></td>
        </tr>`;
      }).join("")}</tbody>
    </table>
  </div>`;
  el.querySelectorAll(".gw-auth-rm-btn").forEach((b) => {
    b.onclick = async () => {
      const name = b.dataset.authName || "";
      const gwUrl = b.dataset.gwUrl || "";
      if (!name || !confirm(`Hapus auth ${name}?`)) return;
      b.disabled = true;
      try {
        await api("/api/v1/vpn/gateway/auths/remove", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ name, gateway_url: gwUrl }),
        });
        if ($("gw-auth-msg")) $("gw-auth-msg").textContent = `Auth ${name} dihapus ✓`;
        await Promise.all([loadGwAuths(), loadGateway()]);
      } catch (e) {
        if ($("gw-auth-msg")) $("gw-auth-msg").textContent = `Hapus gagal: ${e.message}`;
        b.disabled = false;
      }
    };
  });
  scheduleMasonry();
}

async function loadGwAuths() {
  if (!state.authed || state.role !== "owner" || !$("gw-auth-list")) return;
  try {
    const res = await api("/api/v1/vpn/gateway/auths");
    _renderGwAuthList(res.auths || []);
  } catch (e) {
    $("gw-auth-list").innerHTML = `<span class="err">${esc(e.message)}</span>`;
    scheduleMasonry();
  }
}

if ($("gw-auth-box")) {
  $("gw-auth-box").addEventListener("toggle", () => {
    if ($("gw-auth-box").open) loadGwAuths();
    scheduleMasonry();
  });
}

const _GW_PROV_ALIASES = {
  nordvpn: "nord",
  protonvpn: "proton",
  piavpn: "pia",
  surfsharkvpn: "surfshark",
  expressvpn: "express",
  cyberghostvpn: "cyberghost",
  hmavpn: "hma",
};

function _parseGwAuthTxt(rawText) {
  const lines = String(rawText || "").replace(/^\uFEFF/, "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  if (!lines.length) throw new Error("File .txt kosong.");
  if (lines.length % 3 !== 0) {
    throw new Error(`Format .txt harus 3 baris per akun (Provider / user / pass); terbaca ${lines.length} baris.`);
  }
  const entries = [];
  for (let i = 0; i < lines.length; i += 3) {
    const rawProv = lines[i].toLowerCase();
    const provider = _GW_PROV_ALIASES[rawProv] || rawProv;
    if (!/^[a-z0-9][a-z0-9_-]{1,20}$/.test(provider)) {
      throw new Error(`Baris ${i + 1}: provider "${lines[i]}" tidak valid.`);
    }
    entries.push({ provider, username: lines[i + 1], password: lines[i + 2] });
  }
  return entries;
}

async function _buildGwAuthOvpnPayload(files) {
  if (!files || !files.length) return {};
  const zips = files.filter((f) => f.name.toLowerCase().endsWith(".zip"));
  if (zips.length > 1 || (zips.length === 1 && files.length > 1)) {
    throw new Error("Pilih 1 file .zip saja atau file .ovpn saja.");
  }
  if (zips.length === 1) {
    return { ovpn_zip_b64: await _readFileAsBase64(zips[0]) };
  }
  return { ovpn_files: await Promise.all(files.map(async (f) => ({ name: f.name, content: await f.text() }))) };
}

if ($("gw-auth-add-btn")) {
  $("gw-auth-add-btn").onclick = async () => {
    const provider = ($("gw-auth-prov") && $("gw-auth-prov").value || "").trim().toLowerCase();
    const username = ($("gw-auth-user") && $("gw-auth-user").value || "").trim();
    const password = ($("gw-auth-pass") && $("gw-auth-pass").value || "").trim();
    const expireDays = Math.max(0, Math.min(3650, num($("gw-auth-days") && $("gw-auth-days").value, 0)));
    const txtInput = $("gw-auth-txt");
    const txtFile = txtInput && txtInput.files && txtInput.files[0] ? txtInput.files[0] : null;
    const fileInput = $("gw-auth-file");
    const files = fileInput && fileInput.files ? [...fileInput.files] : [];
    const msgEl = $("gw-auth-msg");
    if (!txtFile && (!provider || !username || !password)) {
      if (msgEl) msgEl.textContent = "Isi provider, username, dan password atau pilih file .txt.";
      return;
    }
    const btn = $("gw-auth-add-btn");
    btn.disabled = true;
    try {
      const ovpnExtra = await _buildGwAuthOvpnPayload(files);
      if (txtFile) {
        if (txtFile.size > 1024 * 1024) throw new Error("File .txt melebihi 1 MB.");
        const entries = _parseGwAuthTxt(await txtFile.text());
        let okCount = 0;
        const fails = [];
        const seededProv = new Set();
        for (let i = 0; i < entries.length; i++) {
          const ent = entries[i];
          if (msgEl) msgEl.textContent = `[${i + 1}/${entries.length}] Menambah ${ent.provider} (${ent.username})...`;
          const payload = {
            provider: ent.provider,
            username: ent.username,
            password: ent.password,
            expire_days: expireDays,
            ...(ovpnExtra && !seededProv.has(ent.provider) ? ovpnExtra : {}),
          };
          try {
            await api("/api/v1/vpn/gateway/auths/add", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(payload),
            });
            okCount++;
            seededProv.add(ent.provider);
          } catch (e) {
            fails.push(`${ent.provider}/${ent.username}: ${e.message}`);
          }
        }
        txtInput.value = "";
        if ($("gw-auth-days")) $("gw-auth-days").value = "0";
        if (fileInput) fileInput.value = "";
        if (msgEl) {
          msgEl.textContent = fails.length
            ? `Bulk: ${okCount}/${entries.length} OK · Gagal (${fails.length}): ${fails.slice(0, 3).join("; ")}${fails.length > 3 ? " ..." : ""}`
            : `Bulk selesai: ${okCount}/${entries.length} ditambahkan ✓`;
        }
        await Promise.all([loadGwAuths(), loadGateway()]);
        return;
      }

      if (msgEl) msgEl.textContent = "Memverifikasi login VPN & menambah auth...";
      const payload = { provider, username, password, expire_days: expireDays, ...ovpnExtra };
      const res = await api("/api/v1/vpn/gateway/auths/add", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if ($("gw-auth-user")) $("gw-auth-user").value = "";
      if ($("gw-auth-pass")) $("gw-auth-pass").value = "";
      if ($("gw-auth-days")) $("gw-auth-days").value = "0";
      if (fileInput) fileInput.value = "";
      if (msgEl) msgEl.textContent = `Ditambahkan: ${res.dir || provider} (${num(res.ovpn_count)} .ovpn, probe: ${res.probe || "OK"}) ✓`;
      await Promise.all([loadGwAuths(), loadGateway()]);
    } catch (e) {
      if (msgEl) msgEl.textContent = `Tambah gagal: ${e.message}`;
    } finally {
      btn.disabled = false;
    }
  };
}

if ($("gw-auth-check-btn")) {
  $("gw-auth-check-btn").onclick = async () => {
    const btn = $("gw-auth-check-btn");
    const msgEl = $("gw-auth-msg");
    btn.disabled = true;
    if (msgEl) msgEl.textContent = "Mengecek semua auth VPN (live probe)...";
    try {
      const res = await api("/api/v1/vpn/gateway/auths/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ force: true }),
      });
      const chkN = Array.isArray(res.checked) ? res.checked.length : 0;
      const rmList = (Array.isArray(res.removed) ? res.removed : []).map((x) => (typeof x === "string" ? x : (x && x.name) || "")).filter(Boolean);
      if (msgEl) msgEl.textContent = `Dicek: ${chkN}, Dihapus: ${rmList.length}${rmList.length ? ` (${rmList.join(", ")})` : ""} ✓`;
      await Promise.all([loadGwAuths(), loadGateway()]);
    } catch (e) {
      if (msgEl) msgEl.textContent = `Cek gagal: ${e.message}`;
    } finally {
      btn.disabled = false;
    }
  };
}

let gwProvPollTimer = null;
let gwProvPollInitTimer = null;
function stopGwProvPoll() {
  if (gwProvPollTimer) { clearInterval(gwProvPollTimer); gwProvPollTimer = null; }
  if (gwProvPollInitTimer) { clearTimeout(gwProvPollInitTimer); gwProvPollInitTimer = null; }
}
function startGwProvPoll() {
  stopGwProvPoll();
  const poll = async () => {
    try {
      const st = await api("/api/v1/vps/provision/vpn-gateway/logs");
      const box = $("gw-prov-log");
      if (box && st.lines && st.lines.length) {
        box.textContent = st.lines.join("\n") + "\n";
        box.scrollTop = box.scrollHeight;
      }
      if (st.status === "done" || st.status === "ok" || st.status === "error" || st.status === "idle") {
        stopGwProvPoll();
        if ($("gw-prov-btn")) $("gw-prov-btn").disabled = false;
        if (st.status === "done" || st.status === "ok") {
          if ($("vpngw-msg")) $("vpngw-msg").textContent = "Gateway provisioned & active ✓";
          await loadGateway();
        } else if (st.status === "error" && $("vpngw-msg")) {
          $("vpngw-msg").textContent = "Gateway setup failed (check log below).";
        }
      }
    } catch (_) {}
  };
  gwProvPollTimer = setInterval(poll, 1500);
  gwProvPollInitTimer = setTimeout(() => { gwProvPollInitTimer = null; poll(); }, 350);
}

if ($("gw-prov-btn")) {
  $("gw-prov-btn").onclick = async () => {
    const host = ($("gw-prov-host") && $("gw-prov-host").value || "").trim();
    const port = num($("gw-prov-port") && $("gw-prov-port").value, 22) || 22;
    const username = ($("gw-prov-user") && $("gw-prov-user").value || "root").trim() || "root";
    const maxSlots = num($("gw-prov-slots") && $("gw-prov-slots").value, 160) || 160;
    const password = ($("gw-prov-pass") && $("gw-prov-pass").value) || "";
    const privateKey = ($("gw-prov-key") && $("gw-prov-key").value) || "";
    const autoSwitch = Boolean($("gw-prov-autoswitch") && $("gw-prov-autoswitch").checked);
    if (!host) {
      if ($("vpngw-msg")) $("vpngw-msg").textContent = "Enter new Gateway VPS IP/Host first.";
      return;
    }
    if (!password.trim() && !privateKey.trim()) {
      if ($("vpngw-msg")) $("vpngw-msg").textContent = "Enter SSH Password or Private Key.";
      return;
    }
    const btn = $("gw-prov-btn");
    btn.disabled = true;
    stopGwProvPoll();
    if ($("gw-prov-log")) $("gw-prov-log").textContent = `Starting Gateway VPS setup on ${host}...\n`;
    if ($("vpngw-msg")) $("vpngw-msg").textContent = `Provisioning ${host}...`;
    try {
      await api("/api/v1/vpn/gateway/provision", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          host,
          port,
          username,
          password,
          private_key: privateKey,
          max_slots: maxSlots,
          auto_switch: autoSwitch,
        }),
      });
      if ($("gw-prov-pass")) $("gw-prov-pass").value = "";
      if ($("gw-prov-key")) $("gw-prov-key").value = "";
      startGwProvPoll();
    } catch (e) {
      if ($("gw-prov-log")) $("gw-prov-log").textContent += `ERROR: ${e.message}\n`;
      if ($("vpngw-msg")) $("vpngw-msg").textContent = `Setup failed: ${e.message}`;
      btn.disabled = false;
    }
  };
}

function _readHybridFormPayload(extra = {}) {
  const rawMaxVpn = parseInt(($("hyb-max-vpn") && $("hyb-max-vpn").value) ?? "0", 10);
  const maxVpnSlots = Number.isFinite(rawMaxVpn) ? Math.max(-1, Math.min(1000, rawMaxVpn)) : 0;
  const rawQuota = parseFloat(($("hyb-quota-gb") && $("hyb-quota-gb").value) ?? "0");
  const quotaLimitGb = Number.isFinite(rawQuota) ? Math.max(0, rawQuota) : 0;
  const rawPlanMbps = parseFloat(($("hyb-plan-mbps") && $("hyb-plan-mbps").value) ?? "0");
  const planLimitMbps = Number.isFinite(rawPlanMbps) ? Math.max(0, Math.min(10000, rawPlanMbps)) : 0;
  const regionMode = ($("hyb-region-mode") && $("hyb-region-mode").value) === "sea" ? "sea" : "all";
  const protocol = _normProxyProto($("hyb-protocol") && $("hyb-protocol").value);
  return {
    enabled: !!($("hyb-enabled") && $("hyb-enabled").checked),
    max_vpn_slots: maxVpnSlots,
    per_node_vpn_pct: _hybPerNodeVpnPct,
    quota_limit_gb: quotaLimitGb,
    plan_limit_mbps: planLimitMbps,
    region_mode: regionMode,
    protocol,
    ...extra,
  };
}

if ($("hyb-save-btn")) {
  $("hyb-save-btn").onclick = async () => {
    const btn = $("hyb-save-btn");
    btn.disabled = true;
    try {
      const payload = _readHybridFormPayload();
      const rawP = ($("hyb-proxies") && $("hyb-proxies").value || "").trim();
      if (rawP) payload.proxies_text = rawP;
      const res = await api("/api/v1/vpn/hybrid", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if ($("hyb-proxies")) $("hyb-proxies").value = "";
      _hybHydrated = false;
      renderHybridBox(res);
      const pLbl = String(res.protocol || payload.protocol || "socks5").toUpperCase();
      const rLbl = (res.region_mode || payload.region_mode) === "sea" ? "SEA" : "ALL";
      if ($("hyb-msg")) $("hyb-msg").textContent = `Proxy saved (${res.enabled ? "ON" : "OFF"}, ${res.proxy_count} proxy · ${pLbl} · ${rLbl}) ✓`;
      await loadGateway();
    } catch (e) {
      if ($("hyb-msg")) $("hyb-msg").textContent = `Save failed: ${e.message}`;
    } finally {
      btn.disabled = false;
    }
  };
}

if ($("hyb-clear-btn")) {
  $("hyb-clear-btn").onclick = async () => {
    if (!confirm("Hapus semua proxy yang tersimpan di pool?")) return;
    const btn = $("hyb-clear-btn");
    btn.disabled = true;
    try {
      const res = await api("/api/v1/vpn/hybrid", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(_readHybridFormPayload({ clear_proxies: true })),
      });
      if ($("hyb-proxies")) $("hyb-proxies").value = "";
      _hybHydrated = false;
      renderHybridBox(res);
      if ($("hyb-msg")) $("hyb-msg").textContent = "Semua proxy dihapus ✓";
      await loadGateway();
    } catch (e) {
      if ($("hyb-msg")) $("hyb-msg").textContent = `Clear failed: ${e.message}`;
    } finally {
      btn.disabled = false;
    }
  };
}

if ($("hyb-reset-btn")) {
  $("hyb-reset-btn").onclick = async () => {
    if (!confirm("Reset counter traffic proxy ke 0?")) return;
    try {
      const res = await api("/api/v1/vpn/hybrid", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reset_traffic: true }),
      });
      renderHybridBox(res);
      if ($("hyb-msg")) $("hyb-msg").textContent = "Traffic meter direset ke 0 ✓";
    } catch (e) {
      if ($("hyb-msg")) $("hyb-msg").textContent = `Reset failed: ${e.message}`;
    }
  };
}

let _vipProxyHydrated = false;
function renderVipProxy(d) {
  const stEl = $("vip-proxy-stats");
  if (!stEl || !d) return;
  const usedVps = num(d.used_vps, (state.nodes || []).length);
  const maxVps = num(d.max_vps, state.maxVps);
  const cnt = num(d.proxy_count, 0);
  const actSlots = num(d.active_slots, 0);
  const actLeases = num(d.active_leases, 0);
  const reg = String(d.region_mode || "all").toLowerCase() === "sea" ? "sea" : "all";
  const proto = _normProxyProto(d.protocol);
  const masked = (Array.isArray(d.proxies_masked) ? d.proxies_masked : []).map((x) => `<code>${esc(x)}</code>`).join(", ") || "none";
  const badge = cnt > 0
    ? `<span class="ok gw-fw">BYOP ON</span>`
    : `<span class="muted gw-fw">NO PROXY</span>`;
  const modePill = `<span class="hyb-mode-pill">${esc(proto.toUpperCase())} · ${reg === "sea" ? "SEA" : "ALL REGIONS"}</span>`;
  stEl.innerHTML = `${badge} ${modePill} · VPS: <b>${usedVps}/${maxVps}</b> · Active: <b>${actSlots}</b> slots (${actLeases} leases) · Proxies (${cnt}): ${masked}`;
  if (!_vipProxyHydrated) {
    _vipProxyHydrated = true;
    if ($("vip-proxy-region")) $("vip-proxy-region").value = reg;
    if ($("vip-proxy-protocol")) $("vip-proxy-protocol").value = proto;
  }
  scheduleMasonry();
}

async function loadVipProxy() {
  if (!state.authed || state.role === "owner") return;
  try {
    const data = await api("/api/v1/vip/proxy");
    state.vipProxyData = data;
    renderVipProxy(data);
  } catch (e) {
    if ($("vip-proxy-stats")) $("vip-proxy-stats").textContent = `Proxy status unavailable: ${e.message}`;
  }
}

if ($("vip-proxy-save-btn")) {
  $("vip-proxy-save-btn").onclick = async () => {
    const btn = $("vip-proxy-save-btn");
    const msgEl = $("vip-proxy-msg");
    const rawText = ($("vip-proxy-text") && $("vip-proxy-text").value || "").trim();
    const regionMode = ($("vip-proxy-region") && $("vip-proxy-region").value) === "sea" ? "sea" : "all";
    const protocol = _normProxyProto($("vip-proxy-protocol") && $("vip-proxy-protocol").value);
    const curCnt = num(state.vipProxyData && state.vipProxyData.proxy_count, 0);
    if (!rawText && curCnt === 0) {
      if (msgEl) msgEl.textContent = "Paste proxy lines first.";
      return;
    }
    btn.disabled = true;
    try {
      const payload = { region_mode: regionMode, protocol };
      if (rawText) payload.proxies_text = rawText;
      const res = await api("/api/v1/vip/proxy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      state.vipProxyData = res;
      if ($("vip-proxy-text")) $("vip-proxy-text").value = "";
      _vipProxyHydrated = false;
      renderVipProxy(res);
      const pLbl = String(res.protocol || protocol).toUpperCase();
      const rLbl = (res.region_mode || regionMode) === "sea" ? "SEA" : "ALL";
      if (msgEl) msgEl.textContent = `Saved (${num(res.proxy_count)} proxy · ${pLbl} · ${rLbl}) ✓`;
    } catch (e) {
      if (msgEl) msgEl.textContent = `Save failed: ${e.message}`;
    } finally {
      btn.disabled = false;
    }
  };
}

if ($("vip-proxy-clear-btn")) {
  $("vip-proxy-clear-btn").onclick = async () => {
    if (!confirm("Clear all saved personal proxies?")) return;
    const btn = $("vip-proxy-clear-btn");
    const msgEl = $("vip-proxy-msg");
    const regionMode = ($("vip-proxy-region") && $("vip-proxy-region").value) === "sea" ? "sea" : "all";
    const protocol = _normProxyProto($("vip-proxy-protocol") && $("vip-proxy-protocol").value);
    btn.disabled = true;
    try {
      const res = await api("/api/v1/vip/proxy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ clear_proxies: true, region_mode: regionMode, protocol }),
      });
      state.vipProxyData = res;
      if ($("vip-proxy-text")) $("vip-proxy-text").value = "";
      _vipProxyHydrated = false;
      renderVipProxy(res);
      if (msgEl) msgEl.textContent = "Cleared saved proxies ✓";
    } catch (e) {
      if (msgEl) msgEl.textContent = `Clear failed: ${e.message}`;
    } finally {
      btn.disabled = false;
    }
  };
}

function renderUsers() {
  const tb = $("users-tbody");
  if (!tb) return;
  const rows = state.users || [];
  if (!rows.length) {
    tb.innerHTML = '<tr><td colspan="6" class="muted">No users yet</td></tr>';
    return;
  }
  tb.innerHTML = rows.map((u) => {
    const isOwner = u.role === "owner";
    const usedVps = (state.nodes || []).filter((n) => String(n.owner_user || "") === u.username).length;
    const maxSlots = num(u.max_vpn_slots, 0);
    const ownCnt = num(u.own_proxy_count, 0);
    const vpnLbl = maxSlots === 0
      ? (ownCnt > 0 ? "BYOP" : "0 VPN (BYOP)")
      : `${maxSlots} VPN`;
    const quotas = isOwner ? `Unlimited (${usedVps} VPS)` : `${vpnLbl} / ${usedVps}/${num(u.max_vps, 0)} VPS`;
    const expTxt = u.expires_at ? new Date(num(u.expires_at) * 1000).toLocaleDateString() : "Never";
    const stCls = u.status === "active" ? "UP_TO_DATE" : "ERROR";
    const stLbl = u.status === "active" ? "Active" : "Suspended";
    const toggleLbl = u.status === "active" ? "Suspend" : "Activate";
    const acts = isOwner
      ? '<span class="muted">Owner</span>'
      : `<div class="bulk-bar">` +
        `<button type="button" class="btn-sm" data-user-act="toggle" data-username="${esc(u.username)}">${toggleLbl}</button>` +
        `<button type="button" class="btn-sm" data-user-act="slots" data-username="${esc(u.username)}">Slots</button>` +
        `<button type="button" class="btn-sm" data-user-act="pw" data-username="${esc(u.username)}">Pass</button>` +
        `<button type="button" class="btn-sm danger" data-user-act="del" data-username="${esc(u.username)}">Del</button>` +
        `</div>`;
    return `<tr>` +
      `<td><strong>${esc(u.username)}</strong></td>` +
      `<td>${esc((u.tier || u.role || "").toUpperCase())}</td>` +
      `<td>${esc(quotas)}</td>` +
      `<td><span class="badge ${stCls}">${stLbl}</span></td>` +
      `<td>${esc(expTxt)}</td>` +
      `<td>${acts}</td>` +
      `</tr>`;
  }).join("");
}

async function loadUsers() {
  if (!state.authed || state.role !== "owner") return;
  try {
    const data = await api("/api/v1/users");
    state.users = data.users || [];
    renderUsers();
    renderAll();
  } catch (_) {}
}

function renderJobs() {
  updateOutNote();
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
    if (state.authed) renderSeeker(_liveScope());
  } catch (_) {}
}

async function loadVps() {
  const reqStart = performance.now();
  const data = await api("/api/v1/vps");
  if (state.lastWsSnapAt > reqStart && (state.nodes || []).length) {
    if (data.latest_version !== undefined) state.latestVersion = data.latest_version || null;
    if (data.latest_client_version !== undefined) state.latestClientVersion = data.latest_client_version || null;
  } else {
    state.nodes = data.nodes || [];
    state.summary = data.summary || {};
    state.latestVersion = data.latest_version || null;
    state.latestClientVersion = data.latest_client_version || null;
    _syncBatchFromSnapshot();
    renderAll();
  }
  await Promise.all([loadJobs(), loadGateway(), loadUsers(), loadVipProxy(), loadFileManager(true), loadDoJobs(), loadAutoIdle(true)]);
}

function scheduleFmRefresh(delayMs = 350) {
  if (state.fmRefreshTimer) clearTimeout(state.fmRefreshTimer);
  state.fmRefreshTimer = setTimeout(() => {
    state.fmRefreshTimer = null;
    if (state.authed) loadFileManager(true);
  }, delayMs);
}

async function connectWs() {
  if (state.wsReconnectTimer) { clearTimeout(state.wsReconnectTimer); state.wsReconnectTimer = null; }
  if (state.wsPingTimer) { clearInterval(state.wsPingTimer); state.wsPingTimer = null; }
  if (state.ws) {
    const prev = state.ws;
    state.ws = null;
    try { prev.close(); } catch (_) {}
  }
  let ticket = "";
  try {
    const tokRes = await api("/api/v1/ui/ws-ticket", { method: "POST" });
    ticket = tokRes.ticket || "";
  } catch (_) {
    if (state.authed && !state.wsReconnectTimer) {
      state.wsReconnectTimer = setTimeout(() => {
        state.wsReconnectTimer = null;
        if (state.authed) connectWs();
      }, 3000);
    }
    return;
  }
  if (!state.authed || !ticket) return;
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(`${proto}//${location.host}/ws/ui?ticket=${encodeURIComponent(ticket)}`);
  state.ws = ws;
  ws.onopen = () => {
    $("ws-dot").classList.add("on");
    $("ws-label").textContent = "Live 2-Way";
    if (state.wsPingTimer) clearInterval(state.wsPingTimer);
    state.wsPingTimer = setInterval(() => {
      if (state.ws === ws && ws.readyState === 1) ws.send("ping");
    }, 25000);
  };
  ws.onclose = (ev) => {
    if (state.ws !== ws) return;
    if (state.wsPingTimer) { clearInterval(state.wsPingTimer); state.wsPingTimer = null; }
    $("ws-dot").classList.remove("on");
    if (ev && (ev.code === 4001 || ev.code === 4003)) {
      clearAuth("Session ended");
      return;
    }
    $("ws-label").textContent = state.authed ? "Reconnecting..." : "Disconnected";
    if (state.authed && !state.wsReconnectTimer) {
      state.wsReconnectTimer = setTimeout(() => {
        state.wsReconnectTimer = null;
        if (state.ws === ws && state.authed) connectWs();
      }, 3000);
    }
  };
  ws.onmessage = (ev) => {
    let msg;
    try { msg = JSON.parse(ev.data); } catch (_) { return; }
    if (msg.type === "snapshot") {
      state.lastWsSnapAt = performance.now();
      const prevMap = new Map((state.nodes || []).map((n) => [n.vps_id, n]));
      state.nodes = (msg.nodes || []).map((n) => {
        const prev = prevMap.get(n.vps_id);
        if (prev && prev.telemetry && prev.telemetry.local_inputs && n.telemetry && n.telemetry.local_inputs === undefined) {
          n.telemetry.local_inputs = prev.telemetry.local_inputs;
        }
        return n;
      });
      state.summary = msg.summary || {};
      if (msg.latest_version !== undefined) state.latestVersion = msg.latest_version;
      if (msg.latest_client_version !== undefined) state.latestClientVersion = msg.latest_client_version;
      _syncBatchFromSnapshot();
      renderAll();
    }
    else if (msg.type === "hits_added") {
      if (state.fmTab === "bank") scheduleFmRefresh(400);
      if (window.Traffic3D) window.Traffic3D.pushEvent({ kind: "hits_added", label: "Hits saved" });
    }
    else if (msg.type === "bank_updated") {
      if (state.fmTab === "bank") scheduleFmRefresh(350);
      if (window.Traffic3D) window.Traffic3D.pushEvent({ kind: "bank_updated", label: "Bank updated" });
    }
    else if (msg.type === "gen_updated") {
      loadAutoIdle(false);
      scheduleFmRefresh(250);
      if (window.Traffic3D) window.Traffic3D.pushEvent({ kind: "gen_updated", label: "Combo gen update" });
    }
    else if (msg.type === "auto_idle_updated") {
      loadAutoIdle(false);
    }
    else if (msg.type === "job_output_ready") {
      if (msg.job_id === "output.zip" && msg.vps_id) $("sys-msg").textContent = `Archive output/ for VPS ${msg.vps_id} synced ✓`;
      if (state.fmTab === "outputs" || state.fmTab === "bank") scheduleFmRefresh(350);
      if (window.Traffic3D) window.Traffic3D.pushEvent({ kind: "job_output_ready", vpsId: msg.vps_id || "", label: msg.job_id || "Output synced" });
    }
    else if (msg.type === "provision_log") {
      if (msg.vps_id === "vpn-gateway") {
        const gbox = $("gw-prov-log");
        if (gbox) {
          gbox.textContent += msg.line + "\n";
          gbox.scrollTop = gbox.scrollHeight;
        }
        return;
      }
      const pvid = msg.vps_id || state.provTarget || "setup";
      let rec = state.provActive.get(pvid);
      if (!rec) {
        rec = { status: "running", lines: [] };
        state.provActive.set(pvid, rec);
      }
      rec.lines.push(msg.line);
      if (rec.lines.length > 250) rec.lines.splice(0, rec.lines.length - 250);
      _renderProvLog();
    }
    else if (msg.type === "do_log") {
      if (msg.job_id && state.doActiveJobId && msg.job_id !== state.doActiveJobId) return;
      const dlog = $("do-log");
      if (dlog && msg.line) {
        dlog.classList.remove("hidden");
        dlog.textContent += msg.line + "\n";
        dlog.scrollTop = dlog.scrollHeight;
      }
    }
    else if (msg.type === "cmd_ack" && (msg.cmd_type === "PUT_FILE" || msg.cmd_type === "DELETE_FILE" || msg.cmd_type === "RENAME_FILE")) {
      if ($("fm-msg")) $("fm-msg").textContent = `${msg.vps_id}: ${msg.cmd_type} ${msg.ok ? "OK" : "FAILED"} (${msg.message || ""})`;
      if (msg.ok) scheduleVpsRefresh(800);
      scheduleFmRefresh(1500);
      if (window.Traffic3D) window.Traffic3D.pushEvent({ kind: "cmd_ack", vpsId: msg.vps_id || "", ok: msg.ok, label: msg.cmd_type });
    }
    else if (msg.type === "cmd_ack" && msg.cmd_type === "UPDATE_CODE") {
      const m = msg.message || (msg.ok ? "OK" : "FAILED");
      if (state.updBatch.has(msg.vps_id)) {
        state.updBatch.set(msg.vps_id, { state: msg.ok ? "ok" : "err", msg: m });
        _renderUpdBatchSummary();
      } else if ($("upd-msg")) {
        $("upd-msg").textContent = `${msg.vps_id}: ${m}`;
      }
      renderUpdateBoard();
      if (msg.ok && (!state.ws || state.ws.readyState !== 1)) scheduleVpsRefresh(2500);
      if (window.Traffic3D) window.Traffic3D.pushEvent({ kind: "cmd_ack", vpsId: msg.vps_id || "", ok: msg.ok, label: "UPDATE_CODE" });
    }
  };
}

function resetTurnstile() {
  state.turnstileToken = "";
  if (window.turnstile && state.turnstileWidgetId !== null) {
    try {
      window.turnstile.reset(state.turnstileWidgetId);
      return true;
    } catch (_) {
      state.turnstileWidgetId = null;
    }
  }
  return false;
}

function renderTurnstileWidget() {
  const wrap = $("turnstile-wrap");
  const box = $("turnstile-box");
  if (!state.turnstileEnabled || !state.turnstileSiteKey) {
    if (wrap) wrap.classList.add("hidden");
    return;
  }
  if (wrap) wrap.classList.remove("hidden");
  if (!window.turnstile || !box) return;
  if (state.turnstileWidgetId !== null && box.childElementCount > 0) {
    if (resetTurnstile()) return;
  }
  state.turnstileWidgetId = null;
  box.innerHTML = "";
  try {
    state.turnstileWidgetId = window.turnstile.render("#turnstile-box", {
      sitekey: state.turnstileSiteKey,
      theme: "dark",
      callback: (t) => {
        state.turnstileToken = t || "";
        if ($("auth-msg") && $("auth-msg").textContent.toLowerCase().includes("captcha")) {
          $("auth-msg").textContent = "";
        }
      },
      "expired-callback": () => { state.turnstileToken = ""; },
      "error-callback": (code) => {
        state.turnstileToken = "";
        if ($("auth-msg")) $("auth-msg").textContent = `Cloudflare captcha error (${code || "load"}). Reload or retry.`;
      },
    });
  } catch (err) {
    state.turnstileWidgetId = null;
    if ($("auth-msg")) $("auth-msg").textContent = `Cloudflare captcha render failed: ${err.message || err}`;
  }
}

window.__cfTurnstileReady = () => {
  if (!state.authed && state.turnstileEnabled) renderTurnstileWidget();
};

async function initTurnstile(forceReloadConfig = false) {
  try {
    if (!state.turnstileConfigLoaded || forceReloadConfig) {
      const res = await fetch("/api/v1/auth/config", { credentials: "same-origin", cache: "no-store" });
      if (res.ok) {
        const cfg = await res.json();
        state.turnstileConfigLoaded = true;
        state.turnstileEnabled = Boolean(cfg && cfg.turnstile_enabled && cfg.turnstile_site_key);
        state.turnstileSiteKey = (cfg && cfg.turnstile_site_key) || "";
      }
    }
  } catch (_) {}
  const wrap = $("turnstile-wrap");
  if (!state.turnstileEnabled) {
    if (wrap) wrap.classList.add("hidden");
    return;
  }
  if (wrap) wrap.classList.remove("hidden");
  if (window.turnstile) {
    renderTurnstileWidget();
    return;
  }
  const existing = document.getElementById("cf-turnstile-js");
  if (existing) {
    const startedAt = Number(existing.dataset.startedAt || 0);
    if (startedAt && (Date.now() - startedAt) < 8000) return;
    existing.remove();
  }
  const s = document.createElement("script");
  s.id = "cf-turnstile-js";
  s.dataset.startedAt = String(Date.now());
  s.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=__cfTurnstileReady";
  s.referrerPolicy = "strict-origin-when-cross-origin";
  s.async = true;
  s.defer = true;
  s.onload = () => { if (!state.authed) renderTurnstileWidget(); };
  s.onerror = () => {
    s.remove();
    if ($("auth-msg")) $("auth-msg").textContent = "Failed to load Cloudflare captcha (check network/adblock). Click Sign In to retry.";
  };
  document.head.appendChild(s);
}

$("auth-form").onsubmit = async (e) => {
  e.preventDefault();
  const btn = $("connect-btn");
  btn.disabled = true;
  if ($("auth-msg")) $("auth-msg").textContent = "";
  try {
    if (!state.turnstileConfigLoaded || (state.turnstileEnabled && state.turnstileWidgetId === null)) {
      await initTurnstile(!state.turnstileConfigLoaded);
    }
    if (state.turnstileEnabled && !state.turnstileToken) {
      if ($("auth-msg")) $("auth-msg").textContent = "Please complete the Cloudflare captcha";
      return;
    }
    const username = $("auth-user").value.trim();
    const password = $("auth-pass").value;
    $("auth-pass").value = "";
    const res = await fetch("/api/v1/auth/login", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password, turnstile_token: state.turnstileToken }),
    });
    if (!res.ok) {
      let msg = `${res.status}`;
      try {
        const errBody = await res.json();
        if (errBody && errBody.detail) msg = errBody.detail;
      } catch (_) {}
      throw new Error(msg);
    }
    const data = await res.json();
    state.turnstileToken = "";
    state.csrfToken = data.csrf_token || "";
    state.username = data.username || username;
    state.role = data.role || "";
    state.tier = data.tier || "";
    state.maxVpnSlots = num(data.max_vpn_slots, 0);
    state.maxVps = num(data.max_vps, 0);
    if ($("sys-msg")) $("sys-msg").textContent = "";
    setAuthUi(true);
    try { await loadVps(); } catch (le) {
      if ($("sys-msg")) $("sys-msg").textContent = `Load error: ${le.message}`;
    }
    await connectWs();
  } catch (err) {
    const needInit = !state.turnstileConfigLoaded || state.turnstileWidgetId === null || String(err.message || "").toLowerCase().includes("captcha");
    if (needInit) {
      initTurnstile(!state.turnstileConfigLoaded);
    } else {
      resetTurnstile();
    }
    if ($("auth-msg")) $("auth-msg").textContent = `Login failed: ${err.message}`;
  } finally {
    btn.disabled = false;
  }
};
$("logout-btn").onclick = async () => {
  await fetch("/api/v1/auth/logout", { method: "POST", credentials: "same-origin", headers: headers() }).catch(() => {});
  clearAuth("Disconnected");
};
document.querySelectorAll("[data-bulk-cmd]").forEach((btn) => {
  btn.onclick = () => bulkCmd(btn.dataset.bulkCmd);
});
if ($("reset-layout-btn")) {
  $("reset-layout-btn").onclick = () => {
    try { localStorage.removeItem(LAYOUT_KEY); } catch (_) {}
    applyCardLayout();
  };
}
if ($("dash-grid")) {
  const grid = $("dash-grid");
  grid.addEventListener("click", (ev) => {
    if (!state.authed) return;
    const btn = ev.target.closest("[data-card-act]");
    if (!btn) return;
    const card = btn.closest(".dash-card[data-card-id]");
    if (!card) return;
    const id = card.dataset.cardId;
    const act = btn.dataset.cardAct;
    const pref = _loadLayoutPref();
    const mob = _isMobileView();
    const order = mob ? pref.mobileOrder : pref.desktopOrder;
    const idx = order.indexOf(id);
    if (act === "span" && !mob) {
      pref.desktopSpans[id] = pref.desktopSpans[id] === 2 ? 1 : 2;
      _saveLayoutPref(pref);
      applyCardLayout();
    } else if (act === "up" && idx > 0) {
      let swapIdx = idx - 1;
      while (swapIdx >= 0) {
        const el = grid.querySelector(`.dash-card[data-card-id="${order[swapIdx]}"]`);
        if (el && !el.classList.contains("hidden")) break;
        swapIdx -= 1;
      }
      if (swapIdx >= 0) {
        [order[swapIdx], order[idx]] = [order[idx], order[swapIdx]];
        _saveLayoutPref(pref);
        applyCardLayout();
      }
    } else if (act === "down" && idx >= 0 && idx < order.length - 1) {
      let swapIdx = idx + 1;
      while (swapIdx < order.length) {
        const el = grid.querySelector(`.dash-card[data-card-id="${order[swapIdx]}"]`);
        if (el && !el.classList.contains("hidden")) break;
        swapIdx += 1;
      }
      if (swapIdx < order.length) {
        [order[idx], order[swapIdx]] = [order[swapIdx], order[idx]];
        _saveLayoutPref(pref);
        applyCardLayout();
      }
    }
  });
  grid.addEventListener("dragstart", (ev) => {
    const bar = ev.target.closest(".win-bar");
    const card = bar && bar.closest(".dash-card[data-card-id]");
    if (!state.authed || !card) { ev.preventDefault(); return; }
    dragCardId = card.dataset.cardId;
    card.classList.add("dragging");
    if (ev.dataTransfer) {
      ev.dataTransfer.effectAllowed = "move";
      ev.dataTransfer.setData("text/plain", dragCardId);
      if (ev.dataTransfer.setDragImage) ev.dataTransfer.setDragImage(card, 24, 18);
    }
  });
  grid.addEventListener("dragover", (ev) => {
    if (!state.authed || !dragCardId) return;
    const target = ev.target.closest(".dash-card[data-card-id]");
    if (!target || target.dataset.cardId === dragCardId) return;
    ev.preventDefault();
    grid.querySelectorAll(".dash-card.drop-target").forEach((el) => {
      if (el !== target) el.classList.remove("drop-target");
    });
    target.classList.add("drop-target");
  });
  grid.addEventListener("dragleave", (ev) => {
    const target = ev.target.closest(".dash-card[data-card-id]");
    if (target && !target.contains(ev.relatedTarget)) target.classList.remove("drop-target");
  });
  grid.addEventListener("drop", (ev) => {
    const target = ev.target.closest(".dash-card[data-card-id]");
    grid.querySelectorAll(".dash-card.drop-target").forEach((el) => el.classList.remove("drop-target"));
    if (!state.authed || !dragCardId || !target || target.dataset.cardId === dragCardId) return;
    ev.preventDefault();
    const pref = _loadLayoutPref();
    const mob = _isMobileView();
    const order = mob ? pref.mobileOrder : pref.desktopOrder;
    const fromIdx = order.indexOf(dragCardId);
    const toIdx = order.indexOf(target.dataset.cardId);
    if (fromIdx < 0 || toIdx < 0) return;
    order.splice(fromIdx, 1);
    order.splice(toIdx, 0, dragCardId);
    _saveLayoutPref(pref);
    applyCardLayout();
  });
  grid.addEventListener("dragend", () => {
    dragCardId = "";
    grid.querySelectorAll(".dash-card.dragging, .dash-card.drop-target").forEach((el) => {
      el.classList.remove("dragging", "drop-target");
    });
  });
  const mql = window.matchMedia("(max-width: 1080px)");
  if (mql.addEventListener) mql.addEventListener("change", () => { if (state.authed) applyCardLayout(); });
}

$("chk-all").onchange = (e) => {
  const f = (state.role === "owner" && state.vpsOwnerFilter && state.vpsOwnerFilter !== "all") ? state.vpsOwnerFilter : "";
  const list = f ? state.nodes.filter((n) => String(n.owner_user || state.username) === f) : state.nodes;
  list.forEach((n) => (e.target.checked ? state.selected.add(n.vps_id) : state.selected.delete(n.vps_id)));
  renderAll();
};

let provPollTimer = null;
let provPollInitTimer = null;
function stopProvPoll() {
  if (provPollTimer) { clearInterval(provPollTimer); provPollTimer = null; }
  if (provPollInitTimer) { clearTimeout(provPollInitTimer); provPollInitTimer = null; }
}
function _renderProvLog() {
  const box = $("prov-log");
  if (!box) return;
  const entries = [...state.provActive.entries()];
  if (!entries.length) return;
  if (entries.length === 1) {
    const [vid, rec] = entries[0];
    const body = (rec.lines && rec.lines.length) ? rec.lines.join("\n") : `Auto-setup ${vid} (${rec.status})...`;
    box.textContent = `=== ${vid} [${String(rec.status || "running").toUpperCase()}] ===\n${body}\n`;
  } else {
    box.textContent = entries.map(([vid, rec]) => {
      const tail = (rec.lines || []).slice(-12);
      const body = tail.length ? tail.join("\n") : `starting ${vid}...`;
      return `=== ${vid} [${String(rec.status || "running").toUpperCase()}] ===\n${body}`;
    }).join("\n\n") + "\n";
  }
  box.scrollTop = box.scrollHeight;
}
function startProvPoll(vids) {
  const list = Array.isArray(vids) ? vids : [vids];
  if (state.provActive.size > 16) {
    for (const [k, v] of state.provActive.entries()) {
      if (v.status !== "running") state.provActive.delete(k);
      if (state.provActive.size <= 16) break;
    }
  }
  for (const rawV of list) {
    const vid = String(rawV || "").trim();
    if (!vid) continue;
    state.provTarget = vid;
    state.provActive.set(vid, { status: "running", lines: [] });
  }
  _renderProvLog();
  stopProvPoll();
  if (typeof stopGwProvPoll === "function") stopGwProvPoll();
  const poll = async () => {
    const activeIds = [...state.provActive.entries()]
      .filter(([, rec]) => rec.status === "running")
      .map(([vid]) => vid);
    if (!activeIds.length || !state.authed) {
      stopProvPoll();
  if (typeof stopGwProvPoll === "function") stopGwProvPoll();
      return;
    }
    let newlyOk = false;
    await Promise.allSettled(activeIds.map(async (vid) => {
      const st = await api(`/api/v1/vps/provision/${encodeURIComponent(vid)}/logs`);
      const rec = state.provActive.get(vid);
      if (!rec) return;
      if (st.lines && st.lines.length) rec.lines = st.lines;
      if (st.status && st.status !== "running") {
        if (st.status === "ok" && rec.status === "running") newlyOk = true;
        rec.status = st.status;
      }
    }));
    _renderProvLog();
    if (newlyOk) loadVps().catch(() => {});
    const stillRunning = [...state.provActive.values()].some((r) => r.status === "running");
    if (!stillRunning) stopProvPoll();
  };
  provPollTimer = setInterval(poll, 1800);
  provPollInitTimer = setTimeout(() => { provPollInitTimer = null; poll(); }, 400);
}

function _syncProvBtnLabel() {
  const btn = $("prov-btn");
  if (!btn) return;
  if (state.replaceTarget) {
    btn.textContent = `Replace VPS (${state.replaceTarget})`;
  } else if (state.provQueue.length > 0) {
    const repCnt = state.provQueue.filter((q) => q.replace).length;
    if (repCnt === state.provQueue.length) btn.textContent = `Replace ${repCnt} VPS`;
    else if (repCnt > 0) btn.textContent = `Run ${state.provQueue.length} VPS (${repCnt} Replace)`;
    else btn.textContent = `Setup ${state.provQueue.length} VPS`;
  } else {
    btn.textContent = "Setup VPS";
  }
}

function _nextVpsId() {
  let maxN = 0;
  const scan = (id) => {
    const m = /^vps-(\d+)$/i.exec(String(id || "").trim());
    if (m) maxN = Math.max(maxN, Number(m[1]));
  };
  (state.nodes || []).forEach((n) => scan(n.vps_id));
  (state.provQueue || []).forEach((q) => scan(q.vps_id));
  for (const vid of state.provActive.keys()) scan(vid);
  return `vps-${maxN + 1}`;
}

function _renderProvQueue() {
  const box = $("prov-queue-box");
  if (!box) return;
  if (!state.provQueue.length || state.replaceTarget) {
    box.innerHTML = "";
    box.classList.add("hidden");
    _syncProvBtnLabel();
    return;
  }
  const repCnt = state.provQueue.filter((q) => q.replace).length;
  const hasReplace = repCnt > 0;
  const hdrTitle = repCnt === state.provQueue.length
    ? `Queued Replace (${state.provQueue.length})`
    : (hasReplace ? `Queued Setup / Replace (${state.provQueue.length})` : `Queued Setup (${state.provQueue.length})`);
  const nodeIds = (state.nodes || []).map((n) => n.vps_id);
  box.classList.remove("hidden");
  box.innerHTML =
    `<div class="row" style="align-items:center;justify-content:space-between;margin-bottom:4px;font-size:12px;gap:8px">` +
    `<strong>${hdrTitle}</strong>` +
    `<div class="row" style="align-items:center;gap:8px;margin:0">` +
    (hasReplace ? `<label class="chk" style="margin:0;font-size:12px"><input type="checkbox" id="pq-auto-resume" ${state.provQueueAutoResume ? "checked" : ""} /> Auto-resume</label>` : "") +
    `<button type="button" id="prov-queue-clear-btn" class="btn-sm">Clear</button>` +
    `</div>` +
    `</div>` +
    state.provQueue.map((it, idx) => {
      if (it.replace) {
        const opts = nodeIds.includes(it.vps_id) ? nodeIds : [it.vps_id, ...nodeIds];
        return `<div class="row" style="align-items:center;gap:6px;padding:4px 6px;border:1px solid var(--warn);border-radius:6px;margin-bottom:4px;font-size:12px;background:rgba(251,191,36,0.06)">` +
          `<span class="warn" style="font-weight:600;font-size:11px">REPLACE</span>` +
          `<select class="pq-id-sel" data-idx="${idx}" style="width:120px">${opts.map((vid) => `<option value="${esc(vid)}"${vid === it.vps_id ? " selected" : ""}>${esc(vid)}</option>`).join("")}</select>` +
          `<code style="flex:1;overflow:hidden;text-overflow:ellipsis">${esc(it.host)}</code>` +
          `<button type="button" class="btn-sm pq-rm" data-idx="${idx}" title="Remove">&times;</button>` +
          `</div>`;
      }
      return `<div class="row" style="align-items:center;gap:6px;padding:4px 6px;border:1px solid var(--border);border-radius:6px;margin-bottom:4px;font-size:12px">` +
        `<input type="text" class="pq-id" data-idx="${idx}" value="${esc(it.vps_id)}" placeholder="VPS ID" style="width:92px" />` +
        `<input type="text" class="pq-name" data-idx="${idx}" value="${esc(it.name)}" placeholder="Label" style="width:82px" />` +
        `<code style="flex:1;overflow:hidden;text-overflow:ellipsis">${esc(it.host)}</code>` +
        `<button type="button" class="btn-sm pq-rm" data-idx="${idx}" title="Remove">&times;</button>` +
        `</div>`;
    }).join("");
  _syncProvBtnLabel();
}

function _queueDropletForSetup(d) {
  if (!d || !d.ip) return;
  const useKey = !d.password || d.auth === "ssh_key";
  if (state.replaceTarget) {
    state.provUseIndukKey = useKey;
    if ($("prov-mode")) { $("prov-mode").value = "ssh"; state.provMode = "ssh"; }
    if ($("ssh-fields")) $("ssh-fields").classList.remove("hidden");
    if ($("prov-copy-btn")) $("prov-copy-btn").classList.add("hidden");
    if ($("prov-os-unix")) $("prov-os-unix").classList.add("hidden");
    if ($("prov-os-win")) $("prov-os-win").classList.add("hidden");
    if ($("prov-host")) $("prov-host").value = d.ip;
    if ($("prov-user")) $("prov-user").value = "root";
    if ($("prov-pass")) $("prov-pass").value = useKey ? "" : d.password;
    if ($("prov-key")) $("prov-key").placeholder = useKey ? "Using Induk SSH Key (auto)" : "SSH Private Key";
    return;
  }
  if (!state.provQueue.some((q) => q.host === d.ip)) {
    const vid = _nextVpsId();
    state.provQueue.push({
      vps_id: vid,
      name: vid.replace("-", ""),
      host: d.ip,
      port: 22,
      username: "root",
      password: d.password || "",
      use_induk_ssh_key: useKey,
    });
  }
  if ($("prov-mode")) { $("prov-mode").value = "ssh"; state.provMode = "ssh"; }
  if ($("ssh-fields")) $("ssh-fields").classList.remove("hidden");
  if ($("prov-copy-btn")) $("prov-copy-btn").classList.add("hidden");
  if ($("prov-os-unix")) $("prov-os-unix").classList.add("hidden");
  if ($("prov-os-win")) $("prov-os-win").classList.add("hidden");
  _renderProvQueue();
}

if ($("prov-queue-box")) {
  $("prov-queue-box").addEventListener("input", (ev) => {
    const inp = ev.target.closest("input[data-idx]");
    if (!inp) return;
    const item = state.provQueue[Number(inp.dataset.idx)];
    if (!item) return;
    if (inp.classList.contains("pq-id")) item.vps_id = inp.value.trim();
    else if (inp.classList.contains("pq-name")) item.name = inp.value.trim();
  });
  $("prov-queue-box").addEventListener("change", (ev) => {
    if (ev.target && ev.target.id === "pq-auto-resume") {
      state.provQueueAutoResume = Boolean(ev.target.checked);
      return;
    }
    const sel = ev.target && ev.target.closest ? ev.target.closest("select.pq-id-sel[data-idx]") : null;
    if (!sel) return;
    const item = state.provQueue[Number(sel.dataset.idx)];
    if (!item) return;
    const vid = sel.value.trim();
    const node = (state.nodes || []).find((n) => n.vps_id === vid);
    item.vps_id = vid;
    item.name = (node && node.name) || vid;
  });
  $("prov-queue-box").addEventListener("click", (ev) => {
    const rm = ev.target.closest(".pq-rm");
    if (rm) {
      state.provQueue.splice(Number(rm.dataset.idx), 1);
      _renderProvQueue();
      return;
    }
    if (ev.target.closest("#prov-queue-clear-btn")) {
      state.provQueue = [];
  state.provQueueAutoResume = true;
      _renderProvQueue();
    }
  });
}

function setReplaceMode(vid) {
  state.replaceTarget = vid || "";
  const bar = $("replace-bar");
  const pidEl = $("prov-id");
  const modeEl = $("prov-mode");
  if (state.replaceTarget) {
    const node = (state.nodes || []).find((n) => n.vps_id === state.replaceTarget);
    if (!modeEl.disabled) state.provMode = modeEl.value || "ssh";
    pidEl.value = state.replaceTarget;
    pidEl.readOnly = true;
    $("prov-name").value = (node && node.name) || "";
    modeEl.value = "ssh";
    modeEl.disabled = true;
    if ($("prov-owner")) {
      const own = node && node.owner_user && node.owner_user !== state.username ? node.owner_user : "";
      $("prov-owner").value = own;
      $("prov-owner").disabled = true;
    }
    $("ssh-fields").classList.remove("hidden");
    if ($("replace-label")) $("replace-label").textContent = `Replace ${state.replaceTarget}: restores saved state, output/, & last job to new VPS`;
    if (bar) bar.classList.remove("hidden");
    $("prov-btn").textContent = `Replace VPS (${state.replaceTarget})`;
    $("prov-host").scrollIntoView({ behavior: "smooth", block: "center" });
    $("prov-host").focus();
  } else {
    pidEl.readOnly = false;
    modeEl.disabled = false;
    state.provUseIndukKey = false;
    if ($("prov-key")) $("prov-key").placeholder = "SSH Private Key";
    if ($("prov-owner")) $("prov-owner").disabled = false;
    modeEl.value = state.provMode || "ssh";
    $("ssh-fields").classList.toggle("hidden", modeEl.value !== "ssh");
    if (bar) bar.classList.add("hidden");
    _renderProvQueue();
  }
}
window.startReplaceVps = (vid) => setReplaceMode(vid);
if ($("replace-cancel-btn")) $("replace-cancel-btn").onclick = () => { $("prov-id").value = ""; $("prov-name").value = ""; setReplaceMode(""); };

function showProvBootstrapOs(osKind) {
  const txt = osKind === "win" ? (state.provBootWin || "") : (state.provBootUnix || "");
  if ($("prov-log")) $("prov-log").textContent = txt;
  if ($("prov-os-unix")) $("prov-os-unix").classList.toggle("primary", osKind !== "win");
  if ($("prov-os-win")) $("prov-os-win").classList.toggle("primary", osKind === "win");
}
if ($("prov-os-unix")) $("prov-os-unix").onclick = () => showProvBootstrapOs("unix");
if ($("prov-os-win")) $("prov-os-win").onclick = () => showProvBootstrapOs("win");
$("prov-mode").onchange = (e) => {
  state.provMode = e.target.value || "ssh";
  $("ssh-fields").classList.toggle("hidden", state.provMode !== "ssh");
  if ($("prov-copy-btn")) $("prov-copy-btn").classList.add("hidden");
  if ($("prov-os-unix")) $("prov-os-unix").classList.add("hidden");
  if ($("prov-os-win")) $("prov-os-win").classList.add("hidden");
};
if ($("prov-copy-btn")) $("prov-copy-btn").onclick = async () => {
  const txt = (($("prov-log") && $("prov-log").textContent) || "").trim();
  if (!txt) return;
  let ok = false;
  try { await navigator.clipboard.writeText(txt); ok = true; }
  catch (_) {
    try {
      const r = document.createRange(); r.selectNodeContents($("prov-log"));
      const s = window.getSelection(); s.removeAllRanges(); s.addRange(r);
      ok = Boolean(document.execCommand("copy"));
    } catch (_e2) { ok = false; }
  }
  $("prov-copy-btn").textContent = ok ? "Copied ✓" : "Copy failed";
  setTimeout(() => { if ($("prov-copy-btn")) $("prov-copy-btn").textContent = "Copy Command"; }, 1800);
};
$("prov-btn").onclick = async () => {
  const isOwner = state.role === "owner";
  const repVid = isOwner ? (state.replaceTarget || "") : "";
  const mode = !isOwner ? "bootstrap" : (repVid ? "ssh" : $("prov-mode").value);
  const btn = $("prov-btn");

  if (isOwner && mode === "ssh" && !repVid && state.provQueue.length > 0) {
    const manualVid = $("prov-id").value.trim();
    const manualHost = $("prov-host") ? $("prov-host").value.trim() : "";
    if (manualVid && manualHost && !state.provQueue.some((q) => q.host === manualHost)) {
      state.provQueue.push({
        vps_id: manualVid,
        name: $("prov-name").value.trim() || manualVid,
        host: manualHost,
        port: Number($("prov-port").value || 22),
        username: $("prov-user").value.trim() || "root",
        password: $("prov-pass").value,
        private_key: $("prov-key").value,
      });
    }
    const seenIds = new Set();
    for (const q of state.provQueue) {
      const qid = (q.vps_id || "").trim();
      if (!qid) return alert("All queued VPS items must have a VPS ID.");
      if (seenIds.has(qid)) return alert(`Duplicate VPS ID in queue: ${qid}`);
      if (q.replace && !(state.nodes || []).some((n) => n.vps_id === qid)) return alert(`Target VPS not found: ${qid}`);
      seenIds.add(qid);
    }
    btn.disabled = true;
    if ($("prov-copy-btn")) $("prov-copy-btn").classList.add("hidden");
    if ($("prov-os-unix")) $("prov-os-unix").classList.add("hidden");
    if ($("prov-os-win")) $("prov-os-win").classList.add("hidden");
    const ownerUser = ($("prov-owner") && $("prov-owner").value) || "";
    const batch = [...state.provQueue];
    try {
      const settled = await Promise.allSettled(batch.map((q) => {
        const qid = q.vps_id.trim();
        if (q.replace) {
          return api(`/api/v1/vps/${encodeURIComponent(qid)}/replace`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              name: (q.name || "").trim() || qid,
              host: q.host,
              port: Number(q.port || 22),
              username: q.username || "root",
              password: q.password || "",
              private_key: q.private_key || "",
              use_induk_ssh_key: Boolean(q.use_induk_ssh_key),
              auto_resume: Boolean(state.provQueueAutoResume),
            }),
          });
        }
        return api("/api/v1/vps/provision", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            vps_id: qid,
            name: (q.name || "").trim() || qid,
            mode: "ssh",
            host: q.host,
            port: Number(q.port || 22),
            username: q.username || "root",
            password: q.password || "",
            private_key: q.private_key || "",
            use_induk_ssh_key: Boolean(q.use_induk_ssh_key),
            owner_user: ownerUser,
          }),
        });
      }));
      const launched = [];
      const remaining = [];
      settled.forEach((r, idx) => {
        const q = batch[idx];
        const qid = q.vps_id.trim();
        if (r.status === "fulfilled") {
          launched.push((r.value && r.value.vps_id) || qid);
        } else {
          remaining.push(q);
          state.provActive.set(qid, { status: "error", lines: [`ERROR: ${r.reason && r.reason.message ? r.reason.message : r.reason}`] });
        }
      });
      state.provQueue = remaining;
      _renderProvQueue();
      if (launched.length) startProvPoll(launched);
      else _renderProvLog();
      $("prov-id").value = "";
      $("prov-name").value = "";
      $("prov-host").value = "";
      $("prov-pass").value = "";
      $("prov-key").value = "";
    } finally {
      btn.disabled = false;
    }
    return;
  }

  const vid = repVid || $("prov-id").value.trim();
  const host = $("prov-host") ? $("prov-host").value.trim() : "";
  if (!vid) { $("prov-log").textContent = "ERROR: VPS ID is required (e.g. vps-4)."; return; }
  if (mode === "ssh" && !host) { $("prov-log").textContent = "ERROR: VPS IP / Host is required."; return; }
  btn.disabled = true;
  if ($("prov-copy-btn")) $("prov-copy-btn").classList.add("hidden");
  if ($("prov-os-unix")) $("prov-os-unix").classList.add("hidden");
  if ($("prov-os-win")) $("prov-os-win").classList.add("hidden");
  try {
    const url = !isOwner
      ? "/api/v1/vip/vps/bootstrap"
      : (repVid ? `/api/v1/vps/${encodeURIComponent(repVid)}/replace` : "/api/v1/vps/provision");
    const payload = !isOwner ? {
      vps_id: vid,
      name: $("prov-name").value.trim(),
    } : (repVid ? {
      name: $("prov-name").value.trim(),
      host,
      port: Number($("prov-port").value || 22),
      username: $("prov-user").value.trim() || "root",
      password: $("prov-pass").value,
      private_key: $("prov-key").value,
      use_induk_ssh_key: Boolean(state.provUseIndukKey && !$("prov-key").value.trim() && !$("prov-pass").value),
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
      use_induk_ssh_key: Boolean(state.provUseIndukKey && !$("prov-key").value.trim() && !$("prov-pass").value),
      owner_user: ($("prov-owner") && $("prov-owner").value) || "",
    });
    const res = await api(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const bUnix = res.bootstrap_unix || res.bootstrap_script || "";
    const bWin = res.bootstrap_win || res.bootstrap_windows || "";
    if (bUnix) {
      state.provBootUnix = bUnix;
      state.provBootWin = bWin;
      if ($("prov-os-unix")) $("prov-os-unix").classList.remove("hidden");
      if ($("prov-os-win")) $("prov-os-win").classList.toggle("hidden", !state.provBootWin);
      showProvBootstrapOs("unix");
      if ($("prov-copy-btn")) $("prov-copy-btn").classList.remove("hidden");
    } else {
      startProvPoll([res.vps_id || vid]);
    }
    if (repVid) setReplaceMode("");
    $("prov-id").value = "";
    $("prov-name").value = "";
    $("prov-host").value = "";
    $("prov-pass").value = "";
    $("prov-key").value = "";
  } catch (e) {
    if (mode === "ssh") {
      state.provActive.set(vid, { status: "error", lines: [`ERROR: ${e.message}`] });
      _renderProvLog();
    } else {
      $("prov-log").textContent = `ERROR: ${e.message}`;
    }
  } finally {
    btn.disabled = false;
  }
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
    await Promise.all([loadJobs()]);
  }
}

$("backup-btn").onclick = async () => {
  const btn = $("backup-btn");
  btn.disabled = true;
  try {
    await _downloadBlob("/api/v1/system/backup", {}, "induk-backup.tar.gz");
    $("sys-msg").textContent = "Full backup (.tar.gz) downloaded ✓";
  } catch (e) { alert(e.message); }
  finally { btn.disabled = false; }
};

$("restore-btn").onclick = async () => {
  const f = $("restore-file").files[0];
  if (!f) return alert("Select a backup file (.tar.gz or .db) first.");
  if (!confirm(`FULL RESTORE DATABASE from "${f.name}"?\n\nAll current data (VPS, Jobs, Valid Bank, 2FA Bank, Server Library, & Outputs) will be overwritten.`)) return;
  const btn = $("restore-btn");
  btn.disabled = true;
  try {
    $("sys-msg").textContent = `Restoring from ${f.name}...`;
    const fd = new FormData();
    fd.append("bundle", f);
    const res = await api("/api/v1/system/restore", { method: "POST", body: fd });
    $("restore-file").value = "";
    $("sys-msg").textContent = `Full Restore OK ✓ (${res.restored_nodes} VPS, ${res.restored_jobs || 0} jobs | Valid: ${res.bank_valid || 0}, 2FA: ${res.bank_2fa || 0})`;
    await Promise.all([loadVps(), loadJobs(), loadFileManager(true)]);
  } catch (e) { alert(e.message); }
  finally { btn.disabled = false; }
};

if ($("update-check-btn")) {
  $("update-check-btn").onclick = async () => {
    const btn = $("update-check-btn");
    btn.disabled = true;
    try {
      const res = await api("/api/v1/updates/check", { method: "POST" });
      if (res.latest_version !== undefined) state.latestVersion = res.latest_version;
      if (res.latest_client_version !== undefined) state.latestClientVersion = res.latest_client_version;
      renderUpdateBoard();
      if ($("upd-msg")) $("upd-msg").textContent = "Checked remote versions ✓";
    } catch (e) {
      if ($("upd-msg")) $("upd-msg").textContent = `Check failed: ${e.message}`;
    } finally {
      btn.disabled = false;
    }
  };
}
$("update-outdated-btn").onclick = () => {
  const ids = state.nodes
    .filter((n) => n.effective_state !== "OFFLINE" && _nodeVerStatus(n, _targetLatestForNode(n)).code === "OUTDATED")
    .map((n) => n.vps_id);
  triggerAgentUpdate(ids);
};
$("update-all-btn").onclick = () => {
  const ids = state.nodes.filter((n) => n.effective_state !== "OFFLINE").map((n) => n.vps_id);
  triggerAgentUpdate(ids);
};

function _fmtSecShort(sec) {
  const s = Math.max(0, Math.floor(num(sec, 0)));
  const m = Math.floor(s / 60);
  const r = s % 60;
  return m > 0 ? `${m}m${String(r).padStart(2, "0")}s` : `${r}s`;
}

function _setInputIfIdle(id, val, force) {
  const el = $(id);
  if (!el) return;
  if (force || document.activeElement !== el) el.value = String(val);
}

function _syncAutoIdleKSub() {
  const sub = $("auto-idle-k-sub");
  if (!sub) return;
  const kVal = Math.max(1, Math.min(200, Math.floor(num($("auto-idle-k") && $("auto-idle-k").value, 50))));
  sub.textContent = `${_fmtNum(kVal * 1000)} combo`;
}

if ($("auto-idle-k")) {
  $("auto-idle-k").addEventListener("input", _syncAutoIdleKSub);
}

async function loadAutoIdle(forceInputs = false) {
  if (!state.authed || state.role !== "owner" || !$("auto-loop-card")) return;
  try {
    const res = await api("/api/v1/auto-idle");
    const cfg = res.config || {};
    state.autoIdleCfg = cfg;
    const isOn = !!cfg.enabled;
    const enabledEl = $("auto-idle-enabled");
    if (enabledEl && (forceInputs || document.activeElement !== enabledEl)) enabledEl.checked = isOn;
    const kVal = Math.max(1, Math.round(num(cfg.count, 50000) / 1000));
    const minsVal = num(cfg.idle_minutes, 5);
    const defW = num(cfg.default_workers, 4);
    const defT = Math.max(1, Math.min(6, num(cfg.default_tabs, 2)));
    const defB = cfg.default_browsers !== undefined ? Math.max(0, Math.min(8, num(cfg.default_browsers, 4))) : 4;
    _setInputIfIdle("auto-idle-k", kVal, forceInputs);
    _setInputIfIdle("auto-idle-mins", minsVal, forceInputs);
    _setInputIfIdle("auto-idle-workers", defW, forceInputs);
    _setInputIfIdle("auto-idle-tabs", defT, forceInputs);
    _setInputIfIdle("auto-idle-browsers", defB, forceInputs);
    if (forceInputs || document.activeElement !== $("auto-idle-k")) _syncAutoIdleKSub();
    const skipWinEl = $("auto-idle-skip-win");
    if (skipWinEl && (forceInputs || document.activeElement !== skipWinEl)) skipWinEl.checked = cfg.skip_windows !== false;
    const pill = $("auto-idle-pill");
    if (pill) {
      pill.classList.toggle("on", isOn);
      pill.classList.toggle("off", !isOn);
    }
    if ($("auto-idle-pill-txt")) {
      $("auto-idle-pill-txt").textContent = isOn ? "AUTO-LOOP ON" : "AUTO-LOOP OFF";
    }
    if ($("auto-idle-seen")) {
      $("auto-idle-seen").textContent = `Seen DB: ${_fmtNum(num(res.seen_total, 0))}`;
    }
    if ($("auto-idle-msg")) {
      const bLbl = defB > 0 ? `${defB}b` : "auto-b";
      $("auto-idle-msg").textContent = isOn
        ? `Global: ${kVal}k combo · idle ${minsVal}m · ${defW}w · ${defT}t · ${bLbl}`
        : "Auto-Loop nonaktif";
    }
    if ($("auto-idle-timers")) {
      const chips = [];
      (res.in_flight || []).forEach((v) => {
        chips.push(`<span class="al-timer-chip running">RUN ${esc(v)}</span>`);
      });
      const track = res.idle_tracking || {};
      Object.keys(track).forEach((v) => {
        chips.push(`<span class="al-timer-chip">${esc(v)} ${esc(_fmtSecShort(track[v]))}/${minsVal}m</span>`);
      });
      (res.manual_stopped || []).forEach((v) => {
        chips.push(`<span class="al-timer-chip stopped">STOP ${esc(v)}</span>`);
      });
      $("auto-idle-timers").innerHTML = chips.length
        ? chips.join("")
        : '<span class="muted">Tidak ada VPS sedang idle timer</span>';
    }
    const tb = $("auto-idle-tbody");
    if (tb) {
      const rows = res.recent || [];
      if (!rows.length) {
        tb.innerHTML = '<tr><td colspan="5" class="muted">Belum ada riwayat Auto-Loop</td></tr>';
      } else {
        tb.innerHTML = rows.map((r) => {
          const wTxt = r.workers != null ? `${r.workers}w` : "-";
          const tTxt = r.tabs != null ? `${r.tabs}t` : "-";
          const bTxt = r.browsers === 0 ? "auto-b" : (r.browsers != null ? `${r.browsers}b` : "-");
          return `<tr>
            <td>${esc(r.vps_id)}</td>
            <td><strong>${esc(r.gen_file || "-")}</strong></td>
            <td>${esc(_fmtNum(num(r.count, 0)))}</td>
            <td><span class="al-cfg-pill">${esc(`${wTxt} · ${tTxt} · ${bTxt}`)}</span></td>
            <td class="muted">${esc(_fmtTs(r.at))}</td>
          </tr>`;
        }).join("");
      }
    }
    await loadGenCliTokens();
  } catch (_) {}
}

async function loadGenCliTokens() {
  const box = $("gen-cli-list");
  if (!box || !state.authed || state.role !== "owner") return;
  try {
    const r = await api("/api/v1/gen/tokens");
    const list = r.tokens || [];
    if (!list.length) {
      box.textContent = "Belum ada token CLI Proxy Gen.";
      return;
    }
    box.innerHTML = list.slice(0, 8).map((t) => {
      const rev = num(t.revoked_at, 0) > 0;
      const st = rev ? "REVOKED" : (num(t.expires_at, 0) > 0 && num(t.expires_at, 0) * 1000 < Date.now() ? "EXPIRED" : "ACTIVE");
      const btn = rev ? "" : ` <button type="button" class="danger gen-cli-rev-btn" data-tid="${esc(t.token_id)}" style="padding:2px 6px;font-size:11px;">Revoke</button>`;
      return `<div style="margin-top:4px;"><strong>${esc(t.label)}</strong> · <code>${esc(t.token_prefix)}</code> · ${esc(st)} · pulled ${esc(_fmtNum(num(t.total_pulled, 0)))}${btn}</div>`;
    }).join("");
    box.querySelectorAll(".gen-cli-rev-btn").forEach((b) => {
      b.onclick = async () => {
        try {
          await api(`/api/v1/gen/tokens/${encodeURIComponent(b.dataset.tid)}`, { method: "DELETE" });
          await loadGenCliTokens();
        } catch (e) {
          if ($("auto-idle-msg")) $("auto-idle-msg").textContent = `ERROR: ${e.message}`;
        }
      };
    });
  } catch (_) {}
}

if ($("gen-cli-create-btn")) {
  $("gen-cli-create-btn").onclick = async () => {
    const label = ($("gen-cli-label") && $("gen-cli-label").value.trim()) || "cli-proxy";
    const expires_days = Math.max(0, Math.min(3650, num($("gen-cli-days") && $("gen-cli-days").value, 30)));
    try {
      const r = await api("/api/v1/gen/tokens", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ label, max_count: 50000, expires_days }),
      });
      const sb = $("gen-cli-secret-box");
      if (sb && r.token && r.token.token) {
        sb.style.display = "block";
        sb.textContent = `Token (hanya tampil sekali — simpan aman!): ${r.token.token}`;
      }
      await loadGenCliTokens();
    } catch (e) {
      if ($("auto-idle-msg")) $("auto-idle-msg").textContent = `ERROR: ${e.message}`;
    }
  };
}

if ($("auto-idle-save-btn")) {
  $("auto-idle-save-btn").onclick = async () => {
    const enabled = !!($("auto-idle-enabled") && $("auto-idle-enabled").checked);
    const kVal = Math.max(1, Math.min(200, Math.floor(num($("auto-idle-k") && $("auto-idle-k").value, 50))));
    const idle_minutes = Math.max(1, Math.min(120, Math.floor(num($("auto-idle-mins") && $("auto-idle-mins").value, 5))));
    const default_workers = Math.max(1, Math.min(30, Math.floor(num($("auto-idle-workers") && $("auto-idle-workers").value, 4))));
    const default_tabs = Math.max(1, Math.min(6, Math.floor(num($("auto-idle-tabs") && $("auto-idle-tabs").value, 2))));
    const default_browsers = Math.max(0, Math.min(8, Math.floor(num($("auto-idle-browsers") && $("auto-idle-browsers").value, 4))));
    const skip_windows = !!($("auto-idle-skip-win") && $("auto-idle-skip-win").checked);
    try {
      await api("/api/v1/auto-idle", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          enabled,
          idle_minutes,
          count: kVal * 1000,
          default_workers,
          default_tabs,
          default_browsers,
          skip_windows,
        }),
      });
      await loadAutoIdle(true);
      if ($("auto-idle-msg")) $("auto-idle-msg").textContent += " · Tersimpan ✓";
    } catch (e) {
      if ($("auto-idle-msg")) $("auto-idle-msg").textContent = `ERROR: ${e.message}`;
    }
  };
}

// --- Web File Manager ---
function renderFmServer() {
  const tb = $("fm-srv-tbody");
  if (!tb) return;
  const files = state.fmServerFiles || [];
  const validSet = new Set(files.map((f) => f.name));
  state.fmSrvSelected = (state.fmSrvSelected || []).filter((n) => validSet.has(n));
  if ($("fm-srv-all")) $("fm-srv-all").checked = files.length > 0 && state.fmSrvSelected.length === files.length;
  if (!files.length) {
    tb.innerHTML = '<tr><td colspan="6" class="muted">No files in Server Library yet. Upload a .txt file or run Recheck Hits.</td></tr>';
    return;
  }
  const selSet = new Set(state.fmSrvSelected);
  tb.innerHTML = files.map((f) => `
    <tr>
      <td><input type="checkbox" class="fm-srv-chk" data-fn="${esc(f.name)}" ${selSet.has(f.name) ? "checked" : ""} /></td>
      <td><strong>${esc(f.name)}</strong></td>
      <td>${esc(_fmtBytes(f.size))}</td>
      <td>${esc(f.lines)}</td>
      <td class="muted">${esc(_fmtTs(f.mtime))}</td>
      <td><div class="bulk-bar">
        <button type="button" class="btn-sm" data-fm-act="srv-inspect" data-fn="${esc(f.name)}">Cek File</button>
        <button type="button" class="btn-sm" data-fm-act="srv-view" data-fn="${esc(f.name)}">View/Edit</button>
        <button type="button" class="btn-sm" data-fm-act="srv-dl" data-fn="${esc(f.name)}">DL</button>
        <button type="button" class="btn-sm primary" data-fm-act="srv-run" data-fn="${esc(f.name)}">Run</button>
        <button type="button" class="btn-sm" data-fm-act="srv-ren" data-fn="${esc(f.name)}">Rename</button>
        <button type="button" class="btn-sm danger" data-fm-act="srv-del" data-fn="${esc(f.name)}">Del</button>
      </div></td>
    </tr>
  `).join("");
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
        <td><div class="bulk-bar">
          <button type="button" class="btn-sm" data-fm-act="out-zip" data-fd="${esc(fd.folder)}">ZIP</button>
          <button type="button" class="btn-sm danger" data-fm-act="out-del-folder" data-fd="${esc(fd.folder)}">Delete Folder</button>
        </div></td>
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

function _readBankFilters() {
  return {
    bank_status: state.bankStatus || "valid",
    collector_buckets: [...state.bankSelCols],
    rank_groups: [...state.bankSelRanks],
    rank_basis: ($("bank-rank-basis") && $("bank-rank-basis").value) || "now",
    min_skins: Math.max(0, parseInt(($("bank-min-skins") && $("bank-min-skins").value) || "0", 10) || 0),
    require_full_info: Boolean($("bank-full-only") && $("bank-full-only").checked),
    not_banned_only: false,
    search: ($("bank-search") && $("bank-search").value.trim()) || "",
  };
}

function renderBankSummary() {
  const s = state.bankSummary;
  if (!s) return;
  if ($("bk-total")) $("bk-total").textContent = String(s.total || 0);
  if ($("bk-twofa")) $("bk-twofa").textContent = String(s.twofa_count || 0);
  if ($("bk-tab-valid")) $("bk-tab-valid").textContent = String(s.total || 0);
  if ($("bk-tab-2fa")) $("bk-tab-2fa").textContent = String(s.twofa_count || 0);
  if ($("bk-full")) $("bk-full").textContent = String(s.full_info_count || 0);
  if ($("bk-taken")) $("bk-taken").textContent = String(s.withdrawn_count || 0);
  document.querySelectorAll("[data-bank-mode]").forEach((b) => {
    b.classList.toggle("active", b.dataset.bankMode === (state.bankStatus || "valid"));
  });

  if ($("bank-col-filters")) {
    $("bank-col-filters").innerHTML = (s.collectors || []).map((c) => `
      <label class="chip">
        <input type="checkbox" class="bk-col-chk" value="${esc(c.key)}" ${state.bankSelCols.has(c.key) ? "checked" : ""} />
        <span>${esc(c.label)}</span>
        <strong class="ok">${esc(c.count)}</strong>
      </label>
    `).join("");
  }
  if ($("bank-rank-filters")) {
    $("bank-rank-filters").innerHTML = (s.ranks || []).map((r) => `
      <label class="chip">
        <input type="checkbox" class="bk-rank-chk" value="${esc(r.rank)}" ${state.bankSelRanks.has(r.rank) ? "checked" : ""} />
        <span>${esc(r.rank)}</span>
        <strong class="${r.count ? "ok" : "muted"}">${esc(r.count)}</strong>
      </label>
    `).join("");
  }
}

function _hasBankFilter(f) {
  return Boolean(
    f.collector_buckets.length || f.rank_groups.length || f.require_full_info || f.min_skins > 0 || f.search
  );
}

function _shortCol(r) {
  const raw = String(r.collector_raw || "").replace(/\s*\([^)]*\)/g, "").replace(/\s*Collector\b/i, "").trim();
  if (raw) return raw;
  const b = String(r.collector_bucket || "").replace(/^\d+_/, "").replace(/\.txt$/i, "").replace(/_/g, " ").trim();
  return b || "-";
}

function renderBankItems() {
  const tb = $("bank-tbody");
  if (!tb) return;
  const rows = state.bankItems || [];
  const total = state.bankTotal || 0;
  const page = state.bankOffset || 0;
  const pages = Math.max(1, Math.ceil(total / 10));
  if ($("bank-pager")) {
    $("bank-pager").classList.toggle("hidden", total <= 0);
    if ($("bank-page-info")) $("bank-page-info").textContent = `Page ${page + 1} / ${pages} (${total})`;
    if ($("bank-prev-btn")) $("bank-prev-btn").disabled = page <= 0;
    if ($("bank-next-btn")) $("bank-next-btn").disabled = page + 1 >= pages;
  }
  const active = _hasBankFilter(_readBankFilters());
  if (!active) {
    tb.innerHTML = '<tr><td colspan="6" class="muted">Select Collector Tier or Rank filters above to view accounts.</td></tr>';
    return;
  }
  if (!rows.length) {
    tb.innerHTML = '<tr><td colspan="6" class="muted">No accounts match selected filters.</td></tr>';
    return;
  }
  const basis = ($("bank-rank-basis") && $("bank-rank-basis").value) || "now";
  tb.innerHTML = rows.map((r, idx) => {
    const rankLbl = basis === "max" ? (r.rank_max_group || r.rank_max || "-") : (r.rank_now_group || r.rank_now || "-");
    const is2fa = r.fa_active || r.status === "2fa";
    const stHtml = is2fa
      ? '<span class="badge ERROR">2FA</span>'
      : '<span class="badge UP_TO_DATE">Valid</span>';
    const banHtml = r.not_banned ? "" : ' <span class="badge ERROR">BAN</span>';
    return `
      <tr>
        <td><code>${esc(r.upas)}</code></td>
        <td>${esc(_shortCol(r))}</td>
        <td>${esc(rankLbl)}</td>
        <td>${esc(r.skin_count)}</td>
        <td>${stHtml}${banHtml}</td>
        <td>${r.has_full_card ? `<button type="button" class="btn-sm" data-fm-act="bank-card" data-idx="${idx}" data-norm-key="${esc(r.norm_key || "")}">View</button>` : '<span class="muted">-</span>'}</td>
      </tr>
    `;
  }).join("");
}

async function loadBankItems(page = 0) {
  if (!$("bank-tbody") || !state.authed) return;
  const f = _readBankFilters();
  if (!_hasBankFilter(f)) {
    ++state.bankLoadSeq;
    state.bankTotal = 0;
    state.bankOffset = 0;
    state.bankItems = [];
    renderBankItems();
    const bankTot = state.bankStatus === "2fa" ? ((state.bankSummary && state.bankSummary.twofa_count) || 0) : ((state.bankSummary && state.bankSummary.total) || 0);
    const bankLbl = state.bankStatus === "2fa" ? "2FA Bank" : "Valid Bank";
    if ($("bank-take-note")) $("bank-take-note").textContent = `${bankLbl}: ${bankTot} accounts`;
    return;
  }
  const seq = ++state.bankLoadSeq;
  const safePage = Math.max(0, Number(page) || 0);
  const qs = new URLSearchParams();
  qs.set("bank_status", f.bank_status);
  if (f.collector_buckets.length) qs.set("collector", f.collector_buckets.join(","));
  if (f.rank_groups.length) qs.set("rank", f.rank_groups.join(","));
  qs.set("rank_basis", f.rank_basis);
  if (f.min_skins > 0) qs.set("min_skins", String(f.min_skins));
  if (f.require_full_info) qs.set("require_full_info", "true");
  if (f.search) qs.set("search", f.search);
  qs.set("limit", "10");
  qs.set("offset", String(safePage * 10));
  const res = await api(`/api/v1/bank/items?${qs.toString()}`);
  if (seq !== state.bankLoadSeq) return;
  const total = num(res.total, 0);
  const lastPage = Math.max(0, Math.ceil(total / 10) - 1);
  if (total > 0 && safePage > lastPage) return loadBankItems(lastPage);
  state.bankTotal = total;
  state.bankOffset = safePage;
  state.bankItems = res.items || [];
  renderBankItems();
  if ($("bank-take-note")) $("bank-take-note").textContent = `Matched: ${state.bankTotal} (${safePage + 1}/${Math.max(1, Math.ceil(state.bankTotal / 10))})`;
}

async function loadFileManager(silent = false) {
  if (!$("file-mgr-card") || !state.authed) return;
  const seq = ++state.fmLoadSeq;
  const tab = state.fmTab;
  try {
    if (tab === "bank") {
      const basis = ($("bank-rank-basis") && $("bank-rank-basis").value) || "now";
      const sum = await api(`/api/v1/bank/summary?rank_basis=${encodeURIComponent(basis)}&bank_status=${encodeURIComponent(state.bankStatus || "valid")}`);
      if (seq !== state.fmLoadSeq || state.fmTab !== tab) return;
      state.bankSummary = sum;
      renderBankSummary();
      await loadBankItems(state.bankOffset || 0);
    } else if (tab === "server") {
      const res = await api("/api/v1/files/server");
      if (seq !== state.fmLoadSeq || state.fmTab !== tab) return;
      state.fmServerFiles = res.files || [];
      renderFmServer();
    } else if (tab === "outputs") {
      const res = await api("/api/v1/files/outputs");
      if (seq !== state.fmLoadSeq || state.fmTab !== tab) return;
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
    if ($("fm-panel-bank")) $("fm-panel-bank").classList.toggle("hidden", state.fmTab !== "bank");
    $("fm-panel-server").classList.toggle("hidden", state.fmTab !== "server");
    $("fm-panel-outputs").classList.toggle("hidden", state.fmTab !== "outputs");
    loadFileManager(false);
  };
});

if ($("fm-refresh-btn")) $("fm-refresh-btn").onclick = () => loadFileManager(false);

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

if ($("fm-view-close")) $("fm-view-close").onclick = fmCloseViewer;
if ($("fm-view-dl")) $("fm-view-dl").onclick = async () => {
  const v = state.fmViewer;
  if (!v) return;
  try {
    if (v.kind === "server") await _downloadBlob(`/api/v1/files/server/${encodeURIComponent(v.filename)}/download`, {}, v.filename);
    else if (v.kind === "output") await _downloadBlob(`/api/v1/files/outputs/file?folder=${encodeURIComponent(v.folder)}&filename=${encodeURIComponent(v.filename)}&download=true`, {}, `${v.folder}_${v.filename}`);
    else if (v.kind === "bank_card") {
      const blob = new Blob([v.content || ""], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `bank_card_${String(v.upas || "card").replace(/[^A-Za-z0-9_.-]+/g, "_")}.txt`;
      a.style.display = "none";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
    }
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
      fmOpenViewer({ ...v, content, title: `Server: ${res.filename}`, meta: `${_fmtBytes(res.size)} · Editable` });
      await loadFileManager(true);
    }
  } catch (e) { alert(e.message); }
  finally { btn.disabled = false; }
};

if ($("file-mgr-card")) $("file-mgr-card").addEventListener("click", async (ev) => {
  const btn = ev.target.closest("[data-fm-act]");
  if (!btn || btn.disabled) return;
  const act = btn.dataset.fmAct;
  const fn = btn.dataset.fn || "";
  const vid = btn.dataset.vid || "";
  const path = btn.dataset.path || "";
  const fd = btn.dataset.fd || "";
  btn.disabled = true;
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
      await Promise.all([loadJobs()]);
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
      await Promise.all([loadFileManager(true), loadJobs()]);
    } else if (act === "out-del-folder") {
      if (!confirm(`Delete ENTIRE output folder ${fd}/ from Server & VPS?`)) return;
      const res = await api(`/api/v1/files/outputs?folder=${encodeURIComponent(fd)}`, { method: "DELETE" });
      $("fm-msg").textContent = `Deleted folder ${fd}/ (zips updated: ${res.modified_zips}, db hits deleted: ${res.deleted_hits})`;
      await Promise.all([loadFileManager(true), loadJobs()]);
    } else if (act === "bank-card") {
      const nkey = btn.dataset.normKey || "";
      const item = (nkey && (state.bankItems || []).find((x) => x.norm_key === nkey)) || (state.bankItems || [])[Number(btn.dataset.idx)];
      if (!item || !item.full_card) return;
      fmOpenViewer({
        kind: "bank_card",
        upas: item.upas,
        isNew: false,
        editable: false,
        title: `Full Info Card: ${item.upas}`,
        meta: `${item.collector_raw} · Rank Now: ${item.rank_now} · Rank Max: ${item.rank_max}`,
        content: item.full_card,
      });
    } else if (act === "srv-inspect") {
      const res = await api(`/api/v1/files/inspect?filename=${encodeURIComponent(fn)}`, { method: "POST" });
      const msg = `${fn}: total=${res.total_non_empty}, valid=${res.unique_valid_format}, dup=${res.duplicates}, bad=${res.malformed} | History: VALID=${res.overlap_valid}, 2FA=${res.overlap_otp}, INV=${res.overlap_invalid} | UNCHECKED=${res.unchecked_count}`;
      $("fm-msg").textContent = msg;
      const hasFiltered = (res.overlap_valid + res.overlap_otp + res.overlap_invalid + res.duplicates + res.malformed) > 0;
      if (hasFiltered && res.unchecked_count > 0 && res.unchecked_count < res.unique_valid_format) {
        if (confirm(`${msg}\n\nSave UNCHECKED ONLY (${res.unchecked_count} accounts) to Server Library?`)) {
          const base = fn.replace(/\.txt$/i, "").slice(0, 95);
          const sres = await api(`/api/v1/files/inspect?filename=${encodeURIComponent(fn)}&save_unchecked_as=${encodeURIComponent(`${base}_unchecked.txt`)}`, { method: "POST" });
          $("fm-msg").textContent = `Saved: ${sres.saved_unchecked} (${sres.unchecked_count} new accounts)`;
          await loadFileManager(true);
        }
      } else {
        alert(msg);
      }
    }
  } catch (e) { alert(e.message); }
  finally { btn.disabled = false; }
});

// Bank & Server Merge Event Bindings
if ($("bank-sync-btn")) $("bank-sync-btn").onclick = async () => {
  const btn = $("bank-sync-btn");
  btn.disabled = true;
  try {
    $("fm-msg").textContent = "Pulling VPS outputs -> syncing Server Bank...";
    const res = await api("/api/v1/bank/sync-backup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ vps_ids: checkedIds() }),
    });
    $("fm-msg").textContent = `Sync OK ✓ ${res.queued_vps.length} VPS | +${res.ingest.inserted} new, ${res.ingest.updated} updated | Valid: ${res.summary.total} · 2FA: ${res.summary.twofa_count || 0}`;
    await Promise.all([loadFileManager(true)]);
  } catch (e) { alert(e.message); }
  finally { btn.disabled = false; }
};

document.querySelectorAll("[data-bank-mode]").forEach((btn) => {
  btn.onclick = () => {
    state.bankStatus = btn.dataset.bankMode === "2fa" ? "2fa" : "valid";
    state.bankOffset = 0;
    loadFileManager(false);
  };
});

if ($("bank-rank-basis")) $("bank-rank-basis").onchange = () => { state.bankOffset = 0; loadFileManager(false); };
if ($("bank-filter-btn")) $("bank-filter-btn").onclick = () => loadBankItems(0).catch((e) => alert(e.message));
const _goBankPage = async (delta, btn) => {
  if (!btn) return;
  btn.disabled = true;
  try { await loadBankItems((state.bankOffset || 0) + delta); }
  catch (e) { alert(e.message); }
  finally { renderBankItems(); }
};
if ($("bank-prev-btn")) $("bank-prev-btn").onclick = () => _goBankPage(-1, $("bank-prev-btn"));
if ($("bank-next-btn")) $("bank-next-btn").onclick = () => _goBankPage(1, $("bank-next-btn"));
const _scheduleBankFilter = () => {
  if (state.bankFilterTimer) clearTimeout(state.bankFilterTimer);
  state.bankFilterTimer = setTimeout(() => { state.bankFilterTimer = null; loadBankItems(0).catch(() => {}); }, 220);
};
if ($("bank-search")) $("bank-search").addEventListener("input", _scheduleBankFilter);
if ($("bank-min-skins")) $("bank-min-skins").addEventListener("input", _scheduleBankFilter);
if ($("fm-panel-bank")) $("fm-panel-bank").addEventListener("change", (ev) => {
  if (ev.target.classList.contains("bk-col-chk")) {
    if (ev.target.checked) state.bankSelCols.add(ev.target.value);
    else state.bankSelCols.delete(ev.target.value);
    loadBankItems(0).catch(() => {});
  } else if (ev.target.classList.contains("bk-rank-chk")) {
    if (ev.target.checked) state.bankSelRanks.add(ev.target.value);
    else state.bankSelRanks.delete(ev.target.value);
    loadBankItems(0).catch(() => {});
  } else if (ev.target.id === "bank-full-only") {
    loadBankItems(0).catch(() => {});
  }
});

if ($("bk-col-amateur-world")) $("bk-col-amateur-world").onclick = () => {
  state.bankSelCols = new Set([
    "01_world_collector.txt", "02_mega_collector.txt", "03_exalted_collector.txt",
    "04_renowned_collector.txt", "05_expert_collector.txt", "06_seasoned_collector.txt",
    "07_junior_collector.txt", "08_amateur_collector.txt",
  ]);
  renderBankSummary();
  loadBankItems(0).catch(() => {});
};
if ($("bk-col-all")) $("bk-col-all").onclick = () => {
  state.bankSelCols = new Set(((state.bankSummary && state.bankSummary.collectors) || []).map((c) => c.key));
  renderBankSummary();
  loadBankItems(0).catch(() => {});
};
if ($("bk-col-none")) $("bk-col-none").onclick = () => {
  state.bankSelCols.clear();
  renderBankSummary();
  loadBankItems(0).catch(() => {});
};
if ($("bk-rank-mythic")) $("bk-rank-mythic").onclick = () => {
  state.bankSelRanks = new Set(["Mythical Immortal", "Mythical Glory", "Mythical Honor", "Mythic"]);
  renderBankSummary();
  loadBankItems(0).catch(() => {});
};
if ($("bk-rank-all")) $("bk-rank-all").onclick = () => {
  state.bankSelRanks = new Set(((state.bankSummary && state.bankSummary.ranks) || []).map((r) => r.rank));
  renderBankSummary();
  loadBankItems(0).catch(() => {});
};
if ($("bk-rank-none")) $("bk-rank-none").onclick = () => {
  state.bankSelRanks.clear();
  renderBankSummary();
  loadBankItems(0).catch(() => {});
};

async function _execBankWithdraw(format) {
  const rawQty = ($("bank-take-qty") && $("bank-take-qty").value) || "0";
  if (Number(rawQty) < 0) return alert("Qty cannot be negative.");
  const btns = ["bank-take-preview-btn", "bank-take-dl-btn"].map((id) => $(id)).filter(Boolean);
  btns.forEach((b) => { b.disabled = true; });
  try {
    const f = _readBankFilters();
    const limit = Math.max(0, parseInt(rawQty, 10) || 0);
    const pre = await api("/api/v1/bank/withdraw", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...f, limit, format: "zip", dry_run: true }),
    });
    if (!pre.count) return alert("No accounts in Bank match current filters.");
    if (format === "preview") {
      $("bank-take-note").textContent = `Ready: ${pre.count}/${pre.total_matching} (${pre.with_full_info} Full Info) · Sample: ${pre.sample.slice(0, 5).map((x) => x.upas).join(", ")}`;
      return;
    }
    if (!confirm(`Download ZIP (upas + full_info): ${pre.count} accounts (${pre.with_full_info} Full Info)?\n\nWARNING: Withdrawn accounts are permanently removed from Bank & server archives.`)) return;
    const dlRes = await _downloadBlob(
      "/api/v1/bank/withdraw",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ...f, limit, format: "zip", dry_run: false }) },
      "bank_withdraw.zip"
    );
    const taken = dlRes.headers.get("x-bank-withdrawn-count") || String(pre.count);
    const fullCnt = dlRes.headers.get("x-bank-full-count") || String(pre.with_full_info);
    $("fm-msg").textContent = `Bank Take -> ZIP ✓ (${taken} upas, ${fullCnt} full info removed)`;
    await Promise.all([loadFileManager(true), loadJobs()]);
  } finally {
    btns.forEach((b) => { b.disabled = false; });
  }
}

if ($("bank-take-preview-btn")) $("bank-take-preview-btn").onclick = () => _execBankWithdraw("preview").catch((e) => alert(e.message));
if ($("bank-take-dl-btn")) $("bank-take-dl-btn").onclick = () => _execBankWithdraw("zip").catch((e) => alert(e.message));

function _syncBankRcMode() {
  const isUp = ($("bank-rc-preset") && $("bank-rc-preset").value) === "upload";
  if ($("bank-rc-source")) $("bank-rc-source").classList.toggle("hidden", isUp);
  if ($("bank-rc-pick-btn")) $("bank-rc-pick-btn").classList.toggle("hidden", !isUp);
  if ($("bank-rc-note")) {
    if (!isUp) {
      $("bank-rc-note").textContent = "";
    } else if (state.bankRcUpload) {
      $("bank-rc-note").textContent = `${state.bankRcUpload.name} (${state.bankRcUpload.lines.toLocaleString()} lines) — removes matching accounts from DB until recheck returns Valid/2FA`;
    } else {
      $("bank-rc-note").textContent = "Choose a .txt file (removes matching accounts from DB; Valid & 2FA re-enter, Banned/Invalid discarded)";
    }
  }
}

if ($("bank-rc-preset")) $("bank-rc-preset").onchange = _syncBankRcMode;
if ($("bank-rc-pick-btn")) $("bank-rc-pick-btn").onclick = () => { if ($("bank-rc-file")) $("bank-rc-file").click(); };
if ($("bank-rc-file")) $("bank-rc-file").onchange = async (ev) => {
  const f = ev.target.files && ev.target.files[0];
  if (!f) return;
  const text = await f.text();
  const lines = text.split(/\r?\n/).filter((ln) => ln.trim()).length;
  state.bankRcUpload = { name: f.name, text, lines };
  if ($("bank-rc-pick-btn")) $("bank-rc-pick-btn").textContent = f.name.length > 20 ? `${f.name.slice(0, 17)}...` : f.name;
  _syncBankRcMode();
};

if ($("bank-rc-run-btn")) $("bank-rc-run-btn").onclick = async () => {
  const preset = ($("bank-rc-preset") && $("bank-rc-preset").value) || "amateur_to_world";
  if (preset === "upload" && (!state.bankRcUpload || !state.bankRcUpload.text.trim())) {
    if ($("bank-rc-file")) $("bank-rc-file").click();
    return;
  }
  const targets = checkedIds();
  if (!targets.length) return alert("Check at least 1 VPS in VPS Progress List to run Recheck.");
  if ($("bank-min-skins") && Number($("bank-min-skins").value || "0") < 0) return alert("Min Skins cannot be negative.");
  const btn = $("bank-rc-run-btn");
  btn.disabled = true;
  try {
    const f = _readBankFilters();
    const source = ($("bank-rc-source") && $("bank-rc-source").value) || "bank";
    const opts = _readRunOpts();
    const payload = {
      bank_status: f.bank_status,
      preset,
      source,
      rank_basis: f.rank_basis,
      ...(preset === "upload" ? {
        combo_text: state.bankRcUpload.text,
        upload_name: state.bankRcUpload.name,
      } : {}),
      ...(preset === "custom" ? {
        collector_buckets: f.collector_buckets,
        rank_groups: f.rank_groups,
        min_skins: f.min_skins,
        require_full_info: f.require_full_info,
        search: f.search,
      } : {}),
      vps_ids: targets,
      workers: opts.workers,
      two_tab: opts.two_tab,
      args: opts.args,
    };
    const pre = await api("/api/v1/bank/recheck", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...payload, dry_run: true }),
    });
    if (!pre.count) return alert(preset === "upload" ? "No valid user:pass combos found in uploaded file." : "No accounts match selected recheck preset/filters.");
    const desc = preset === "upload"
      ? `upload=${state.bankRcUpload.name} (removes from DB & Withdrawn; Valid/2FA re-enter, Banned/Invalid discarded)`
      : `${f.bank_status === "2fa" ? "2FA Bank" : "Valid Bank"}, ${preset}, source=${source}`;
    if (!confirm(`Recheck ${pre.count} accounts [${desc}] on ${targets.length} VPS (${targets.join(", ")})?\n\nFile: ${pre.filename}\nOutput Folder: ${pre.output_name}`)) return;
    const res = await api("/api/v1/bank/recheck", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...payload, dry_run: false }),
    });
    $("fm-msg").textContent = preset === "upload"
      ? `Upload recheck ${res.job.job_id} started on ${res.job.queued.length} VPS (${res.count} accounts, cleared ${res.removed_bank || 0} bank / ${res.removed_withdrawn || 0} withdrawn -> ${res.output_name})`
      : `Recheck job ${res.job.job_id} started on ${res.job.queued.length} VPS (${res.count} accounts -> ${res.output_name})`;
    await Promise.all([loadJobs(), loadFileManager(true)]);
  } catch (e) { alert(e.message); }
  finally { btn.disabled = false; }
};

if ($("bank-clear-btn")) $("bank-clear-btn").onclick = async () => {
  const bs = state.bankStatus || "valid";
  const lbl = bs === "2fa" ? "2FA Bank" : "Valid Bank";
  if (!confirm(`Clear active stock in ${lbl}? (Withdrawn ledger stays intact so old VPS accounts are not re-ingested.)`)) return;
  const clrAll = confirm("Also clear Withdrawn ledger? (OK = reset ledger too, Cancel = clear active Bank stock only)");
  try {
    const res = await api(`/api/v1/bank?include_withdrawn=${clrAll ? "true" : "false"}&bank_status=${encodeURIComponent(bs)}`, { method: "DELETE" });
    $("fm-msg").textContent = `${lbl} cleared: ${res.bank_items} items (${res.bank_withdrawn} ledger entries)`;
    await loadFileManager(true);
  } catch (e) { alert(e.message); }
};

if ($("fm-panel-server")) $("fm-panel-server").addEventListener("change", (ev) => {
  if (ev.target.id === "fm-srv-all") {
    state.fmSrvSelected = ev.target.checked ? (state.fmServerFiles || []).map((f) => f.name) : [];
    document.querySelectorAll(".fm-srv-chk").forEach((c) => { c.checked = ev.target.checked; });
  } else if (ev.target.classList.contains("fm-srv-chk")) {
    const fn = ev.target.dataset.fn;
    if (!fn) return;
    if (ev.target.checked) {
      if (!state.fmSrvSelected.includes(fn)) state.fmSrvSelected.push(fn);
    } else {
      state.fmSrvSelected = state.fmSrvSelected.filter((x) => x !== fn);
    }
    const files = state.fmServerFiles || [];
    if ($("fm-srv-all")) $("fm-srv-all").checked = files.length > 0 && state.fmSrvSelected.length === files.length;
  }
});

async function _execSrvMerge(mode) {
  const btns = ["fm-srv-merge-btn", "fm-srv-sub-btn"].map((id) => $(id)).filter(Boolean);
  btns.forEach((b) => { b.disabled = true; });
  try {
    const domSet = new Set([...document.querySelectorAll(".fm-srv-chk:checked")].map((c) => c.dataset.fn).filter(Boolean));
    const checked = (state.fmSrvSelected || []).filter((fn) => domSet.has(fn));
    domSet.forEach((fn) => { if (!checked.includes(fn)) checked.push(fn); });
    if (checked.length < 2) return alert("Check at least 2 files in Server Library.");
    let defName = "merged_combo.txt";
    if (mode === "subtract") {
      const stem = `diff_${checked[0]}`.replace(/\.txt$/i, "").slice(0, 96);
      defName = `${stem}.txt`;
    }
    const outName = prompt(`Output filename for ${mode.toUpperCase()} (${checked.join(", ")}):`, defName);
    if (!outName || !outName.trim()) return;
    const res = await api("/api/v1/files/server/merge", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ filenames: checked, output_name: outName.trim(), mode, dedup: true }),
    });
    $("fm-msg").textContent = `${mode.toUpperCase()} OK -> ${res.filename} (${res.lines} lines)`;
    await loadFileManager(true);
  } finally {
    btns.forEach((b) => { b.disabled = false; });
  }
}
if ($("fm-srv-merge-btn")) $("fm-srv-merge-btn").onclick = () => _execSrvMerge("merge").catch((e) => alert(e.message));
if ($("fm-srv-sub-btn")) $("fm-srv-sub-btn").onclick = () => _execSrvMerge("subtract").catch((e) => alert(e.message));

if ($("vps-owner-filter")) {
  $("vps-owner-filter").onchange = () => {
    state.vpsOwnerFilter = $("vps-owner-filter").value || "all";
    state.lastVpsRenderKey = "";
    if (state.vpsOwnerFilter !== "all") {
      const visSet = new Set(state.nodes.filter((n) => String(n.owner_user || state.username) === state.vpsOwnerFilter).map((n) => n.vps_id));
      for (const id of [...state.selected]) {
        if (!visSet.has(id)) state.selected.delete(id);
      }
    }
    renderAll();
  };
}

function _renderDoDroplets(job) {
  const resEl = $("do-result");
  const msgEl = $("do-msg");
  const logEl = $("do-log");
  const copyAllBtn = $("do-copy-all-btn");
  const useAllBtn = $("do-use-all-btn");
  const repAllBtn = $("do-replace-all-btn");
  if (!resEl) return;
  if (job && job.job_id) state.doActiveJobId = job.job_id;
  const drops = (job && job.droplets) || [];
  state.doLastDroplets = drops;
  if (msgEl) {
    const stTxt = job ? String(job.status || "").toUpperCase() : "";
    const relayTxt = job && job.relay_vps_id ? ` · via ${job.relay_vps_id}` : "";
    const errTxt = job && job.error ? ` · ${job.error}` : "";
    msgEl.textContent = `${job && job.account_email ? job.account_email + " · " : ""}${stTxt} (${drops.length} droplet)${relayTxt}${errTxt}`;
  }
  if (logEl && job && Array.isArray(job.logs) && job.logs.length) {
    logEl.classList.remove("hidden");
    logEl.textContent = job.logs.join("\n") + "\n";
    logEl.scrollTop = logEl.scrollHeight;
  }
  if (!drops.length) {
    resEl.innerHTML = "";
    if (copyAllBtn) copyAllBtn.classList.add("hidden");
    if (useAllBtn) useAllBtn.classList.add("hidden");
    if (repAllBtn) repAllBtn.classList.add("hidden");
    return;
  }
  const hasIps = drops.some((d) => d.ip);
  if (copyAllBtn) copyAllBtn.classList.toggle("hidden", !hasIps);
  if (useAllBtn) useAllBtn.classList.toggle("hidden", !hasIps);
  if (repAllBtn) repAllBtn.classList.toggle("hidden", !hasIps);
  resEl.innerHTML = drops.map((d, idx) => {
    const ipTxt = d.ip || "creating...";
    const authBadge = d.password ? `<code>root</code> / <code>${esc(d.password)}</code>` : `<code>root</code> (SSH Key)`;
    const repTag = d.replace_status ? ` · <span class="muted">replace ${d.replace_vps ? esc(d.replace_vps) + ": " : ""}${esc(d.replace_status)}</span>` : "";
    return `<div class="row" style="align-items:center;justify-content:space-between;padding:4px 6px;border:1px solid var(--border);border-radius:6px;margin-bottom:4px;font-size:12px">` +
      `<div><strong>${esc(d.name)}</strong> · <code>${esc(ipTxt)}</code> · ${authBadge} <span class="muted">(${esc(d.status)})</span>${repTag}</div>` +
      `<div class="bulk-bar">` +
      `<button type="button" class="btn-sm do-copy-one" data-idx="${idx}">Copy</button>` +
      `<button type="button" class="btn-sm do-use-one" data-idx="${idx}" ${d.ip ? "" : "disabled"}>Use</button>` +
      `</div></div>`;
  }).join("");
}

if ($("do-result")) {
  $("do-result").addEventListener("click", async (ev) => {
    const btn = ev.target.closest("button[data-idx]");
    if (!btn) return;
    const d = (state.doLastDroplets || [])[Number(btn.dataset.idx)];
    if (!d) return;
    if (btn.classList.contains("do-copy-one")) {
      const txt = d.password ? `${d.ip || "-"} | root | ${d.password}` : `ssh root@${d.ip || "-"}`;
      const ok = await _copyText(txt);
      btn.textContent = ok ? "Copied ✓" : "Fail";
      setTimeout(() => { btn.textContent = "Copy"; }, 1500);
    } else if (btn.classList.contains("do-use-one") && d.ip) {
      _queueDropletForSetup(d);
      btn.textContent = state.replaceTarget ? "Filled ✓" : "Queued ✓";
      setTimeout(() => { btn.textContent = "Use"; }, 1200);
    }
  });
}

if ($("do-use-all-btn")) {
  $("do-use-all-btn").onclick = () => {
    const ready = (state.doLastDroplets || []).filter((d) => d.ip);
    if (!ready.length) return;
    if (state.replaceTarget) setReplaceMode("");
    ready.forEach((d) => _queueDropletForSetup(d));
    $("do-use-all-btn").textContent = `Queued ${ready.length} ✓`;
    setTimeout(() => { if ($("do-use-all-btn")) $("do-use-all-btn").textContent = "Use All"; }, 1500);
  };
}

if ($("do-replace-all-btn")) {
  $("do-replace-all-btn").onclick = () => {
    const ready = (state.doLastDroplets || []).filter((d) => d.ip);
    if (!ready.length) return;
    const selSet = new Set(checkedIds());
    const targets = (state.nodes || []).filter((n) => selSet.has(n.vps_id)).map((n) => n.vps_id);
    if (!targets.length) {
      alert("Centang dulu VPS yang mau di-replace di tabel VPS Nodes.");
      return;
    }
    if (state.replaceTarget) setReplaceMode("");
    const qHosts = new Set(state.provQueue.map((q) => q.host));
    const qIds = new Set(state.provQueue.map((q) => q.vps_id));
    const availDrops = ready.filter((d) => !qHosts.has(d.ip));
    const availTargets = targets.filter((vid) => !qIds.has(vid));
    const pairCnt = Math.min(availDrops.length, availTargets.length);
    if (!pairCnt) {
      if ($("do-msg")) $("do-msg").textContent = "Semua droplet / VPS terpilih sudah ada di antrean.";
      return;
    }
    for (let i = 0; i < pairCnt; i++) {
      const d = availDrops[i];
      const vid = availTargets[i];
      const node = (state.nodes || []).find((n) => n.vps_id === vid);
      state.provQueue.push({
        vps_id: vid,
        name: (node && node.name) || vid,
        host: d.ip,
        port: 22,
        username: "root",
        password: d.password || "",
        use_induk_ssh_key: !d.password || d.auth === "ssh_key",
        replace: true,
      });
    }
    if ($("prov-mode")) { $("prov-mode").value = "ssh"; state.provMode = "ssh"; }
    if ($("ssh-fields")) $("ssh-fields").classList.remove("hidden");
    if ($("prov-copy-btn")) $("prov-copy-btn").classList.add("hidden");
    if ($("prov-os-unix")) $("prov-os-unix").classList.add("hidden");
    if ($("prov-os-win")) $("prov-os-win").classList.add("hidden");
    _renderProvQueue();
    if ($("prov-queue-box")) $("prov-queue-box").scrollIntoView({ behavior: "smooth", block: "center" });
    if (availDrops.length !== availTargets.length && $("do-msg")) {
      $("do-msg").textContent = `Dipasangkan ${pairCnt} replace (${availDrops.length} droplet vs ${availTargets.length} VPS terpilih).`;
    }
    $("do-replace-all-btn").textContent = `Queued ${pairCnt} Replace ✓`;
    setTimeout(() => { if ($("do-replace-all-btn")) $("do-replace-all-btn").textContent = "Replace Selected"; }, 1600);
  };
}

if ($("do-copy-all-btn")) {
  $("do-copy-all-btn").onclick = async () => {
    const lines = (state.doLastDroplets || []).map((d) => d.password ? `${d.ip || "-"} | root | ${d.password}` : `ssh root@${d.ip || "-"}`).join("\n");
    if (!lines) return;
    const ok = await _copyText(lines);
    $("do-copy-all-btn").textContent = ok ? "Copied All ✓" : "Fail";
    setTimeout(() => { if ($("do-copy-all-btn")) $("do-copy-all-btn").textContent = "Copy All"; }, 1500);
  };
}

function _parseDoTokensInput() {
  const raw = ($("do-token") && $("do-token").value) || "";
  const seen = new Set();
  const out = [];
  for (const part of raw.split(/[\r\n,]+/)) {
    const t = part.trim();
    if (t && !seen.has(t)) {
      seen.add(t);
      out.push(t);
    }
  }
  return out;
}

const _CLOUD_PRESETS = {
  digitalocean: {
    label: "DO",
    full: "DigitalOcean",
    unit: "droplet",
    delay: "300",
    prefix: "sgp-4c8g-intel",
    placeholder: "DO API Token (1 per baris, bisa multi akun dop_v1_...)",
    regions: [["sgp1", "sgp1 (Singapore)"], ["nyc1", "nyc1 (New York)"], ["sfo3", "sfo3 (San Francisco)"], ["lon1", "lon1 (London)"], ["fra1", "fra1 (Frankfurt)"], ["ams3", "ams3 (Amsterdam)"]],
    sizes: [["s-4vcpu-8gb-intel", "Intel Premium 4c/8G"], ["s-4vcpu-8gb", "Regular 4c/8G"], ["s-2vcpu-4gb-intel", "Intel Premium 2c/4G"], ["s-8vcpu-16gb-intel", "Intel Premium 8c/16G"]],
    images: [["ubuntu-22-04-x64", "Ubuntu 22.04 x64"], ["ubuntu-24-04-x64", "Ubuntu 24.04 x64"]],
  },
  linode: {
    label: "Linode",
    full: "Linode",
    unit: "instance",
    delay: "15",
    prefix: "linode-ded-4c8g",
    placeholder: "Linode Personal Access Token (1 per baris)",
    regions: [["ap-south", "ap-south (Singapore)"], ["sg-sin-2", "sg-sin-2 (Singapore 2)"], ["id-cgk", "id-cgk (Jakarta)"], ["jp-osa", "jp-osa (Osaka)"], ["jp-tyo-3", "jp-tyo-3 (Tokyo 3)"], ["ap-southeast", "ap-southeast (Sydney)"]],
    sizes: [["g6-dedicated-4", "Dedicated 4c/8G ($72/mo)"], ["g6-dedicated-8", "Dedicated 8c/16G ($144/mo)"], ["g6-standard-4", "Shared 4c/8G ($48/mo)"], ["g6-standard-8", "Shared 8c/16G ($96/mo)"]],
    images: [["linode/ubuntu22.04", "Ubuntu 22.04 LTS"], ["linode/ubuntu24.04", "Ubuntu 24.04 LTS"]],
  },
};

function _getCloudProvider() {
  const v = ($("do-provider") && $("do-provider").value) || "digitalocean";
  return _CLOUD_PRESETS[v] ? v : "digitalocean";
}

function _fillSelect(el, opts) {
  if (!el) return;
  el.innerHTML = opts.map(([val, lbl], i) => `<option value="${esc(val)}"${i === 0 ? " selected" : ""}>${esc(lbl)}</option>`).join("");
}

function _applyCloudProviderUI() {
  const cfg = _CLOUD_PRESETS[_getCloudProvider()];
  _fillSelect($("do-region"), cfg.regions);
  _fillSelect($("do-size"), cfg.sizes);
  _fillSelect($("do-image"), cfg.images);
  if ($("do-prefix")) $("do-prefix").value = cfg.prefix;
  if ($("do-token")) $("do-token").placeholder = cfg.placeholder;
  if (!state.doDelayManual && $("do-delay")) $("do-delay").value = cfg.delay;
  state.doChecked = null;
  _syncDoBtn();
}

function _syncDoBtn() {
  const btn = $("do-create-btn");
  const cntEl = $("do-count");
  if (!btn) return;
  const cfg = _CLOUD_PRESETS[_getCloudProvider()];
  const chk = state.doChecked;
  if (!chk) {
    btn.textContent = "Check Quota";
    btn.disabled = false;
    if (cntEl) cntEl.max = "50";
    return;
  }
  if (chk.remaining !== null && chk.remaining <= 0) {
    btn.textContent = "Quota Penuh (0 Sisa)";
    btn.disabled = true;
    if (cntEl) cntEl.max = "1";
    return;
  }
  const rem = chk.remaining;
  if (chk.tokenCount > 1) {
    btn.textContent = rem !== null ? `Create ${cfg.label} (${chk.tokenCount} Akun Acak · Sisa ${rem})` : `Create ${cfg.label} (${chk.tokenCount} Akun Acak)`;
  } else {
    btn.textContent = rem !== null ? `Create ${cfg.label} Instances (Sisa ${rem})` : `Create ${cfg.label} Instances`;
  }
  btn.disabled = false;
  if (cntEl && rem !== null) {
    const cap = Math.min(50, rem);
    cntEl.max = String(cap);
    if (num(cntEl.value, 1) > cap) cntEl.value = String(cap);
  }
}

if ($("do-provider")) {
  $("do-provider").addEventListener("change", _applyCloudProviderUI);
}

if ($("do-delay")) {
  const _markDelayManual = () => { state.doDelayManual = true; };
  $("do-delay").addEventListener("input", _markDelayManual);
  $("do-delay").addEventListener("change", _markDelayManual);
}

if ($("do-token")) {
  $("do-token").addEventListener("input", () => {
    state.doChecked = null;
    if (!state.doDelayManual && $("do-delay")) {
      $("do-delay").value = _CLOUD_PRESETS[_getCloudProvider()].delay;
    }
    _syncDoBtn();
  });
}

function _startDoPoll(jid, remainingAfter = undefined) {
  if (!jid || !state.authed) return;
  if (state.doPollTimer) { clearTimeout(state.doPollTimer); state.doPollTimer = null; }
  state.doActiveJobId = jid;
  const btn = $("do-create-btn");
  if (btn) btn.disabled = true;
  const pollDo = async () => {
    if (!state.authed) { _syncDoBtn(); return; }
    try {
      const st = await api(`/api/v1/do/jobs/${encodeURIComponent(jid)}`);
      if (!state.authed) { _syncDoBtn(); return; }
      _renderDoDroplets(st);
      if (st.status === "running") {
        state.doPollTimer = setTimeout(pollDo, 2000);
      } else {
        state.doPollTimer = null;
        if (st.status === "done" && state.doChecked && remainingAfter !== undefined) {
          state.doChecked.remaining = remainingAfter;
        } else if (st.status !== "done") {
          state.doChecked = null;
        }
        _syncDoBtn();
      }
    } catch (err) {
      if ($("do-msg")) $("do-msg").textContent = `DO poll error: ${err.message}`;
      state.doPollTimer = null;
      state.doChecked = null;
      _syncDoBtn();
    }
  };
  pollDo();
}

async function loadDoJobs() {
  if (!state.authed || state.role !== "owner") return;
  if (state.doPollTimer || (state.doLastDroplets && state.doLastDroplets.length)) return;
  try {
    const res = await api("/api/v1/do/jobs");
    const jobs = res.jobs || [];
    if (!jobs.length) return;
    const latest = jobs[0];
    _renderDoDroplets(latest);
    if (latest.status === "running") _startDoPoll(latest.job_id);
  } catch (_) {}
}

if ($("do-create-btn")) {
  $("do-create-btn").onclick = async () => {
    const provider = _getCloudProvider();
    const cfg = _CLOUD_PRESETS[provider];
    const tokens = _parseDoTokensInput();
    if (!tokens.length) return alert(`Enter ${cfg.full} API Token.`);
    const tokenKey = `${provider}\n${tokens.join("\n")}`;
    const btn = $("do-create-btn");
    if (!state.doChecked || state.doChecked.tokenKey !== tokenKey) {
      btn.disabled = true;
      btn.textContent = "Checking...";
      if ($("do-msg")) $("do-msg").textContent = `Checking ${cfg.full} quota (${tokens.length} token)...`;
      try {
        const relay_vps_id = ($("do-relay") && $("do-relay").value) || "auto";
        const res = await api("/api/v1/do/check", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ provider, tokens, relay_vps_id }),
        });
        const tCnt = res.token_count || tokens.length;
        const relayTag = res.relay_vps_id ? ` · via ${res.relay_vps_id}` : "";
        state.doChecked = {
          tokenKey,
          tokenCount: tCnt,
          accounts: res.accounts || [],
          remaining: res.remaining === undefined ? null : res.remaining,
          limit: res.droplet_limit || 0,
          existing: res.existing_count || 0,
          reserved: res.reserved_in_flight || 0,
          email: res.account_email || "",
        };
        const limTxt = res.droplet_limit ? `${res.existing_count}/${res.droplet_limit}` : `${res.existing_count}/∞`;
        const pendTxt = res.reserved_in_flight ? ` (+${res.reserved_in_flight} pending)` : "";
        const remTxt = res.remaining === null || res.remaining === undefined ? "∞" : String(res.remaining);
        if ($("do-msg")) {
          $("do-msg").textContent = tCnt > 1
            ? `[${cfg.label}] ${tCnt} akun · ${limTxt} ${cfg.unit}${pendTxt} · Sisa ${remTxt} (acak antar akun)${relayTag}`
            : `[${cfg.label}] ${res.account_email || "-"} · ${limTxt} ${cfg.unit}${pendTxt} · Sisa ${remTxt}${relayTag}`;
        }
      } catch (e) {
        state.doChecked = null;
        if ($("do-msg")) $("do-msg").textContent = `ERROR: ${e.message}`;
      } finally {
        _syncDoBtn();
      }
      return;
    }
    if (state.doChecked.remaining !== null && state.doChecked.remaining <= 0) {
      _syncDoBtn();
      return;
    }
    const count = Math.floor(num($("do-count") && $("do-count").value, 1));
    const delay_s = Math.max(0, Math.min(1800, Math.floor(num($("do-delay") && $("do-delay").value, Number(cfg.delay)))));
    const relay_vps_id = ($("do-relay") && $("do-relay").value) || "auto";
    const auto_replace = !!($("do-auto-replace") && $("do-auto-replace").checked);
    const replace_delay_s = Math.max(0, Math.min(1800, Math.floor(num($("do-replace-delay") && $("do-replace-delay").value, 180))));
    const region = ($("do-region") && $("do-region").value) || cfg.regions[0][0];
    const size = ($("do-size") && $("do-size").value) || cfg.sizes[0][0];
    const image = ($("do-image") && $("do-image").value) || cfg.images[0][0];
    const prefix = ($("do-prefix") && $("do-prefix").value.trim()) || cfg.prefix;
    if (count < 1 || count > 50) return alert("Count must be 1..50.");
    if (state.doChecked.remaining !== null && count > state.doChecked.remaining) {
      return alert(`Sisa quota hanya ${state.doChecked.remaining} ${cfg.unit}.`);
    }
    btn.disabled = true;
    state.doActiveJobId = "";
    if (state.doPollTimer) { clearTimeout(state.doPollTimer); state.doPollTimer = null; }
    const acctTxt = tokens.length > 1 ? ` across ${tokens.length} accounts (random)` : "";
    const delayTxt = count > 1 && delay_s > 0 ? `, jeda ~${delay_s}s` : "";
    if ($("do-msg")) $("do-msg").textContent = `[${cfg.label}] Creating ${count} ${cfg.unit}(s)${acctTxt} (${size} in ${region}${delayTxt})...`;
    if ($("do-log")) {
      $("do-log").classList.remove("hidden");
      $("do-log").textContent = `[${cfg.label}] Starting ${count} ${cfg.unit}(s)${acctTxt} (${size} in ${region}${delayTxt})...\n`;
    }
    if ($("do-result")) $("do-result").innerHTML = "";
    try {
      const res = await api("/api/v1/do/create", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ provider, tokens, count, region, size, image, name_prefix: prefix, delay_s, relay_vps_id, auto_replace, replace_delay_s }),
      });
      _startDoPoll(res.job_id, res.remaining_after);
    } catch (e) {
      if ($("do-msg")) $("do-msg").textContent = `ERROR: ${e.message}`;
      if ($("do-log")) {
        $("do-log").classList.remove("hidden");
        $("do-log").textContent += `ERROR: ${e.message}\n`;
      }
      state.doChecked = null;
      _syncDoBtn();
    }
  };
}

if ($("user-new-tier")) {
  $("user-new-tier").onchange = () => {
    const t = $("user-new-tier").value;
    if (t === "vip20") {
      if ($("user-new-slots")) $("user-new-slots").value = "20";
      if ($("user-new-vps")) $("user-new-vps").value = "4";
    } else if (t === "vip40") {
      if ($("user-new-slots")) $("user-new-slots").value = "40";
      if ($("user-new-vps")) $("user-new-vps").value = "8";
    } else if (t === "vip_byop") {
      if ($("user-new-slots")) $("user-new-slots").value = "0";
      if ($("user-new-vps") && num($("user-new-vps").value, 0) < 1) $("user-new-vps").value = "4";
    } else if (t === "custom" && $("user-new-slots")) {
      $("user-new-slots").focus();
    }
  };
}
const _syncTierFromSlots = () => {
  if (!$("user-new-tier") || !$("user-new-slots") || !$("user-new-vps")) return;
  const s = num($("user-new-slots").value, 0);
  const v = num($("user-new-vps").value, 0);
  if (s === 20 && v === 4) $("user-new-tier").value = "vip20";
  else if (s === 40 && v === 8) $("user-new-tier").value = "vip40";
  else if (s === 0) $("user-new-tier").value = "vip_byop";
  else $("user-new-tier").value = "custom";
};
if ($("user-new-slots")) $("user-new-slots").addEventListener("input", _syncTierFromSlots);
if ($("user-new-vps")) $("user-new-vps").addEventListener("input", _syncTierFromSlots);

if ($("user-create-btn")) {
  $("user-create-btn").onclick = async () => {
    const uname = ($("user-new-name") && $("user-new-name").value.trim()) || "";
    const pw = ($("user-new-pass") && $("user-new-pass").value) || "";
    const tierRaw = ($("user-new-tier") && $("user-new-tier").value) || "vip20";
    const apiTier = tierRaw === "vip_byop" ? "custom" : tierRaw;
    const rawSlots = $("user-new-slots") ? $("user-new-slots").value : "";
    const defSlots = tierRaw === "vip40" ? 40 : (tierRaw === "vip_byop" ? 0 : 20);
    const slots = Math.floor(num(rawSlots === "" ? defSlots : rawSlots, defSlots));
    const vpsLim = Math.floor(num($("user-new-vps") && $("user-new-vps").value, tierRaw === "vip40" ? 8 : 4));
    const days = Number(($("user-new-days") && $("user-new-days").value) || 0);
    if (!uname || pw.length < 8) return alert("Enter a valid username and password (min 8 chars).");
    if (slots < 0 || slots > 500 || vpsLim < 1 || vpsLim > 500) return alert("VPN Slots must be 0..500 and Max VPS must be 1..500.");
    if (slots > 0 && slots < vpsLim * 5) return alert(`Minimal 5 slot VPN per VPS (${vpsLim} VPS butuh minimal ${vpsLim * 5} slot VPN), atau 0 untuk BYOP.`);
    const btn = $("user-create-btn");
    btn.disabled = true;
    try {
      const res = await api("/api/v1/users", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: uname,
          password: pw,
          tier: apiTier,
          max_vpn_slots: slots,
          max_vps: vpsLim,
          expires_days: days,
        }),
      });
      if ($("user-new-name")) $("user-new-name").value = "";
      if ($("user-new-pass")) $("user-new-pass").value = "";
      const vpnTxt = res.user.max_vpn_slots === 0 ? "BYOP" : `${res.user.max_vpn_slots} VPN`;
      if ($("user-msg")) $("user-msg").textContent = `Created ${res.user.username} (${vpnTxt} / ${res.user.max_vps} VPS)`;
      await loadUsers();
    } catch (e) {
      alert(e.message);
    } finally {
      btn.disabled = false;
    }
  };
}
if ($("users-tbody")) {
  $("users-tbody").addEventListener("click", async (ev) => {
    const btn = ev.target.closest("[data-user-act]");
    if (!btn) return;
    const uname = btn.dataset.username || "";
    const act = btn.dataset.userAct || "";
    if (!uname) return;
    const target = (state.users || []).find((u) => u.username === uname);
    try {
      if (act === "toggle" && target) {
        const nextSt = target.status === "active" ? "suspended" : "active";
        await api(`/api/v1/users/${encodeURIComponent(uname)}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ status: nextSt }),
        });
        if ($("user-msg")) $("user-msg").textContent = `${uname}: ${nextSt}`;
        await loadUsers();
      } else if (act === "slots" && target) {
        const curSlots = num(target.max_vpn_slots, 20);
        const curVps = num(target.max_vps, 5);
        const ns = prompt(`Max VPN Slots for ${uname} (0-500, 0 = BYOP):`, String(curSlots));
        if (ns === null) return;
        const nv = prompt(`Max VPS Nodes for ${uname} (1-500):`, String(curVps));
        if (nv === null) return;
        const slotsVal = Math.floor(Number(ns));
        const vpsVal = Math.floor(Number(nv));
        if (!Number.isFinite(slotsVal) || slotsVal < 0 || slotsVal > 500 || !Number.isFinite(vpsVal) || vpsVal < 1 || vpsVal > 500) {
          return alert("VPN Slots must be 0..500 and Max VPS must be 1..500.");
        }
        if (slotsVal > 0 && slotsVal < vpsVal * 5) {
          return alert(`Minimal 5 slot VPN per VPS (${vpsVal} VPS butuh minimal ${vpsVal * 5} slot VPN), atau 0 untuk BYOP.`);
        }
        await api(`/api/v1/users/${encodeURIComponent(uname)}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ tier: "custom", max_vpn_slots: slotsVal, max_vps: vpsVal }),
        });
        if ($("user-msg")) $("user-msg").textContent = slotsVal === 0 ? `Updated ${uname}: BYOP (0 VPN) / ${vpsVal} VPS` : `Updated ${uname}: ${slotsVal} VPN / ${vpsVal} VPS`;
        await loadUsers();
      } else if (act === "pw") {
        const npw = prompt(`New password for ${uname} (min 8 chars):`);
        if (!npw) return;
        await api(`/api/v1/users/${encodeURIComponent(uname)}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ password: npw }),
        });
        if ($("user-msg")) $("user-msg").textContent = `Password updated for ${uname}`;
      } else if (act === "del") {
        if (!confirm(`Delete VIP user "${uname}"?`)) return;
        await api(`/api/v1/users/${encodeURIComponent(uname)}`, { method: "DELETE" });
        if ($("user-msg")) $("user-msg").textContent = `Deleted ${uname}`;
        await loadVps();
      }
    } catch (e) {
      alert(e.message);
    }
  });
}

(async () => {
  try {
    sessionStorage.removeItem("muse_ui_token");
    sessionStorage.removeItem("muse_ui_user");
  } catch (_) {}
  setAuthUi(false);
  const cfgPromise = fetch("/api/v1/auth/config", { credentials: "same-origin", cache: "no-store" })
    .then((r) => (r.ok ? r.json() : null))
    .then((cfg) => {
      if (cfg) {
        state.turnstileConfigLoaded = true;
        state.turnstileEnabled = Boolean(cfg.turnstile_enabled && cfg.turnstile_site_key);
        state.turnstileSiteKey = cfg.turnstile_site_key || "";
      }
    })
    .catch(() => {});
  try {
    const res = await fetch("/api/v1/auth/me", { credentials: "same-origin", cache: "no-store" });
    if (res.ok) {
      const me = await res.json();
      state.csrfToken = me.csrf_token || "";
      state.username = me.username || "";
      state.role = me.role || "";
      state.tier = me.tier || "";
      state.maxVpnSlots = num(me.max_vpn_slots, 0);
      state.maxVps = num(me.max_vps, 0);
      setAuthUi(true);
      try { await loadVps(); } catch (le) {
        if ($("sys-msg")) $("sys-msg").textContent = `Load error: ${le.message}`;
      }
      await connectWs();
    } else {
      await cfgPromise;
      await initTurnstile();
    }
  } catch (_) {
    await cfgPromise;
    await initTurnstile();
  }
})();
setInterval(() => {
  if (!state.authed || document.hidden || state.pollInFlight || state.role !== "owner") return;
  state.pollInFlight = true;
  loadGateway().finally(() => { state.pollInFlight = false; });
}, 5000);
