/* Flat 2D Real-Time System Traffic Topology (zero external dependencies, CSP-safe) */
(() => {
  "use strict";

  const MAX_PARTICLES = 120;
  const MAX_FEED = 6;

  const COL = {
    induk: "#2dd4bf",
    gateway: "#60a5fa",
    target: "#a78bfa",
    vault: "#34d399",
    proton: "#818cf8",
    surfshark: "#2dd4bf",
    running: "#34d399",
    drop: "#fbbf24",
    starting: "#38bdf8",
    idle: "#94a3b8",
    error: "#f87171",
    offline: "#475569",
    waf: "#c084fc",
    valid: "#34d399",
    otp: "#fbbf24",
  };

  function safeNum(v, d = 0) {
    const n = Number(v);
    return Number.isFinite(n) ? n : d;
  }

  function clamp(v, lo, hi) {
    return v < lo ? lo : (v > hi ? hi : v);
  }

  function hexRgba(hex, alpha) {
    const h = String(hex || "#94a3b8").replace("#", "");
    if (h.length !== 6) return `rgba(148,163,184,${alpha})`;
    const r = parseInt(h.slice(0, 2), 16) || 0;
    const g = parseInt(h.slice(2, 4), 16) || 0;
    const b = parseInt(h.slice(4, 6), 16) || 0;
    return `rgba(${r},${g},${b},${alpha})`;
  }

  function fmtTime() {
    const d = new Date();
    const p = (x) => String(x).padStart(2, "0");
    return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  }

  function mk(tag, cls, txt) {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    if (txt !== undefined && txt !== null) el.textContent = String(txt);
    return el;
  }

  function clearEl(el) {
    while (el && el.firstChild) el.removeChild(el.firstChild);
  }

  function drawRoundedRect(ctx, x, y, w, h, r) {
    const rr = Math.min(r, w * 0.5, h * 0.5);
    ctx.beginPath();
    ctx.moveTo(x + rr, y);
    ctx.lineTo(x + w - rr, y);
    ctx.quadraticCurveTo(x + w, y, x + w, y + rr);
    ctx.lineTo(x + w, y + h - rr);
    ctx.quadraticCurveTo(x + w, y + h, x + w - rr, y + h);
    ctx.lineTo(x + rr, y + h);
    ctx.quadraticCurveTo(x, y + h, x, y + h - rr);
    ctx.lineTo(x, y + rr);
    ctx.quadraticCurveTo(x, y, x + rr, y);
    ctx.closePath();
  }

  const S = {
    mounted: false,
    canvas: null,
    ctx: null,
    stage: null,
    inspector: null,
    feedEl: null,
    summaryEl: null,
    pauseBtn: null,
    ro: null,
    io: null,
    rafId: 0,
    lastFrameMs: 0,
    lastRenderMs: 0,
    animTime: 0,
    visible: true,
    docVisible: true,
    userPaused: false,
    reducedMotion: false,
    w: 800,
    h: 360,
    dpr: 1,

    selectedId: "",
    hoveredId: "",
    hitBoxes: [],

    role: "",
    nodes: [],
    summary: {},
    gwData: null,
    genJobs: [],
    prevSnap: new Map(),

    topoNodes: [],
    nodeById: new Map(),
    roads: [],
    particles: [],
    flashes: new Map(),
    feed: [],
    ambientAccum: 0,
  };

  function isActiveVps(n) {
    const st = String((n && n.effective_state) || "OFFLINE").toUpperCase();
    return st === "RUNNING" || st === "STARTING" || st === "ROTATING";
  }

  function vpsColor(n) {
    const st = String((n && n.effective_state) || "OFFLINE").toUpperCase();
    if (st === "RUNNING") return COL.running;
    if (st === "STARTING" || st === "ROTATING") return COL.starting;
    if (st === "IDLE") return COL.idle;
    if (st === "ERROR") return COL.error;
    return COL.offline;
  }

  function pushFeed(kind, vpsId, label) {
    S.feed.unshift({ ts: fmtTime(), kind, vpsId: vpsId || "system", label: String(label || "") });
    if (S.feed.length > MAX_FEED) S.feed.length = MAX_FEED;
    renderFeed();
  }

  function renderFeed() {
    if (!S.feedEl) return;
    clearEl(S.feedEl);
    if (!S.feed.length) {
      S.feedEl.appendChild(mk("span", "t3d-feed-empty", "Waiting for live system traffic..."));
      return;
    }
    for (const item of S.feed) {
      const chip = mk("span", `t3d-feed-item t3d-k-${item.kind || "info"}`);
      chip.appendChild(mk("span", "t3d-feed-ts", item.ts));
      chip.appendChild(mk("strong", "t3d-feed-src", item.vpsId));
      chip.appendChild(mk("span", "t3d-feed-msg", item.label));
      S.feedEl.appendChild(chip);
    }
  }

  function flashNode(id, color, power = 1.0) {
    if (!id) return;
    const prev = S.flashes.get(id);
    S.flashes.set(id, { color, power: Math.max(power, prev ? prev.power : 0) });
  }

  function spawnParticle(fromId, toId, color, opts = {}) {
    if (S.reducedMotion) return;
    if (S.particles.length >= MAX_PARTICLES) S.particles.shift();
    if (!S.nodeById.has(fromId) || !S.nodeById.has(toId)) return;
    S.particles.push({
      fromId,
      toId,
      t: safeNum(opts.t, 0),
      speed: clamp(safeNum(opts.speed, 0.78), 0.25, 2.5),
      curve: safeNum(opts.curve, 0),
      size: clamp(safeNum(opts.size, 3.1), 1.8, 7.0),
      color: color || COL.induk,
      glow: Boolean(opts.glow),
    });
  }

  function rebuildTopology() {
    const topo = [];
    const byId = new Map();
    const roads = [];

    const s = S.summary || {};
    const nodes = Array.isArray(S.nodes) ? S.nodes : [];
    const gw = S.role === "owner" ? S.gwData : null;
    const activeGen = (S.genJobs || []).filter((j) => j && (j.status === "queued" || j.status === "running")).length;
    const totalLiveProxies = nodes.reduce((acc, n) => acc + Math.max(0, safeNum(n && n.telemetry && n.telemetry.vpn && n.telemetry.vpn.proxy_live, 0)), 0);
    const totalRate = safeNum(s.rate_per_sec, 0);

    const w = S.w;
    const h = S.h;
    const narrow = w < 560;

    const addNode = (item) => {
      topo.push(item);
      byId.set(item.id, item);
    };

    const gwSub = gw && gw.ok
      ? `${safeNum(gw.active_slots)}/${safeNum(gw.max_slots)} slots`
      : `${totalLiveProxies} proxies`;

    if (narrow) {
      // Mobile: top rows VPS grid, middle Vault & Induk, bottom Gateway & Moonton
      const count = nodes.length;
      const cols = count > 4 ? 3 : Math.max(1, Math.min(2, count));
      const rows = Math.max(1, Math.ceil(count / cols));
      const vW = clamp(Math.floor((w - 28) / cols) - 8, 76, 130);
      const vH = 38;
      const padX = (w - cols * vW) / (cols + 1);
      nodes.forEach((n, i) => {
        const col = i % cols;
        const row = Math.floor(i / cols);
        const cx = padX * (col + 1) + vW * (col + 0.5);
        const cy = rows === 1 ? h * 0.16 : (h * 0.11 + row * (h * 0.25 / Math.max(1, rows - 1)));
        const p = (n && n.telemetry && n.telemetry.progress) || {};
        const sm = (n && n.telemetry && n.telemetry.smart) || {};
        const vpn = (n && n.telemetry && n.telemetry.vpn) || {};
        const host = (n && n.telemetry && n.telemetry.host) || {};
        const st = String((n && n.effective_state) || "OFFLINE").toUpperCase();
        addNode({
          id: `vps:${n.vps_id}`,
          vpsId: n.vps_id,
          kind: "vps",
          raw: n,
          title: String(n.vps_id || "vps"),
          sub: st === "RUNNING" ? `${safeNum(p.cpm)} CPM` : st,
          x: cx, y: cy, w: vW, h: vH,
          color: vpsColor(n),
          dropWarn: st === "RUNNING" && Boolean(sm.is_drop),
          active: isActiveVps(n),
          rate: Math.max(0, safeNum(p.rate_per_sec, 0)),
          cpuPct: clamp(safeNum(host.cpu_pct, 0), 0, 100),
          proxyLive: Math.max(0, safeNum(vpn.proxy_live, 0)),
          st,
        });
      });

      const cw = clamp(Math.floor(w * 0.4), 116, 165);
      addNode({
        id: "vault", kind: "core", title: "Bank & Gen Vault",
        sub: `${safeNum(s.valid)}V · ${safeNum(s.otp)} 2FA`,
        x: w * 0.26, y: h * 0.60, w: cw, h: 46,
        color: COL.vault, active: activeGen > 0 || safeNum(s.valid) + safeNum(s.otp) > 0,
      });
      addNode({
        id: "induk", kind: "core", title: "Induk Core",
        sub: `${safeNum(s.online_nodes)}/${safeNum(s.total_nodes, nodes.length)} VPS`,
        x: w * 0.74, y: h * 0.60, w: cw, h: 46,
        color: COL.induk, active: true,
      });
      addNode({
        id: "gateway", kind: "core", title: gw ? "VPN Gateway" : "VPN Proxy Pool",
        sub: gwSub,
        x: w * 0.28, y: h * 0.85, w: cw, h: 46,
        color: COL.gateway, active: (gw && gw.ok && safeNum(gw.active_slots) > 0) || totalLiveProxies > 0,
      });
      addNode({
        id: "target", kind: "core", title: "Moonton API",
        sub: `${totalRate.toFixed(1)}/s`,
        x: w * 0.74, y: h * 0.85, w: cw, h: 46,
        color: COL.target, active: totalRate > 0.05,
      });
    } else {
      // Desktop: 4 crisp columns left-to-right (VPS -> Bank/Induk -> VPN Gateway -> Moonton API)
      const count = nodes.length;
      const twoCols = count > 6;
      const vW = twoCols ? clamp(w * 0.125, 88, 114) : clamp(w * 0.15, 96, 132);
      const vH = count > 8 ? 34 : 40;
      const perCol = twoCols ? Math.ceil(count / 2) : count;

      nodes.forEach((n, i) => {
        const colIdx = twoCols ? Math.floor(i / perCol) : 0;
        const rowIdx = twoCols ? (i % perCol) : i;
        const rowsInCol = twoCols ? (colIdx === 0 ? perCol : Math.max(1, count - perCol)) : Math.max(1, count);
        const cx = twoCols ? (colIdx === 0 ? w * 0.09 : w * 0.235) : w * 0.125;
        const topPad = 30;
        const botPad = 36;
        const span = Math.max(40, h - topPad - botPad);
        const cy = rowsInCol === 1
          ? h * 0.5
          : topPad + (span * (rowIdx + 0.5)) / rowsInCol;

        const p = (n && n.telemetry && n.telemetry.progress) || {};
        const sm = (n && n.telemetry && n.telemetry.smart) || {};
        const vpn = (n && n.telemetry && n.telemetry.vpn) || {};
        const host = (n && n.telemetry && n.telemetry.host) || {};
        const st = String((n && n.effective_state) || "OFFLINE").toUpperCase();

        addNode({
          id: `vps:${n.vps_id}`,
          vpsId: n.vps_id,
          kind: "vps",
          raw: n,
          title: String(n.vps_id || "vps"),
          sub: st === "RUNNING" ? `${safeNum(p.cpm)} CPM` : st,
          x: cx, y: cy, w: vW, h: vH,
          color: vpsColor(n),
          dropWarn: st === "RUNNING" && Boolean(sm.is_drop),
          active: isActiveVps(n),
          rate: Math.max(0, safeNum(p.rate_per_sec, 0)),
          cpuPct: clamp(safeNum(host.cpu_pct, 0), 0, 100),
          proxyLive: Math.max(0, safeNum(vpn.proxy_live, 0)),
          st,
        });
      });

      const cw = clamp(w * 0.16, 118, 152);
      addNode({
        id: "vault", kind: "core", title: "Bank & Gen Vault",
        sub: `${safeNum(s.valid)}V · ${safeNum(s.otp)} 2FA`,
        x: w * 0.455, y: h * 0.25, w: cw, h: 52,
        color: COL.vault, active: activeGen > 0 || safeNum(s.valid) + safeNum(s.otp) > 0,
      });
      addNode({
        id: "induk", kind: "core", title: "Induk Core",
        sub: `${safeNum(s.online_nodes)}/${safeNum(s.total_nodes, nodes.length)} VPS`,
        x: w * 0.455, y: h * 0.67, w: cw, h: 54,
        color: COL.induk, active: true,
      });
      addNode({
        id: "gateway", kind: "core", title: gw ? "VPN Gateway" : "VPN Proxy Pool",
        sub: gwSub,
        x: w * 0.695, y: h * 0.50, w: cw, h: 54,
        color: COL.gateway, active: (gw && gw.ok && safeNum(gw.active_slots) > 0) || totalLiveProxies > 0,
      });
      addNode({
        id: "target", kind: "core", title: "Moonton API",
        sub: `${totalRate.toFixed(1)}/s`,
        x: w * 0.895, y: h * 0.50, w: clamp(w * 0.14, 106, 138), h: 52,
        color: COL.target, active: totalRate > 0.05,
      });
    }

    // Build curved 2D connections
    nodes.forEach((n, idx) => {
      const vId = `vps:${n.vps_id}`;
      const vn = byId.get(vId);
      if (!vn) return;
      const online = vn.st !== "OFFLINE";
      const spread = ((idx % 3) - 1) * 14;

      roads.push({
        from: vId,
        to: "induk",
        kind: "control",
        color: COL.induk,
        width: online ? 1.5 : 1.0,
        alpha: online ? 0.36 : 0.14,
        dashed: !online,
        curve: 16 + spread,
        active: online,
      });

      if (online) {
        const tunnelOn = vn.proxyLive > 0 || isActiveVps(n);
        roads.push({
          from: vId,
          to: "gateway",
          kind: "tunnel",
          color: COL.gateway,
          width: tunnelOn ? clamp(1.3 + vn.proxyLive * 0.14, 1.3, 2.8) : 0.9,
          alpha: tunnelOn ? 0.42 : 0.14,
          dashed: !tunnelOn,
          curve: -(24 + (idx % 4) * 10),
          active: tunnelOn,
        });
      }
    });

    roads.push({
      from: "induk", to: "vault", kind: "vault", color: COL.vault,
      width: 1.8, alpha: 0.45, dashed: false, curve: -18,
      active: safeNum(s.valid) + safeNum(s.otp) > 0 || activeGen > 0,
    });
    roads.push({
      from: "induk", to: "gateway", kind: "lookup", color: COL.target,
      width: 1.7, alpha: 0.40, dashed: false, curve: 18,
      active: nodes.some(isActiveVps),
    });

    if (gw && Array.isArray(gw.providers) && gw.providers.length) {
      const provs = gw.providers.slice(0, 3);
      provs.forEach((pv, pi) => {
        const pname = String(pv.provider || "").toLowerCase();
        const pa = Math.max(0, safeNum(pv.active, 0));
        const pcol = pname.includes("surfshark") ? COL.surfshark : (pname.includes("proton") ? COL.proton : COL.gateway);
        const cOff = (pi - (provs.length - 1) / 2) * 26;
        roads.push({
          from: "gateway", to: "target", kind: pname || "stream", color: pcol,
          width: pa > 0 ? clamp(1.5 + pa * 0.09, 1.5, 3.6) : 1.0,
          alpha: pa > 0 ? 0.56 : 0.18,
          dashed: pa === 0,
          curve: cOff,
          active: pa > 0,
        });
      });
    } else {
      roads.push({
        from: "gateway", to: "target", kind: "stream", color: COL.proton,
        width: totalLiveProxies > 0 ? 2.2 : 1.1,
        alpha: totalLiveProxies > 0 ? 0.52 : 0.18,
        dashed: totalLiveProxies === 0,
        curve: 0,
        active: totalLiveProxies > 0,
      });
    }

    S.topoNodes = topo;
    S.nodeById = byId;
    S.roads = roads;
  }

  function renderSummaryPills() {
    if (!S.summaryEl) return;
    clearEl(S.summaryEl);
    const s = S.summary || {};
    const gw = S.role === "owner" ? S.gwData : null;
    const nodes = S.nodes || [];
    const liveProxies = gw && gw.ok
      ? `${safeNum(gw.active_slots)}/${safeNum(gw.max_slots)} VPN`
      : `${nodes.reduce((a, n) => a + Math.max(0, safeNum(n && n.telemetry && n.telemetry.vpn && n.telemetry.vpn.proxy_live, 0)), 0)} Proxies`;
    const pills = [
      `${safeNum(s.online_nodes)}/${safeNum(s.total_nodes, nodes.length)} Nodes`,
      `${safeNum(s.rate_per_sec, 0).toFixed(1)}/s`,
      liveProxies,
    ];
    if (gw && gw.ok && Array.isArray(gw.providers)) {
      for (const p of gw.providers) {
        pills.push(`${String(p.provider || "").toUpperCase()} ${safeNum(p.active)}/${safeNum(p.cap)}`);
      }
    }
    for (const txt of pills) S.summaryEl.appendChild(mk("span", "t3d-pill", txt));
  }

  function renderInspector() {
    const box = S.inspector;
    if (!box) return;
    const id = S.selectedId || S.hoveredId;
    const item = id ? S.nodeById.get(id) : null;
    if (!item) {
      box.classList.add("hidden");
      clearEl(box);
      return;
    }
    box.classList.remove("hidden");
    clearEl(box);

    const head = mk("div", "t3d-insp-head");
    const titleWrap = mk("div", "t3d-insp-title");
    const dot = mk("span", "t3d-insp-dot");
    dot.style.backgroundColor = item.color;
    titleWrap.appendChild(dot);
    titleWrap.appendChild(mk("strong", "", item.title));
    head.appendChild(titleWrap);

    if (S.selectedId) {
      const closeBtn = mk("button", "t3d-insp-close", "\u00d7");
      closeBtn.type = "button";
      closeBtn.title = "Close inspector";
      closeBtn.onclick = (e) => {
        e.stopPropagation();
        S.selectedId = "";
        S.hoveredId = "";
        renderInspector();
      };
      head.appendChild(closeBtn);
    }
    box.appendChild(head);

    const grid = mk("div", "t3d-insp-grid");
    const addKv = (k, v) => {
      const row = mk("div", "t3d-insp-kv");
      row.appendChild(mk("span", "muted", k));
      row.appendChild(mk("strong", "", v));
      grid.appendChild(row);
    };

    if (item.kind === "vps" && item.raw) {
      const n = item.raw;
      const p = (n.telemetry && n.telemetry.progress) || {};
      const sm = (n.telemetry && n.telemetry.smart) || {};
      const vpn = (n.telemetry && n.telemetry.vpn) || {};
      const host = (n.telemetry && n.telemetry.host) || {};
      addKv("State", n.effective_state || "OFFLINE");
      addKv("Speed", `${safeNum(p.cpm)} CPM (${safeNum(p.rate_per_sec).toFixed(2)}/s)`);
      addKv("Progress", `${safeNum(p.checked)} / ${safeNum(p.total)}`);
      addKv("Valid / 2FA", `${safeNum(p.valid)} / ${safeNum(p.otp)}`);
      addKv("WAF / Err", `${safeNum(p.waf)} (${safeNum(p.waf_solved)} ok) / ${safeNum(p.error)}`);
      addKv("Workers", `${safeNum(p.workers_live)} / ${safeNum(p.workers_total)}`);
      addKv("CPU / RAM", `${safeNum(host.cpu_pct)}% / ${safeNum(host.ram_pct)}%`);
      addKv("VPN Proxies", `${safeNum(vpn.proxy_live)} live`);
      if (sm.cause_tag) addKv("Health", `${sm.health || "-"} (${sm.cause_tag} ${safeNum(sm.cause_pct)}%)`);
      box.appendChild(grid);
      const tail = (n.telemetry && Array.isArray(n.telemetry.log_tail) && n.telemetry.log_tail) || [];
      if (tail.length) box.appendChild(mk("div", "t3d-insp-tail", tail[tail.length - 1]));
    } else if (item.id === "induk") {
      const s = S.summary || {};
      addKv("Online VPS", `${safeNum(s.online_nodes)} / ${safeNum(s.total_nodes, S.nodes.length)}`);
      addKv("Total Speed", `${safeNum(s.rate_per_sec, 0).toFixed(1)}/s (${safeNum(s.cpm)} CPM)`);
      addKv("Processed", `${safeNum(s.checked)} / ${safeNum(s.total)}`);
      addKv("Valid / 2FA", `${safeNum(s.valid)} / ${safeNum(s.otp)}`);
      box.appendChild(grid);
    } else if (item.id === "gateway") {
      const gw = S.role === "owner" ? S.gwData : null;
      if (gw && gw.ok) {
        addKv("Active Slots", `${safeNum(gw.active_slots)} / ${safeNum(gw.max_slots)}`);
        addKv("Fresh Pool", `${safeNum(gw.fresh_configs)} / ${safeNum(gw.unique_configs)}`);
        for (const pv of (gw.providers || [])) {
          addKv(String(pv.provider || "VPN").toUpperCase(), `${safeNum(pv.active)}/${safeNum(pv.cap)} (ready ${safeNum(pv.ready)})`);
        }
      } else {
        const totalPx = S.nodes.reduce((a, n) => a + Math.max(0, safeNum(n && n.telemetry && n.telemetry.vpn && n.telemetry.vpn.proxy_live, 0)), 0);
        addKv("Pool Mode", gw === null ? "Tenant Proxy Pool" : "Offline");
        addKv("Active Tunnels", `${totalPx} slots`);
      }
      box.appendChild(grid);
    } else if (item.id === "target") {
      const s = S.summary || {};
      addKv("Inbound Rate", `${safeNum(s.rate_per_sec, 0).toFixed(1)}/s`);
      addKv("WAF Hits", `${safeNum(s.waf)} (${safeNum(s.waf_solved)} solved)`);
      addKv("Workers", `${safeNum(s.workers_live)} / ${safeNum(s.workers_total)}`);
      box.appendChild(grid);
    } else if (item.id === "vault") {
      const s = S.summary || {};
      const activeG = (S.genJobs || []).filter((j) => j && (j.status === "queued" || j.status === "running")).length;
      const doneG = (S.genJobs || []).filter((j) => j && j.status === "done").length;
      addKv("Session Valid", String(safeNum(s.valid)));
      addKv("Session 2FA", String(safeNum(s.otp)));
      addKv("Gen Active", String(activeG));
      addKv("Gen Recent", String(doneG));
      box.appendChild(grid);
    }
  }

  function detectDeltas(nodes) {
    const nextSnap = new Map();
    const isInitial = S.prevSnap.size === 0;
    for (const n of (nodes || [])) {
      if (!n || !n.vps_id) continue;
      const p = (n.telemetry && n.telemetry.progress) || {};
      const vpn = (n.telemetry && n.telemetry.vpn) || {};
      const cur = {
        checked: safeNum(p.checked, 0),
        valid: safeNum(p.valid, 0),
        otp: safeNum(p.otp, 0),
        waf: safeNum(p.waf, 0),
        error: safeNum(p.error, 0),
        rotations: safeNum(vpn.rotations, 0),
      };
      nextSnap.set(n.vps_id, cur);
      if (isInitial) continue;
      const prev = S.prevSnap.get(n.vps_id);
      if (!prev) continue;

      const vId = `vps:${n.vps_id}`;
      const dChk = Math.max(0, cur.checked - prev.checked);
      const dVal = Math.max(0, cur.valid - prev.valid);
      const dOtp = Math.max(0, cur.otp - prev.otp);
      const dWaf = Math.max(0, cur.waf - prev.waf);
      const dErr = Math.max(0, cur.error - prev.error);
      const dRot = Math.max(0, cur.rotations - prev.rotations);

      if (dChk > 0) {
        const bursts = Math.min(3, Math.max(1, Math.ceil(dChk / 3)));
        for (let b = 0; b < bursts; b += 1) {
          spawnParticle(vId, "gateway", COL.gateway, { speed: 1.05, curve: -24, size: 3.0, t: b * 0.14 });
          spawnParticle("gateway", "target", COL.proton, { speed: 1.15, curve: 0, size: 3.0, t: b * 0.12 });
        }
        spawnParticle(vId, "induk", COL.induk, { speed: 0.95, curve: 18, size: 2.5 });
      }
      if (dVal > 0) {
        spawnParticle("target", "gateway", COL.valid, { speed: 1.25, curve: -18, size: 5.2, glow: true });
        spawnParticle("gateway", vId, COL.valid, { speed: 1.15, curve: 26, size: 5.2, glow: true });
        spawnParticle(vId, "induk", COL.valid, { speed: 1.1, curve: 16, size: 4.8, glow: true });
        spawnParticle("induk", "vault", COL.valid, { speed: 1.0, curve: -18, size: 5.0, glow: true });
        flashNode(vId, COL.valid, 1.3);
        flashNode("target", COL.valid, 1.2);
        flashNode("vault", COL.valid, 1.1);
        pushFeed("valid", n.vps_id, `+${dVal} VALID`);
      }
      if (dOtp > 0) {
        spawnParticle(vId, "induk", COL.otp, { speed: 1.05, curve: 16, size: 4.2, glow: true });
        spawnParticle("induk", "vault", COL.otp, { speed: 0.95, curve: -18, size: 4.2, glow: true });
        flashNode(vId, COL.otp, 0.9);
        flashNode("vault", COL.otp, 0.8);
        pushFeed("otp", n.vps_id, `+${dOtp} 2FA`);
      }
      if (dWaf >= 2) {
        spawnParticle("target", vId, COL.waf, { speed: 0.95, curve: -28, size: 3.4 });
        flashNode(vId, COL.waf, 0.65);
      }
      if (dErr > 0) {
        flashNode(vId, COL.error, 0.95);
        pushFeed("err", n.vps_id, `+${dErr} ERR`);
      }
      if (dRot > 0) {
        spawnParticle(vId, "gateway", COL.starting, { speed: 1.2, curve: -26, size: 3.8, glow: true });
        spawnParticle("gateway", vId, COL.starting, { speed: 1.15, curve: 26, size: 3.4 });
        pushFeed("rotate", n.vps_id, "VPN rotate");
      }
    }
    S.prevSnap = nextSnap;
  }

  function emitAmbientTraffic(dt) {
    if (S.reducedMotion) return;
    S.ambientAccum += dt;
    if (S.ambientAccum < 0.24) return;
    S.ambientAccum = 0;

    for (const r of S.roads) {
      if (!r.active) continue;
      if (r.kind === "tunnel") {
        const src = S.nodeById.get(r.from);
        const rate = src ? safeNum(src.rate, 0) : 0;
        if (Math.random() < clamp(0.16 + rate * 0.45, 0.14, 0.82)) {
          spawnParticle(r.from, r.to, r.color, { speed: 0.68 + Math.random() * 0.4, curve: r.curve, size: 2.7 });
        }
      } else if (r.kind === "control") {
        if (Math.random() < 0.11) {
          spawnParticle(r.from, r.to, r.color, { speed: 0.56, curve: r.curve, size: 2.2 });
        }
      } else if (r.kind === "lookup") {
        if (Math.random() < 0.13) {
          spawnParticle("induk", "gateway", r.color, { speed: 0.64, curve: r.curve, size: 2.4 });
        }
      } else if (r.kind === "vault") {
        const activeG = (S.genJobs || []).some((j) => j && (j.status === "queued" || j.status === "running"));
        if (Math.random() < (activeG ? 0.42 : 0.09)) {
          spawnParticle(activeG ? "vault" : "induk", activeG ? "induk" : "vault", r.color, { speed: 0.7, curve: r.curve, size: 2.7 });
        }
      } else {
        const sRate = safeNum((S.summary || {}).rate_per_sec, 0);
        if (Math.random() < clamp(0.18 + sRate * 0.22, 0.18, 0.8)) {
          spawnParticle(r.from, r.to, r.color, { speed: 0.82 + Math.random() * 0.4, curve: r.curve, size: 3.0 });
        }
      }
    }
  }

  function curveControl2D(n1, n2, curveOffset) {
    const dx = n2.x - n1.x;
    const dy = n2.y - n1.y;
    const len = Math.hypot(dx, dy) || 1;
    const nx = -dy / len;
    const ny = dx / len;
    return {
      cx: (n1.x + n2.x) * 0.5 + nx * curveOffset,
      cy: (n1.y + n2.y) * 0.5 + ny * curveOffset,
    };
  }

  function evalCurve2D(n1, n2, t, curveOffset) {
    const { cx, cy } = curveControl2D(n1, n2, curveOffset);
    const u = 1 - t;
    return {
      x: u * u * n1.x + 2 * u * t * cx + t * t * n2.x,
      y: u * u * n1.y + 2 * u * t * cy + t * t * n2.y,
    };
  }

  function drawDotGrid(ctx) {
    ctx.save();
    ctx.fillStyle = "rgba(148, 163, 184, 0.12)";
    const gap = 28;
    for (let x = gap * 0.5; x < S.w; x += gap) {
      for (let y = gap * 0.5; y < S.h; y += gap) {
        ctx.fillRect(x, y, 1.2, 1.2);
      }
    }
    ctx.restore();
  }

  function drawRoad(ctx, r) {
    const n1 = S.nodeById.get(r.from);
    const n2 = S.nodeById.get(r.to);
    if (!n1 || !n2) return;
    const { cx, cy } = curveControl2D(n1, n2, r.curve);
    ctx.save();
    ctx.beginPath();
    ctx.moveTo(n1.x, n1.y);
    ctx.quadraticCurveTo(cx, cy, n2.x, n2.y);
    if (r.dashed) ctx.setLineDash([4, 5]);
    ctx.strokeStyle = hexRgba(r.color, r.alpha);
    ctx.lineWidth = r.width;
    ctx.stroke();
    ctx.restore();
  }

  function fitText(ctx, text, maxW) {
    const s = String(text || "");
    if (ctx.measureText(s).width <= maxW) return s;
    let out = s;
    while (out.length > 2 && ctx.measureText(out + "...").width > maxW) {
      out = out.slice(0, -1);
    }
    return out + "...";
  }

  function drawNode(ctx, node, hitOut) {
    const x = node.x - node.w * 0.5;
    const y = node.y - node.h * 0.5;
    const flash = S.flashes.get(node.id);
    const activeCol = flash && flash.power > 0.25 ? flash.color : node.color;
    const isSel = S.selectedId === node.id || S.hoveredId === node.id;

    ctx.save();

    // Subtle outer glow on active/selected nodes
    if (isSel || flash || node.dropWarn) {
      drawRoundedRect(ctx, x - 3, y - 3, node.w + 6, node.h + 6, 11);
      ctx.strokeStyle = hexRgba(
        node.dropWarn ? COL.drop : activeCol,
        isSel ? 0.75 : (flash ? clamp(flash.power, 0.2, 0.8) : 0.42)
      );
      ctx.lineWidth = 1.6;
      ctx.stroke();
    }

    // Flat glass body
    drawRoundedRect(ctx, x, y, node.w, node.h, 9);
    ctx.fillStyle = node.kind === "core" ? "rgba(13, 21, 34, 0.92)" : "rgba(11, 17, 28, 0.88)";
    ctx.fill();
    ctx.strokeStyle = hexRgba(activeCol, isSel ? 0.95 : (node.active ? 0.48 : 0.22));
    ctx.lineWidth = isSel ? 1.7 : 1.1;
    ctx.stroke();

    // Status LED dot (left edge)
    const ledR = node.kind === "core" ? 4.2 : 3.4;
    const pulse = node.active && !S.reducedMotion ? (0.65 + 0.35 * Math.sin(S.animTime * 4 + node.x * 0.05)) : 1;
    ctx.beginPath();
    ctx.arc(x + 11, y + node.h * 0.5, ledR, 0, Math.PI * 2);
    ctx.fillStyle = hexRgba(activeCol, pulse);
    ctx.fill();

    // Title & subtext
    const textX = x + 21;
    const textMaxW = Math.max(30, node.w - 27);
    ctx.textAlign = "left";
    ctx.textBaseline = "middle";

    ctx.font = node.kind === "core" ? "600 11.5px Inter, system-ui, sans-serif" : "600 11px JetBrains Mono, monospace";
    ctx.fillStyle = "#eef4fa";
    ctx.fillText(fitText(ctx, node.title, textMaxW), textX, y + node.h * 0.34);

    ctx.font = "500 10px JetBrains Mono, monospace";
    ctx.fillStyle = node.dropWarn ? COL.drop : (node.kind === "core" ? "#94a3b8" : activeCol);
    ctx.fillText(fitText(ctx, node.sub, textMaxW), textX, y + node.h * 0.68);

    // Micro CPU bar along bottom of VPS nodes
    if (node.kind === "vps" && node.cpuPct > 0) {
      const bw = Math.max(0, node.w - 14);
      const fillW = (bw * clamp(node.cpuPct, 0, 100)) / 100;
      ctx.fillStyle = "rgba(148, 163, 184, 0.16)";
      ctx.fillRect(x + 7, y + node.h - 4, bw, 2);
      ctx.fillStyle = node.cpuPct > 85 ? COL.drop : hexRgba(activeCol, 0.78);
      ctx.fillRect(x + 7, y + node.h - 4, fillW, 2);
    }

    ctx.restore();

    hitOut.push({ id: node.id, x, y, w: node.w, h: node.h });
  }

  function drawParticles(ctx, dt) {
    const alive = [];
    for (const pt of S.particles) {
      pt.t += dt * pt.speed;
      if (pt.t > 1) continue;
      const n1 = S.nodeById.get(pt.fromId);
      const n2 = S.nodeById.get(pt.toId);
      if (!n1 || !n2) continue;
      const pos = evalCurve2D(n1, n2, pt.t, pt.curve);
      alive.push({ pt, pos });
    }
    S.particles = alive.map((x) => x.pt);

    ctx.save();
    for (const { pt, pos } of alive) {
      if (pt.glow) {
        ctx.beginPath();
        ctx.arc(pos.x, pos.y, pt.size * 2.1, 0, Math.PI * 2);
        ctx.fillStyle = hexRgba(pt.color, 0.25);
        ctx.fill();
      }
      ctx.beginPath();
      ctx.arc(pos.x, pos.y, pt.size, 0, Math.PI * 2);
      ctx.fillStyle = pt.color;
      ctx.fill();
    }
    ctx.restore();
  }

  function drawFrame(ts) {
    S.rafId = 0;
    if (!S.mounted || !S.ctx) return;
    if (!S.visible || !S.docVisible || S.userPaused) return;

    S.rafId = requestAnimationFrame(drawFrame);

    if (ts - S.lastRenderMs < 24) return;
    S.lastRenderMs = ts;

    const dt = S.lastFrameMs ? clamp((ts - S.lastFrameMs) / 1000, 0.005, 0.05) : 0.025;
    S.lastFrameMs = ts;
    S.animTime += dt;

    for (const [fid, fl] of S.flashes.entries()) {
      fl.power -= dt * 1.6;
      if (fl.power <= 0) S.flashes.delete(fid);
    }

    emitAmbientTraffic(dt);

    const ctx = S.ctx;
    ctx.save();
    ctx.setTransform(S.dpr, 0, 0, S.dpr, 0, 0);
    ctx.clearRect(0, 0, S.w, S.h);

    drawDotGrid(ctx);
    for (const r of S.roads) drawRoad(ctx, r);
    drawParticles(ctx, dt);

    const hits = [];
    for (const nd of S.topoNodes) drawNode(ctx, nd, hits);
    S.hitBoxes = hits;

    ctx.restore();
  }

  function ensureLoop() {
    if (!S.mounted || S.rafId || !S.visible || !S.docVisible || S.userPaused) return;
    S.lastFrameMs = 0;
    S.rafId = requestAnimationFrame(drawFrame);
  }

  function resizeCanvas() {
    if (!S.canvas || !S.stage) return;
    const rect = S.stage.getBoundingClientRect();
    const w = Math.max(280, Math.floor(rect.width || 800));
    const h = Math.max(240, Math.floor(rect.height || 360));
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    if (w !== S.w || h !== S.h || dpr !== S.dpr) {
      S.w = w;
      S.h = h;
      S.dpr = dpr;
      S.canvas.width = Math.floor(w * dpr);
      S.canvas.height = Math.floor(h * dpr);
      rebuildTopology();
    }
  }

  function pickHit(clientX, clientY) {
    if (!S.canvas) return "";
    const rect = S.canvas.getBoundingClientRect();
    const x = clientX - rect.left;
    const y = clientY - rect.top;
    for (let i = S.hitBoxes.length - 1; i >= 0; i -= 1) {
      const hb = S.hitBoxes[i];
      if (x >= hb.x && x <= hb.x + hb.w && y >= hb.y && y <= hb.y + hb.h) return hb.id;
    }
    return "";
  }

  function bindInput() {
    const cv = S.canvas;
    if (!cv) return;
    cv.addEventListener("pointermove", (ev) => {
      const hit = pickHit(ev.clientX, ev.clientY);
      if (hit !== S.hoveredId) {
        S.hoveredId = hit;
        cv.style.cursor = hit ? "pointer" : "default";
        if (!S.selectedId) renderInspector();
      }
    });
    cv.addEventListener("mouseleave", () => {
      if (S.hoveredId) {
        S.hoveredId = "";
        cv.style.cursor = "default";
        if (!S.selectedId) renderInspector();
      }
    });
    cv.addEventListener("click", (ev) => {
      const hit = pickHit(ev.clientX, ev.clientY);
      S.selectedId = (hit && S.selectedId === hit) ? "" : hit;
      renderInspector();
    });
  }

  function updateButtons() {
    if (S.pauseBtn) {
      S.pauseBtn.textContent = S.userPaused ? "Resume" : "Pause";
      S.pauseBtn.classList.toggle("active", S.userPaused);
    }
  }

  function mount(opts = {}) {
    if (S.mounted) {
      ensureLoop();
      return;
    }
    const canvas = document.getElementById(opts.canvasId || "t3d-canvas");
    const stage = document.getElementById(opts.stageId || "t3d-stage");
    if (!canvas || !stage) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    S.mounted = true;
    S.canvas = canvas;
    S.ctx = ctx;
    S.stage = stage;
    S.inspector = document.getElementById(opts.inspectorId || "t3d-inspector");
    S.feedEl = document.getElementById(opts.feedId || "t3d-feed");
    S.summaryEl = document.getElementById(opts.summaryId || "t3d-summary");
    S.pauseBtn = document.getElementById("t3d-pause-btn");
    S.docVisible = !document.hidden;
    S.reducedMotion = Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);

    resizeCanvas();
    bindInput();

    if (typeof ResizeObserver !== "undefined") {
      S.ro = new ResizeObserver(() => resizeCanvas());
      S.ro.observe(stage);
    }
    if (typeof IntersectionObserver !== "undefined") {
      S.io = new IntersectionObserver((entries) => {
        S.visible = Boolean(entries[0] && entries[0].isIntersecting);
        if (S.visible) ensureLoop();
      }, { threshold: 0.05 });
      S.io.observe(stage);
    }
    document.addEventListener("visibilitychange", onVisChange);
    if (S.pauseBtn) S.pauseBtn.onclick = () => togglePause();

    updateButtons();
    rebuildTopology();
    renderSummaryPills();
    renderFeed();
    ensureLoop();
  }

  function onVisChange() {
    S.docVisible = !document.hidden;
    if (S.docVisible) ensureLoop();
  }

  function sync(payload = {}) {
    S.role = String(payload.role || "");
    S.nodes = Array.isArray(payload.nodes) ? payload.nodes : [];
    S.summary = payload.summary || {};
    S.gwData = S.role === "owner" ? (payload.gwData || null) : null;
    S.genJobs = Array.isArray(payload.genJobs) ? payload.genJobs : [];

    rebuildTopology();
    detectDeltas(S.nodes);
    renderSummaryPills();
    renderInspector();
    if (S.mounted && payload.authed !== false) ensureLoop();
  }

  function pushEvent(ev = {}) {
    if (!S.mounted) return;
    const kind = String(ev.kind || "info");
    const vpsId = String(ev.vpsId || "");
    const label = String(ev.label || "");
    if (kind === "hits_added" || kind === "bank_updated") {
      spawnParticle("induk", "vault", COL.valid, { speed: 1.05, curve: -18, size: 4.2, glow: true });
      flashNode("vault", COL.valid, 0.9);
      pushFeed("valid", "bank", label || "Bank updated");
    } else if (kind === "gen_updated") {
      spawnParticle("vault", "induk", COL.induk, { speed: 0.95, curve: 18, size: 4.0, glow: true });
      flashNode("vault", COL.induk, 0.85);
      pushFeed("gen", "gen", label || "Combo gen update");
    } else if (kind === "job_output_ready") {
      const from = vpsId && S.nodeById.has(`vps:${vpsId}`) ? `vps:${vpsId}` : "induk";
      spawnParticle(from, "vault", COL.vault, { speed: 1.0, curve: -20, size: 4.0, glow: true });
      flashNode("vault", COL.vault, 0.8);
      pushFeed("output", vpsId || "output", label || "Output synced");
    } else if (kind === "cmd_ack") {
      const target = vpsId && S.nodeById.has(`vps:${vpsId}`) ? `vps:${vpsId}` : "";
      if (target) {
        spawnParticle(target, "induk", ev.ok === false ? COL.error : COL.starting, { speed: 1.1, curve: 16, size: 3.6 });
        flashNode(target, ev.ok === false ? COL.error : COL.starting, 0.75);
      }
      pushFeed(ev.ok === false ? "err" : "cmd", vpsId || "cmd", label || "Command ack");
    }
  }

  function togglePause() {
    S.userPaused = !S.userPaused;
    updateButtons();
    if (!S.userPaused) ensureLoop();
  }

  function destroy() {
    if (S.rafId) {
      cancelAnimationFrame(S.rafId);
      S.rafId = 0;
    }
    if (S.ro) { S.ro.disconnect(); S.ro = null; }
    if (S.io) { S.io.disconnect(); S.io = null; }
    document.removeEventListener("visibilitychange", onVisChange);
    S.mounted = false;
    S.prevSnap.clear();
    S.particles = [];
    S.flashes.clear();
    S.feed = [];
    S.selectedId = "";
    S.hoveredId = "";
    if (S.inspector) { S.inspector.classList.add("hidden"); clearEl(S.inspector); }
    clearEl(S.feedEl);
    clearEl(S.summaryEl);
  }

  window.Traffic3D = { mount, sync, pushEvent, togglePause, destroy };
})();
