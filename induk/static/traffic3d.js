/* 3D Real-Time System Traffic Topology Engine (zero external dependencies, CSP-safe) */
(() => {
  "use strict";

  const MAX_PARTICLES = 140;
  const MAX_FEED = 6;
  const DEFAULT_CAM = { yaw: -0.42, pitch: 0.56, zoom: 1.0 };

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

  function mixHex(hex, factor) {
    const h = String(hex || "#94a3b8").replace("#", "");
    if (h.length !== 6) return hex;
    const f = clamp(factor, 0, 2);
    const ch = (idx) => clamp(Math.round((parseInt(h.slice(idx, idx + 2), 16) || 0) * f), 0, 255);
    return `rgb(${ch(0)},${ch(2)},${ch(4)})`;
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

  const S = {
    mounted: false,
    canvas: null,
    ctx: null,
    stage: null,
    inspector: null,
    feedEl: null,
    summaryEl: null,
    orbitBtn: null,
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
    autoOrbit: true,
    w: 800,
    h: 400,
    dpr: 1,

    yaw: DEFAULT_CAM.yaw,
    pitch: DEFAULT_CAM.pitch,
    zoom: DEFAULT_CAM.zoom,
    targetYaw: DEFAULT_CAM.yaw,
    targetPitch: DEFAULT_CAM.pitch,
    targetZoom: DEFAULT_CAM.zoom,

    dragging: false,
    dragMoved: false,
    dragX: 0,
    dragY: 0,
    dragPtrId: null,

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
    if (S.particles.length >= MAX_PARTICLES) {
      S.particles.shift();
    }
    const n1 = S.nodeById.get(fromId);
    const n2 = S.nodeById.get(toId);
    if (!n1 || !n2) return;
    S.particles.push({
      fromId,
      toId,
      t: safeNum(opts.t, 0),
      speed: clamp(safeNum(opts.speed, 0.72), 0.2, 2.6),
      arcLift: safeNum(opts.arcLift, 44),
      laneOffset: safeNum(opts.laneOffset, 0),
      size: clamp(safeNum(opts.size, 3.2), 1.8, 7.5),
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

    const addNode = (item) => {
      topo.push(item);
      byId.set(item.id, item);
    };

    addNode({
      id: "induk",
      kind: "core",
      title: "Induk Core",
      sub: `${safeNum(s.online_nodes)}/${safeNum(s.total_nodes, nodes.length)} VPS`,
      x: 0, y: 0, z: -45,
      radius: 26,
      height: 46 + Math.min(24, totalRate * 6),
      color: COL.induk,
      ring: true,
    });

    const gwSub = gw && gw.ok
      ? `${safeNum(gw.active_slots)}/${safeNum(gw.max_slots)} slots`
      : `${totalLiveProxies} proxies`;
    addNode({
      id: "gateway",
      kind: "core",
      title: gw ? "VPN Gateway" : "VPN Proxy Pool",
      sub: gwSub,
      x: 155, y: 0, z: -10,
      radius: 24,
      height: 42 + Math.min(26, (gw && gw.ok ? safeNum(gw.active_slots) : totalLiveProxies) * 0.55),
      color: COL.gateway,
      ring: Boolean((gw && gw.ok && safeNum(gw.active_slots) > 0) || totalLiveProxies > 0),
    });

    addNode({
      id: "target",
      kind: "core",
      title: "Moonton API",
      sub: `${totalRate.toFixed(1)}/s`,
      x: 285, y: 0, z: -65,
      radius: 23,
      height: 40 + Math.min(28, totalRate * 8),
      color: COL.target,
      ring: totalRate > 0.05,
    });

    addNode({
      id: "vault",
      kind: "core",
      title: "Bank & Gen Vault",
      sub: `${safeNum(s.valid)}V · ${safeNum(s.otp)} 2FA`,
      x: -145, y: 0, z: -95,
      radius: 22,
      height: 36 + (activeGen > 0 ? 16 : 0),
      color: COL.vault,
      ring: activeGen > 0,
    });

    // Arrange VPS nodes along a wide front-left elliptical arc (stagger 2 arcs if > 10)
    const count = nodes.length;
    const cx = -25;
    const cz = 35;
    nodes.forEach((n, i) => {
      const ring2 = count > 10 && i >= 10;
      const ringIdx = ring2 ? i - 10 : i;
      const ringLen = ring2 ? Math.max(1, count - 10) : Math.min(count, 10);
      const frac = ringLen <= 1 ? 0.5 : ringIdx / (ringLen - 1);
      const deg = ring2 ? (118 - frac * 78) : (128 - frac * 98);
      const rad = (deg * Math.PI) / 180;
      const rx = ring2 ? 150 : 215;
      const rz = ring2 ? 105 : 155;
      const x = cx + Math.cos(rad) * rx;
      const z = cz + Math.sin(rad) * rz;

      const p = (n && n.telemetry && n.telemetry.progress) || {};
      const sm = (n && n.telemetry && n.telemetry.smart) || {};
      const vpn = (n && n.telemetry && n.telemetry.vpn) || {};
      const rate = Math.max(0, safeNum(p.rate_per_sec, 0));
      const cpm = Math.max(0, safeNum(p.cpm, 0));
      const st = String((n && n.effective_state) || "OFFLINE").toUpperCase();
      const sub = st === "RUNNING" ? `${cpm} CPM` : st;

      addNode({
        id: `vps:${n.vps_id}`,
        vpsId: n.vps_id,
        kind: "vps",
        raw: n,
        title: String(n.vps_id || "vps"),
        sub,
        x, y: 0, z,
        radius: 17,
        height: 18 + Math.min(44, rate * 34),
        color: vpsColor(n),
        dropWarn: st === "RUNNING" && Boolean(sm.is_drop),
        ring: isActiveVps(n),
        rate,
        proxyLive: Math.max(0, safeNum(vpn.proxy_live, 0)),
        st,
      });

      // Control / WS road: VPS <-> Induk
      const online = st !== "OFFLINE";
      roads.push({
        from: `vps:${n.vps_id}`,
        to: "induk",
        kind: "control",
        color: COL.induk,
        width: online ? 1.5 : 1.0,
        alpha: online ? 0.42 : 0.16,
        dashed: !online,
        arcLift: 28,
        laneOffset: 0,
        active: online,
      });

      // VPN Tunnel road: VPS <-> Gateway
      const tunnelOn = online && (vpn.proxy_live > 0 || isActiveVps(n));
      if (online) {
        roads.push({
          from: `vps:${n.vps_id}`,
          to: "gateway",
          kind: "tunnel",
          color: COL.gateway,
          width: tunnelOn ? clamp(1.3 + safeNum(vpn.proxy_live, 0) * 0.14, 1.3, 3.0) : 0.9,
          alpha: tunnelOn ? 0.48 : 0.14,
          dashed: !tunnelOn,
          arcLift: 48,
          laneOffset: 0,
          active: tunnelOn,
        });
      }
    });

    // Core infrastructure roads
    roads.push({
      from: "induk",
      to: "gateway",
      kind: "lookup",
      color: COL.target,
      width: 1.7,
      alpha: 0.42,
      dashed: false,
      arcLift: 34,
      laneOffset: 0,
      active: nodes.some(isActiveVps),
    });

    roads.push({
      from: "induk",
      to: "vault",
      kind: "vault",
      color: COL.vault,
      width: 1.9,
      alpha: 0.46,
      dashed: false,
      arcLift: 32,
      laneOffset: 0,
      active: safeNum(s.valid) + safeNum(s.otp) > 0 || activeGen > 0,
    });

    // Gateway -> Moonton API provider streams
    if (gw && Array.isArray(gw.providers) && gw.providers.length) {
      const provs = gw.providers.slice(0, 3);
      provs.forEach((pv, pi) => {
        const pname = String(pv.provider || "").toLowerCase();
        const pa = Math.max(0, safeNum(pv.active, 0));
        const pcol = pname.includes("surfshark") ? COL.surfshark : (pname.includes("proton") ? COL.proton : COL.gateway);
        const offset = (pi - (provs.length - 1) / 2) * 14;
        roads.push({
          from: "gateway",
          to: "target",
          kind: pname || "stream",
          color: pcol,
          width: pa > 0 ? clamp(1.4 + pa * 0.1, 1.4, 3.8) : 1.0,
          alpha: pa > 0 ? 0.6 : 0.18,
          dashed: pa === 0,
          arcLift: 52 + pi * 10,
          laneOffset: offset,
          active: pa > 0,
        });
      });
    } else {
      roads.push({
        from: "gateway",
        to: "target",
        kind: "stream",
        color: COL.proton,
        width: totalLiveProxies > 0 ? 2.4 : 1.1,
        alpha: totalLiveProxies > 0 ? 0.56 : 0.18,
        dashed: totalLiveProxies === 0,
        arcLift: 52,
        laneOffset: 0,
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
    for (const txt of pills) {
      S.summaryEl.appendChild(mk("span", "t3d-pill", txt));
    }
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
      if (sm.cause_tag) {
        addKv("Health", `${sm.health || "-"} (${sm.cause_tag} ${safeNum(sm.cause_pct)}%)`);
      }
      box.appendChild(grid);
      const tail = (n.telemetry && Array.isArray(n.telemetry.log_tail) && n.telemetry.log_tail) || [];
      if (tail.length) {
        box.appendChild(mk("div", "t3d-insp-tail", tail[tail.length - 1]));
      }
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
        proxyLive: safeNum(vpn.proxy_live, 0),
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
          spawnParticle(vId, "gateway", COL.gateway, { speed: 1.05, arcLift: 48, size: 3.1, t: b * 0.14 });
          spawnParticle("gateway", "target", COL.proton, { speed: 1.15, arcLift: 54, size: 3.0, t: b * 0.12 });
        }
        spawnParticle(vId, "induk", COL.induk, { speed: 0.95, arcLift: 28, size: 2.6 });
      }
      if (dVal > 0) {
        spawnParticle("target", "gateway", COL.valid, { speed: 1.25, arcLift: 66, size: 5.5, glow: true });
        spawnParticle("gateway", vId, COL.valid, { speed: 1.15, arcLift: 60, size: 5.5, glow: true });
        spawnParticle(vId, "induk", COL.valid, { speed: 1.1, arcLift: 36, size: 5.0, glow: true });
        spawnParticle("induk", "vault", COL.valid, { speed: 1.0, arcLift: 38, size: 5.2, glow: true });
        flashNode(vId, COL.valid, 1.3);
        flashNode("target", COL.valid, 1.2);
        flashNode("vault", COL.valid, 1.1);
        pushFeed("valid", n.vps_id, `+${dVal} VALID`);
      }
      if (dOtp > 0) {
        spawnParticle(vId, "induk", COL.otp, { speed: 1.05, arcLift: 34, size: 4.3, glow: true });
        spawnParticle("induk", "vault", COL.otp, { speed: 0.95, arcLift: 34, size: 4.3, glow: true });
        flashNode(vId, COL.otp, 0.9);
        flashNode("vault", COL.otp, 0.8);
        pushFeed("otp", n.vps_id, `+${dOtp} 2FA`);
      }
      if (dWaf >= 2) {
        spawnParticle("target", vId, COL.waf, { speed: 0.95, arcLift: 58, size: 3.4 });
        flashNode(vId, COL.waf, 0.65);
      }
      if (dErr > 0) {
        flashNode(vId, COL.error, 0.95);
        pushFeed("err", n.vps_id, `+${dErr} ERR`);
      }
      if (dRot > 0) {
        spawnParticle(vId, "gateway", COL.starting, { speed: 1.2, arcLift: 56, size: 3.8, glow: true });
        spawnParticle("gateway", vId, COL.starting, { speed: 1.15, arcLift: 50, size: 3.4 });
        pushFeed("rotate", n.vps_id, "VPN rotate");
      }
    }
    S.prevSnap = nextSnap;
  }

  function emitAmbientTraffic(dt) {
    S.ambientAccum += dt;
    if (S.ambientAccum < 0.22) return;
    S.ambientAccum = 0;

    for (const r of S.roads) {
      if (!r.active) continue;
      if (r.kind === "tunnel") {
        const src = S.nodeById.get(r.from);
        const rate = src ? safeNum(src.rate, 0) : 0;
        const prob = clamp(0.16 + rate * 0.45, 0.14, 0.85);
        if (Math.random() < prob) {
          spawnParticle(r.from, r.to, r.color, { speed: 0.65 + Math.random() * 0.45, arcLift: r.arcLift, size: 2.8 });
        }
      } else if (r.kind === "control") {
        if (Math.random() < 0.12) {
          spawnParticle(r.from, r.to, r.color, { speed: 0.55, arcLift: r.arcLift, size: 2.2 });
        }
      } else if (r.kind === "lookup") {
        if (Math.random() < 0.14) {
          spawnParticle("induk", "gateway", r.color, { speed: 0.62, arcLift: r.arcLift, size: 2.4 });
        }
      } else if (r.kind === "vault") {
        const activeG = (S.genJobs || []).some((j) => j && (j.status === "queued" || j.status === "running"));
        if (Math.random() < (activeG ? 0.45 : 0.1)) {
          spawnParticle(activeG ? "vault" : "induk", activeG ? "induk" : "vault", r.color, { speed: 0.68, arcLift: r.arcLift, size: 2.8 });
        }
      } else {
        const sRate = safeNum((S.summary || {}).rate_per_sec, 0);
        const prob = clamp(0.18 + sRate * 0.22, 0.18, 0.82);
        if (Math.random() < prob) {
          spawnParticle(r.from, r.to, r.color, { speed: 0.8 + Math.random() * 0.45, arcLift: r.arcLift, laneOffset: r.laneOffset, size: 3.1 });
        }
      }
    }
  }

  function projectPoint(x, y, z) {
    const cy = Math.cos(S.yaw);
    const sy = Math.sin(S.yaw);
    const cp = Math.cos(S.pitch);
    const sp = Math.sin(S.pitch);

    const x1 = x * cy - z * sy;
    const z1 = x * sy + z * cy;
    const y2 = y * cp - z1 * sp;
    const z2 = y * sp + z1 * cp;

    const camDist = 560 / clamp(S.zoom, 0.55, 2.2);
    const depth = camDist + z2;
    if (depth < 40) return null;
    const scale = 700 / depth;
    return {
      x: S.w * 0.5 + x1 * scale,
      y: S.h * 0.56 - y2 * scale,
      z: depth,
      scale,
    };
  }

  function evalBezier3D(n1, n2, t, arcLift, laneOffset) {
    const dx = n2.x - n1.x;
    const dz = n2.z - n1.z;
    const len = Math.hypot(dx, dz) || 1;
    const px = (-dz / len) * laneOffset;
    const pz = (dx / len) * laneOffset;
    const mx = (n1.x + n2.x) * 0.5 + px;
    const mz = (n1.z + n2.z) * 0.5 + pz;
    const my = arcLift + Math.min(28, len * 0.08);
    const y1 = Math.min(18, n1.height * 0.55);
    const y2 = Math.min(18, n2.height * 0.55);
    const u = 1 - t;
    return {
      x: u * u * n1.x + 2 * u * t * mx + t * t * n2.x,
      y: u * u * y1 + 2 * u * t * my + t * t * y2,
      z: u * u * n1.z + 2 * u * t * mz + t * t * n2.z,
    };
  }

  function drawGridFloor(ctx) {
    ctx.save();
    ctx.lineWidth = 1;
    const step = 60;
    const min = -360;
    const max = 360;
    for (let g = min; g <= max; g += step) {
      const alpha = g === 0 ? 0.14 : 0.065;
      ctx.strokeStyle = `rgba(148,163,184,${alpha})`;
      const a1 = projectPoint(g, 0, min);
      const a2 = projectPoint(g, 0, max);
      if (a1 && a2) {
        ctx.beginPath();
        ctx.moveTo(a1.x, a1.y);
        ctx.lineTo(a2.x, a2.y);
        ctx.stroke();
      }
      const b1 = projectPoint(min, 0, g);
      const b2 = projectPoint(max, 0, g);
      if (b1 && b2) {
        ctx.beginPath();
        ctx.moveTo(b1.x, b1.y);
        ctx.lineTo(b2.x, b2.y);
        ctx.stroke();
      }
    }
    ctx.restore();
  }

  function drawRoad(ctx, r) {
    const n1 = S.nodeById.get(r.from);
    const n2 = S.nodeById.get(r.to);
    if (!n1 || !n2) return;
    const p0 = projectPoint(n1.x, Math.min(18, n1.height * 0.55), n1.z);
    const pm = projectPoint(
      (n1.x + n2.x) * 0.5,
      r.arcLift + Math.min(28, Math.hypot(n2.x - n1.x, n2.z - n1.z) * 0.08),
      (n1.z + n2.z) * 0.5
    );
    const p2 = projectPoint(n2.x, Math.min(18, n2.height * 0.55), n2.z);
    if (!p0 || !pm || !p2) return;

    const pts = [];
    const steps = 14;
    for (let i = 0; i <= steps; i += 1) {
      const w3 = evalBezier3D(n1, n2, i / steps, r.arcLift, r.laneOffset);
      const pr = projectPoint(w3.x, w3.y, w3.z);
      if (pr) pts.push(pr);
    }
    if (pts.length < 2) return;

    ctx.save();
    ctx.beginPath();
    ctx.moveTo(pts[0].x, pts[0].y);
    for (let i = 1; i < pts.length; i += 1) ctx.lineTo(pts[i].x, pts[i].y);
    if (r.dashed) ctx.setLineDash([4, 5]);
    ctx.strokeStyle = hexRgba(r.color, r.alpha);
    ctx.lineWidth = r.width;
    ctx.stroke();
    ctx.restore();
  }

  function drawPrismNode(ctx, node, hitOut) {
    const baseProj = projectPoint(node.x, 0, node.z);
    const topProj = projectPoint(node.x, node.height, node.z);
    if (!baseProj || !topProj) return;

    const flash = S.flashes.get(node.id);
    const activeCol = flash && flash.power > 0.25 ? flash.color : node.color;
    const isSel = S.selectedId === node.id || S.hoveredId === node.id;

    // Pulse ring on ground plane
    if (node.ring || isSel || flash) {
      const ringSteps = 18;
      const pulse = node.ring ? (1.16 + 0.14 * Math.sin(S.animTime * 3.1 + node.x * 0.03)) : 1.24;
      const rr = node.radius * pulse;
      ctx.save();
      ctx.beginPath();
      for (let i = 0; i <= ringSteps; i += 1) {
        const a = (i / ringSteps) * Math.PI * 2;
        const p = projectPoint(node.x + Math.cos(a) * rr, 0.5, node.z + Math.sin(a) * rr);
        if (!p) continue;
        if (i === 0) ctx.moveTo(p.x, p.y);
        else ctx.lineTo(p.x, p.y);
      }
      const rCol = node.dropWarn ? COL.drop : activeCol;
      ctx.strokeStyle = hexRgba(rCol, isSel ? 0.92 : (flash ? clamp(flash.power, 0.2, 0.95) : 0.48));
      ctx.lineWidth = isSel ? 2.2 : 1.4;
      ctx.stroke();
      ctx.restore();
    }

    // Build 6-sided 3D prism
    const sides = 6;
    const rotOff = node.kind === "core" ? S.animTime * 0.22 : 0.3;
    const bot = [];
    const top = [];
    for (let i = 0; i < sides; i += 1) {
      const a = rotOff + (i / sides) * Math.PI * 2;
      const px = node.x + Math.cos(a) * node.radius;
      const pz = node.z + Math.sin(a) * node.radius;
      const pb = projectPoint(px, 0, pz);
      const pt = projectPoint(px, node.height, pz);
      if (!pb || !pt) return;
      bot.push(pb);
      top.push(pt);
    }

    // Side faces back-to-front by average depth
    const faces = [];
    for (let i = 0; i < sides; i += 1) {
      const j = (i + 1) % sides;
      const avgZ = (bot[i].z + bot[j].z + top[i].z + top[j].z) * 0.25;
      faces.push({ i, j, avgZ });
    }
    faces.sort((a, b) => b.avgZ - a.avgZ);

    ctx.save();
    for (let fIdx = 0; fIdx < faces.length; fIdx += 1) {
      const { i, j } = faces[fIdx];
      // Simple directional shading from face index + depth
      const shade = 0.42 + (fIdx / faces.length) * 0.38;
      ctx.beginPath();
      ctx.moveTo(bot[i].x, bot[i].y);
      ctx.lineTo(bot[j].x, bot[j].y);
      ctx.lineTo(top[j].x, top[j].y);
      ctx.lineTo(top[i].x, top[i].y);
      ctx.closePath();
      ctx.fillStyle = mixHex(activeCol, shade);
      ctx.fill();
      ctx.strokeStyle = hexRgba("#ffffff", isSel ? 0.32 : 0.12);
      ctx.lineWidth = 0.8;
      ctx.stroke();
    }

    // Top cap
    ctx.beginPath();
    ctx.moveTo(top[0].x, top[0].y);
    for (let i = 1; i < sides; i += 1) ctx.lineTo(top[i].x, top[i].y);
    ctx.closePath();
    ctx.fillStyle = mixHex(activeCol, 1.15);
    ctx.fill();
    ctx.strokeStyle = hexRgba("#ffffff", isSel ? 0.72 : 0.34);
    ctx.lineWidth = isSel ? 1.8 : 1.0;
    ctx.stroke();

    // Label floating above top face
    const ly = topProj.y - 10;
    ctx.font = node.kind === "core" ? "600 11.5px Inter, system-ui, sans-serif" : "600 11px JetBrains Mono, monospace";
    ctx.textAlign = "center";
    ctx.textBaseline = "bottom";

    const mainText = node.title;
    const subText = node.sub;
    const wMain = ctx.measureText(mainText).width;
    ctx.font = "500 10px JetBrains Mono, monospace";
    const wSub = subText ? ctx.measureText(subText).width : 0;
    const boxW = Math.max(wMain, wSub) + 12;
    const boxH = subText ? 27 : 16;

    ctx.fillStyle = isSel ? "rgba(15, 118, 110, 0.85)" : "rgba(8, 13, 22, 0.78)";
    ctx.beginPath();
    ctx.roundRect(topProj.x - boxW * 0.5, ly - boxH, boxW, boxH, 5);
    ctx.fill();
    ctx.strokeStyle = hexRgba(node.dropWarn ? COL.drop : activeCol, isSel ? 0.9 : 0.38);
    ctx.lineWidth = 1;
    ctx.stroke();

    ctx.fillStyle = "#eef4fa";
    ctx.font = node.kind === "core" ? "600 11.5px Inter, system-ui, sans-serif" : "600 11px JetBrains Mono, monospace";
    ctx.fillText(mainText, topProj.x, ly - (subText ? 13 : 3));
    if (subText) {
      ctx.fillStyle = node.dropWarn ? COL.drop : (node.kind === "core" ? "#cbd5e1" : activeCol);
      ctx.font = "500 9.5px JetBrains Mono, monospace";
      ctx.fillText(subText, topProj.x, ly - 2);
    }
    ctx.restore();

    hitOut.push({
      id: node.id,
      x: topProj.x,
      y: (topProj.y + baseProj.y) * 0.5,
      r: Math.max(22, node.radius * topProj.scale * 1.35),
      z: baseProj.z,
      topY: ly - boxH,
      botY: baseProj.y + 8,
    });
  }

  function drawParticles(ctx, dt) {
    const alive = [];
    for (const pt of S.particles) {
      pt.t += dt * pt.speed;
      if (pt.t > 1) continue;
      const n1 = S.nodeById.get(pt.fromId);
      const n2 = S.nodeById.get(pt.toId);
      if (!n1 || !n2) continue;
      const w3 = evalBezier3D(n1, n2, pt.t, pt.arcLift, pt.laneOffset);
      const pr = projectPoint(w3.x, w3.y, w3.z);
      if (pr) {
        alive.push({ pt, pr });
      } else {
        alive.push({ pt, pr: null });
      }
    }
    S.particles = alive.map((x) => x.pt);
    alive.sort((a, b) => ((b.pr && b.pr.z) || 0) - ((a.pr && a.pr.z) || 0));

    ctx.save();
    for (const { pt, pr } of alive) {
      if (!pr) continue;
      const rad = clamp(pt.size * (0.75 + pr.scale * 0.3), 1.6, 8);
      if (pt.glow) {
        ctx.beginPath();
        ctx.arc(pr.x, pr.y, rad * 2.2, 0, Math.PI * 2);
        ctx.fillStyle = hexRgba(pt.color, 0.25);
        ctx.fill();
      }
      ctx.beginPath();
      ctx.arc(pr.x, pr.y, rad, 0, Math.PI * 2);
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

    // Cap ~40fps for light CPU footprint
    if (ts - S.lastRenderMs < 24) return;
    S.lastRenderMs = ts;

    const dt = S.lastFrameMs ? clamp((ts - S.lastFrameMs) / 1000, 0.005, 0.05) : 0.025;
    S.lastFrameMs = ts;
    S.animTime += dt;

    if (S.autoOrbit && !S.dragging && !S.selectedId) {
      S.targetYaw += dt * 0.14;
    }
    const damp = 1 - Math.exp(-10 * dt);
    S.yaw += (S.targetYaw - S.yaw) * damp;
    S.pitch += (S.targetPitch - S.pitch) * damp;
    S.zoom += (S.targetZoom - S.zoom) * damp;

    // Decay node flashes
    for (const [fid, fl] of S.flashes.entries()) {
      fl.power -= dt * 1.6;
      if (fl.power <= 0) S.flashes.delete(fid);
    }

    emitAmbientTraffic(dt);

    const ctx = S.ctx;
    ctx.save();
    ctx.setTransform(S.dpr, 0, 0, S.dpr, 0, 0);
    ctx.clearRect(0, 0, S.w, S.h);

    drawGridFloor(ctx);

    // Depth-sort roads & nodes cleanly back-to-front
    const items = [];
    for (const r of S.roads) {
      const n1 = S.nodeById.get(r.from);
      const n2 = S.nodeById.get(r.to);
      if (!n1 || !n2) continue;
      const pm = projectPoint((n1.x + n2.x) * 0.5, r.arcLift, (n1.z + n2.z) * 0.5);
      items.push({ type: "road", ref: r, z: (pm ? pm.z : 500) + 18 });
    }
    for (const nd of S.topoNodes) {
      const pn = projectPoint(nd.x, nd.height * 0.4, nd.z);
      items.push({ type: "node", ref: nd, z: pn ? pn.z : 500 });
    }
    items.sort((a, b) => b.z - a.z);

    const hits = [];
    for (const it of items) {
      if (it.type === "road") drawRoad(ctx, it.ref);
      else drawPrismNode(ctx, it.ref, hits);
    }
    S.hitBoxes = hits;

    drawParticles(ctx, dt);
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
    const h = Math.max(240, Math.floor(rect.height || 380));
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    if (w !== S.w || h !== S.h || dpr !== S.dpr) {
      S.w = w;
      S.h = h;
      S.dpr = dpr;
      S.canvas.width = Math.floor(w * dpr);
      S.canvas.height = Math.floor(h * dpr);
    }
  }

  function pickHit(clientX, clientY) {
    if (!S.canvas) return "";
    const rect = S.canvas.getBoundingClientRect();
    const x = clientX - rect.left;
    const y = clientY - rect.top;
    let best = null;
    for (const hb of S.hitBoxes) {
      const dx = Math.abs(x - hb.x);
      if (dx <= hb.r && y >= hb.topY && y <= hb.botY) {
        if (!best || hb.z < best.z) best = hb;
      }
    }
    return best ? best.id : "";
  }

  function bindInput() {
    const cv = S.canvas;
    if (!cv) return;

    cv.addEventListener("pointerdown", (ev) => {
      if (ev.button !== undefined && ev.button !== 0) return;
      S.dragging = true;
      S.dragMoved = false;
      S.dragX = ev.clientX;
      S.dragY = ev.clientY;
      S.dragPtrId = ev.pointerId;
      try { cv.setPointerCapture(ev.pointerId); } catch (_) {}
    });

    cv.addEventListener("pointermove", (ev) => {
      if (S.dragging && ev.pointerId === S.dragPtrId) {
        const dx = ev.clientX - S.dragX;
        const dy = ev.clientY - S.dragY;
        if (Math.hypot(dx, dy) > 3) S.dragMoved = true;
        S.dragX = ev.clientX;
        S.dragY = ev.clientY;
        S.targetYaw += dx * 0.008;
        S.targetPitch = clamp(S.targetPitch + dy * 0.007, 0.22, 1.25);
        return;
      }
      const hit = pickHit(ev.clientX, ev.clientY);
      if (hit !== S.hoveredId) {
        S.hoveredId = hit;
        cv.style.cursor = hit ? "pointer" : "grab";
        if (!S.selectedId) renderInspector();
      }
    });

    const endDrag = (ev) => {
      if (!S.dragging || ev.pointerId !== S.dragPtrId) return;
      S.dragging = false;
      S.dragPtrId = null;
      if (!S.dragMoved) {
        const hit = pickHit(ev.clientX, ev.clientY);
        S.selectedId = (hit && S.selectedId === hit) ? "" : hit;
        renderInspector();
      }
    };
    cv.addEventListener("pointerup", endDrag);
    cv.addEventListener("pointercancel", endDrag);

    // Non-passive Shift+Wheel zoom so page scrolling never gets hijacked
    cv.addEventListener("wheel", (ev) => {
      if (!ev.shiftKey) return;
      ev.preventDefault();
      zoomBy(ev.deltaY < 0 ? 1.12 : 0.89);
    }, { passive: false });
  }

  function updateButtons() {
    if (S.orbitBtn) {
      S.orbitBtn.textContent = S.autoOrbit ? "Auto-Orbit: On" : "Auto-Orbit: Off";
      S.orbitBtn.classList.toggle("active", S.autoOrbit);
    }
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
    S.orbitBtn = document.getElementById("t3d-orbit-btn");
    S.pauseBtn = document.getElementById("t3d-pause-btn");
    S.docVisible = !document.hidden;

    const rm = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (rm) S.autoOrbit = false;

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

    if (S.orbitBtn) S.orbitBtn.onclick = () => toggleOrbit();
    if (S.pauseBtn) S.pauseBtn.onclick = () => togglePause();
    const zIn = document.getElementById("t3d-zoom-in");
    const zOut = document.getElementById("t3d-zoom-out");
    const rst = document.getElementById("t3d-reset-btn");
    if (zIn) zIn.onclick = () => zoomBy(1.16);
    if (zOut) zOut.onclick = () => zoomBy(0.86);
    if (rst) rst.onclick = () => resetView();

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
      spawnParticle("induk", "vault", COL.valid, { speed: 1.05, arcLift: 38, size: 4.2, glow: true });
      flashNode("vault", COL.valid, 0.9);
      pushFeed("valid", "bank", label || "Bank updated");
    } else if (kind === "gen_updated") {
      spawnParticle("vault", "induk", COL.induk, { speed: 0.95, arcLift: 36, size: 4.0, glow: true });
      flashNode("vault", COL.induk, 0.85);
      pushFeed("gen", "gen", label || "Combo gen update");
    } else if (kind === "job_output_ready") {
      const from = vpsId && S.nodeById.has(`vps:${vpsId}`) ? `vps:${vpsId}` : "induk";
      spawnParticle(from, "vault", COL.vault, { speed: 1.0, arcLift: 40, size: 4.0, glow: true });
      flashNode("vault", COL.vault, 0.8);
      pushFeed("output", vpsId || "output", label || "Output synced");
    } else if (kind === "cmd_ack") {
      const target = vpsId && S.nodeById.has(`vps:${vpsId}`) ? `vps:${vpsId}` : "";
      if (target) {
        spawnParticle(target, "induk", ev.ok === false ? COL.error : COL.starting, { speed: 1.1, arcLift: 32, size: 3.6 });
        flashNode(target, ev.ok === false ? COL.error : COL.starting, 0.75);
      }
      pushFeed(ev.ok === false ? "err" : "cmd", vpsId || "cmd", label || "Command ack");
    }
  }

  function resetView() {
    S.targetYaw = DEFAULT_CAM.yaw;
    S.targetPitch = DEFAULT_CAM.pitch;
    S.targetZoom = DEFAULT_CAM.zoom;
    S.selectedId = "";
    S.hoveredId = "";
    renderInspector();
  }

  function toggleOrbit() {
    S.autoOrbit = !S.autoOrbit;
    updateButtons();
  }

  function togglePause() {
    S.userPaused = !S.userPaused;
    updateButtons();
    if (!S.userPaused) ensureLoop();
  }

  function zoomBy(factor) {
    S.targetZoom = clamp(S.targetZoom * safeNum(factor, 1), 0.6, 2.0);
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

  window.Traffic3D = { mount, sync, pushEvent, resetView, toggleOrbit, togglePause, zoomBy, destroy };
})();
