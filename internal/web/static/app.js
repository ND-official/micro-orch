(() => {
  let currentTab = "metrics";
  let currentRange = "1h";
  let currentDir = "";
  let currentFilesCache = [];
  let customCharts = [];
  let scriptsCache = [];
  let execsCache = [];
  let execFilter = "all";
  let activeSSE = null;
  let metricsTimer = null;
  let lastOverview = null;

  const $ = (id) => document.getElementById(id);

  // ---------- Utilities ----------
  function escapeHTML(s) {
    return String(s ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function toast(msg, type = "info") {
    const c = $("toast-container");
    if (!c) return;
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = msg;
    c.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transform = "translateY(8px)";
      el.style.transition = "all 0.2s ease";
      setTimeout(() => el.remove(), 220);
    }, 3200);
  }

  async function copyText(text, okMsg = "Copied to clipboard") {
    try {
      await navigator.clipboard.writeText(text);
      toast(okMsg, "success");
    } catch {
      toast("Clipboard access blocked by browser", "warn");
    }
  }

  function fmtBytes(b) {
    const n = Number(b || 0);
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
    return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  function fmtMB(mb) {
    const n = Number(mb || 0);
    if (n >= 1024) return `${(n / 1024).toFixed(2)} GB`;
    return `${Math.round(n)} MB`;
  }

  function fmtTimestamp(unixSec) {
    if (!unixSec) return "—";
    const d = new Date(unixSec * 1000);
    return d.toLocaleString([], {
      month: "short", day: "numeric",
      hour: "2-digit", minute: "2-digit",
    });
  }

  function fmtAxisTime(unixSec, range) {
    if (!unixSec) return "";
    const d = new Date(unixSec * 1000);
    if (range === "2m") {
      return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
    }
    if (range === "7d") {
      return d.toLocaleDateString([], { month: "short", day: "numeric" });
    }
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    if (res.status === 401) {
      stopMetricsPolling();
      showLogin();
      throw new Error("Unauthorized");
    }
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = text; }
    if (!res.ok) {
      throw new Error((data && data.error) || text || `HTTP ${res.status}`);
    }
    return data;
  }

  // ---------- Auth & Shell ----------
  function showLogin() {
    $("app-shell").classList.add("hidden");
    $("login-view").classList.remove("hidden");
  }

  function showApp(me) {
    $("login-view").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    if (me && me.version) $("version-badge").textContent = me.version;
    if (me && me.username) $("sidebar-user").textContent = me.username;
    switchTab("metrics");
  }

  function startMetricsPolling() {
    stopMetricsPolling();
    metricsTimer = setInterval(() => {
      if (currentTab === "metrics" && !document.hidden) loadMetrics(true);
    }, 15000);
  }
  function stopMetricsPolling() {
    if (metricsTimer) {
      clearInterval(metricsTimer);
      metricsTimer = null;
    }
  }

  function switchTab(tab) {
    currentTab = tab;
    document.querySelectorAll(".nav-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tab);
    });
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.add("hidden"));
    const panel = $(`tab-${tab}`);
    if (panel) panel.classList.remove("hidden");
    $("sidebar").classList.remove("open");

    if (tab === "metrics") {
      loadMetrics();
      startMetricsPolling();
    } else {
      stopMetricsPolling();
    }
    if (tab === "scripts") loadScripts();
    if (tab === "files") loadFiles(currentDir);
    if (tab === "secrets") loadSecrets();
    if (tab === "executions") loadExecutions();
    if (tab === "settings") loadSettings();
  }

  $("nav-tabs").addEventListener("click", (e) => {
    const btn = e.target.closest(".nav-item");
    if (!btn) return;
    switchTab(btn.dataset.tab);
  });

  $("btn-menu-toggle").onclick = () => $("sidebar").classList.toggle("open");

  // ---------- Modal & SSE ----------
  function openModal(title, html) {
    closeSSE();
    $("modal-title").textContent = title;
    $("modal-body").innerHTML = html;
    $("modal-backdrop").classList.remove("hidden");
  }
  function closeSSE() {
    if (activeSSE) {
      activeSSE.close();
      activeSSE = null;
    }
  }
  function closeModal() {
    closeSSE();
    $("modal-backdrop").classList.add("hidden");
  }
  $("modal-close").onclick = closeModal;
  $("modal-backdrop").addEventListener("click", (e) => {
    if (e.target === $("modal-backdrop")) closeModal();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !$("modal-backdrop").classList.contains("hidden")) closeModal();
  });

  // XSS-safe ANSI SGR to HTML renderer
  function ansiToHTML(raw) {
    const safe = escapeHTML(raw);
    const map = {
      "1": "ansi-bold", "30": "ansi-gray", "31": "ansi-red", "32": "ansi-green",
      "33": "ansi-yellow", "34": "ansi-blue", "35": "ansi-magenta", "36": "ansi-cyan", "90": "ansi-gray",
    };
    let openSpans = 0;
    const html = safe.replace(/\x1b\[([0-9;]*)m/g, (_, codes) => {
      if (!codes || codes === "0") {
        const closing = "</span>".repeat(openSpans);
        openSpans = 0;
        return closing;
      }
      const classes = codes.split(";").map((c) => map[c]).filter(Boolean);
      if (!classes.length) return "";
      openSpans++;
      return `<span class="${classes.join(" ")}">`;
    });
    return html + "</span>".repeat(openSpans);
  }

  // ---------- Login / Logout / Restart ----------
  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("login-error").textContent = "";
    const btn = $("login-submit");
    btn.disabled = true;
    btn.textContent = "Verifying…";
    try {
      await api("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          username: $("login-user").value,
          password: $("login-pass").value,
          totp_code: $("login-totp").value,
        }),
      });
      const me = await api("/api/auth/me");
      showApp(me);
      toast("Signed in successfully", "success");
    } catch (err) {
      $("login-error").textContent = err.message;
    } finally {
      btn.disabled = false;
      btn.textContent = "Sign In to Control Panel";
    }
  });

  $("btn-logout").onclick = async () => {
    stopMetricsPolling();
    await fetch("/api/auth/logout", { method: "POST" });
    showLogin();
    toast("Signed out", "info");
  };

  $("btn-restart").onclick = async () => {
    if (!confirm("Restart the Micro-Orch daemon? Your VPS OS will not be affected.")) return;
    try { await api("/api/system/restart", { method: "POST" }); } catch {}
    toast("Restart signal sent — reloading in 3 seconds…", "warn");
    setTimeout(() => location.reload(), 3000);
  };

  // ---------- TAB 1: METRICS & CAPACITY ----------
  $("range-buttons").addEventListener("click", (e) => {
    const btn = e.target.closest("button");
    if (!btn) return;
    document.querySelectorAll("#range-buttons button").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    currentRange = btn.dataset.range;
    loadMetrics();
  });

  $("btn-refresh-metrics").onclick = () => {
    loadMetrics();
    toast("Metrics refreshed", "info");
  };

  $("btn-add-chart").onclick = () => {
    const options = [
      { key: "net_rx_kb", title: "Network Download (KB/s)", desc: "Incoming network throughput across non-loopback interfaces", color: "#2dd4bf", unit: "KB/s" },
      { key: "net_tx_kb", title: "Network Upload (KB/s)", desc: "Outgoing network throughput across non-loopback interfaces", color: "#fb7185", unit: "KB/s" },
      { key: "swap_used_mb", title: "Swap Memory Used (MB)", desc: "Linux swap usage (important on 1–2 GB RAM servers)", color: "#f97316", unit: "MB" },
    ];
    openModal("Add Custom Telemetry Chart", `
      <p class="muted sm-text">Choose an additional Linux <code>/proc</code> metric to pin to your dashboard:</p>
      <div class="stack mt">
        ${options.map((o) => {
          const added = customCharts.includes(o.key);
          return `
            <div class="card item-card">
              <div>
                <strong>${escapeHTML(o.title)}</strong>
                <div class="muted sm-text">${escapeHTML(o.desc)}</div>
              </div>
              <button class="btn ${added ? "ghost" : "primary"} sm" ${added ? "disabled" : `onclick="window._addCustomChart('${o.key}')"`}>
                ${added ? "Added" : "+ Add Chart"}
              </button>
            </div>
          `;
        }).join("")}
      </div>
    `);
  };

  window._addCustomChart = (key) => {
    if (!customCharts.includes(key)) customCharts.push(key);
    closeModal();
    loadMetrics();
    toast(`Added ${key} chart`, "success");
  };

  window._removeCustomChart = (key) => {
    customCharts = customCharts.filter((k) => k !== key);
    if (lastOverview) renderCharts(lastOverview);
  };

  function barColor(pct, baseColor) {
    if (pct >= 88) return "#f43f5e";
    if (pct >= 72) return "#f59e0b";
    return baseColor;
  }

  async function loadMetrics(silent = false) {
    try {
      const ov = await api(`/api/metrics/overview?range=${encodeURIComponent(currentRange)}`);
      lastOverview = ov;
      renderHealthHero(ov);
      renderCapacityCards(ov);
      renderCharts(ov);
    } catch (err) {
      if (!silent) toast(`Failed to load metrics: ${err.message}`, "error");
    }
  }

  function renderHealthHero(ov) {
    const score = Number(ov.health?.score ?? 100);
    $("health-score").textContent = `${score}%`;

    const circ = 2 * Math.PI * 50;
    const offset = circ * (1 - Math.max(0, Math.min(100, score)) / 100);
    const ring = $("health-ring-fg");
    ring.style.strokeDashoffset = offset.toFixed(2);
    const ringColor = score >= 80 ? "#10b981" : score >= 50 ? "#f59e0b" : "#f43f5e";
    ring.style.stroke = ringColor;

    $("health-status-title").textContent =
      score >= 85 ? "Server Running Smoothly" :
      score >= 60 ? "Moderate Resource Load" : "High Load / Attention Needed";

    const latest = ov.latest || (ov.samples && ov.samples[ov.samples.length - 1]) || {};
    const host = ov.host || {};
    const specs = [];
    if (host.cpu_cores) specs.push(`${host.cpu_cores} vCPU`);
    if (latest.ram_total_mb) specs.push(`${fmtMB(latest.ram_total_mb)} RAM`);
    if (latest.disk_total_gb) specs.push(`${Number(latest.disk_total_gb).toFixed(1)} GB Disk`);
    if (host.os && host.arch) specs.push(`${host.os}/${host.arch}`);
    $("host-specs-line").textContent = specs.length ? `Detected Host Capacity: ${specs.join("  •  ")}` : "Waiting for initial hardware sample…";

    const pens = [];
    if (ov.health?.p_ram) pens.push(`<span class="badge rose">RAM -${ov.health.p_ram}</span>`);
    if (ov.health?.p_cpu) pens.push(`<span class="badge amber">CPU -${ov.health.p_cpu}</span>`);
    if (ov.health?.p_disk) pens.push(`<span class="badge amber">Disk -${ov.health.p_disk}</span>`);
    if (ov.health?.p_fail) pens.push(`<span class="badge rose">Failures -${ov.health.p_fail}</span>`);
    if (!pens.length) pens.push(`<span class="badge green">Zero Penalties</span>`);
    $("health-penalties").innerHTML = pens.join("");

    const inds = [
      ["Orchestrator", true, "Active"],
      ["Scheduler", !!ov.services?.scheduler, ov.services?.scheduler ? "Running" : "Idle"],
      ["Telegram Bot", !!ov.services?.bot, ov.services?.bot ? "Connected" : "Not Configured"],
      ["Log Tunnel", !!ov.services?.tunnel, ov.services?.tunnel ? "Connected" : "Standby (0 MB)"],
    ];
    $("svc-indicators").innerHTML = inds.map(([name, up, label]) => `
      <span class="ind-pill">
        <span class="dot ${up ? "up" : "down"}"></span>
        <strong>${name}</strong>
        <span class="ind-state">${label}</span>
      </span>
    `).join("");
  }

  function renderCapacityCards(ov) {
    const latest = ov.latest || (ov.samples && ov.samples[ov.samples.length - 1]) || {};
    const host = ov.host || {};

    const cpuPct = Number(latest.cpu_pct || 0);
    const cpuFree = Math.max(0, 100 - cpuPct);

    const ramUsed = Number(latest.ram_used_mb || 0);
    const ramTotal = Number(latest.ram_total_mb || 0);
    const ramPct = ramTotal > 0 ? (ramUsed / ramTotal) * 100 : 0;
    const ramFree = Math.max(0, ramTotal - ramUsed);

    const diskUsed = Number(latest.disk_used_gb || 0);
    const diskTotal = Number(latest.disk_total_gb || 0);
    const diskPct = diskTotal > 0 ? (diskUsed / diskTotal) * 100 : 0;
    const diskFree = Math.max(0, diskTotal - diskUsed);

    const active = Number(latest.active_scripts_count || 0);
    const swapMB = Number(latest.swap_used_mb || 0);
    const runs24 = Number(host.total_runs_24h || 0);
    const fails24 = Number(host.failed_runs_24h || 0);
    const scriptsCount = Number(host.scripts_count || 0);

    $("capacity-cards").innerHTML = `
      <div class="kpi-card">
        <div class="kpi-top">
          <span class="kpi-label">CPU Load</span>
          <span class="kpi-icon" style="background:var(--sky-soft);color:var(--sky)">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/></svg>
          </span>
        </div>
        <div class="kpi-val">${cpuPct.toFixed(1)}% <small>of ${host.cpu_cores || 1} vCPU</small></div>
        <div class="cap-track"><div class="cap-fill" style="width:${Math.min(100, cpuPct).toFixed(1)}%;background:${barColor(cpuPct, "#38bdf8")}"></div></div>
        <div class="kpi-foot"><span>Capacity: 100%</span><span>${cpuFree.toFixed(1)}% headroom</span></div>
      </div>

      <div class="kpi-card">
        <div class="kpi-top">
          <span class="kpi-label">Memory (RAM)</span>
          <span class="kpi-icon" style="background:var(--green-soft);color:var(--green)">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="6" width="20" height="12" rx="2"/><line x1="6" y1="10" x2="6" y2="14"/><line x1="10" y1="10" x2="10" y2="14"/><line x1="14" y1="10" x2="14" y2="14"/><line x1="18" y1="10" x2="18" y2="14"/></svg>
          </span>
        </div>
        <div class="kpi-val">${fmtMB(ramUsed)} <small>/ ${ramTotal > 0 ? fmtMB(ramTotal) : "—"}</small></div>
        <div class="cap-track"><div class="cap-fill" style="width:${Math.min(100, ramPct).toFixed(1)}%;background:${barColor(ramPct, "#10b981")}"></div></div>
        <div class="kpi-foot"><span>${ramPct.toFixed(1)}% used</span><span>${ramTotal > 0 ? `${fmtMB(ramFree)} available` : "Sampling…"}</span></div>
      </div>

      <div class="kpi-card">
        <div class="kpi-top">
          <span class="kpi-label">Disk Storage</span>
          <span class="kpi-icon" style="background:var(--amber-soft);color:var(--amber)">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg>
          </span>
        </div>
        <div class="kpi-val">${diskUsed.toFixed(2)} GB <small>/ ${diskTotal > 0 ? `${diskTotal.toFixed(1)} GB` : "—"}</small></div>
        <div class="cap-track"><div class="cap-fill" style="width:${Math.min(100, diskPct).toFixed(1)}%;background:${barColor(diskPct, "#f59e0b")}"></div></div>
        <div class="kpi-foot"><span>${diskPct.toFixed(1)}% used</span><span>${diskTotal > 0 ? `${diskFree.toFixed(1)} GB free` : "Sampling…"}</span></div>
      </div>

      <div class="kpi-card">
        <div class="kpi-top">
          <span class="kpi-label">Scripts &amp; Swap</span>
          <span class="kpi-icon" style="background:var(--violet-soft);color:var(--violet)">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg>
          </span>
        </div>
        <div class="kpi-val">${active} <small>running / ${scriptsCount} total</small></div>
        <div class="cap-track"><div class="cap-fill" style="width:${runs24 > 0 ? Math.max(8, ((runs24 - fails24) / runs24) * 100).toFixed(0) : 0}%;background:#a78bfa"></div></div>
        <div class="kpi-foot"><span>24h runs: ${runs24} (${fails24} failed)</span><span>Swap: ${fmtMB(swapMB)}</span></div>
      </div>
    `;
  }

  function renderCharts(ov) {
    const pts = ov.samples || [];
    const latest = ov.latest || (pts.length ? pts[pts.length - 1] : {});
    const ramTotal = Number(latest.ram_total_mb || 0);
    const diskTotal = Number(latest.disk_total_gb || 0);

    const customMeta = {
      net_rx_kb: { title: "Network Download", unit: "KB/s", color: "#2dd4bf", subtitle: "Incoming throughput" },
      net_tx_kb: { title: "Network Upload", unit: "KB/s", color: "#fb7185", subtitle: "Outgoing throughput" },
      swap_used_mb: { title: "Swap Memory", unit: "MB", color: "#f97316", subtitle: "Swap space in use" },
    };

    const charts = [
      {
        title: "CPU Usage",
        subtitle: "Scaled against 100% total CPU ceiling",
        key: "cpu_pct",
        unit: "%",
        color: "#38bdf8",
        fixedMax: 100,
        capacityLabel: "100% Ceiling",
      },
      {
        title: "RAM Usage",
        subtitle: ramTotal > 0 ? `Scaled against ${fmtMB(ramTotal)} server RAM` : "Physical memory in use",
        key: "ram_used_mb",
        unit: "MB",
        color: "#10b981",
        fixedMax: ramTotal > 0 ? ramTotal : null,
        capacityLabel: ramTotal > 0 ? `Server RAM (${fmtMB(ramTotal)})` : null,
      },
      {
        title: "Storage Usage",
        subtitle: diskTotal > 0 ? `Scaled against ${diskTotal.toFixed(1)} GB disk capacity` : "Disk space in use",
        key: "disk_used_gb",
        unit: "GB",
        color: "#f59e0b",
        fixedMax: diskTotal > 0 ? diskTotal : null,
        capacityLabel: diskTotal > 0 ? `Disk Capacity (${diskTotal.toFixed(1)} GB)` : null,
      },
      {
        title: "Active Python Scripts",
        subtitle: "Concurrent worker executions over time",
        key: "active_scripts_count",
        unit: "",
        color: "#a78bfa",
        fixedMax: null,
        integer: true,
      },
      ...customCharts.map((k) => ({
        ...(customMeta[k] || { title: k, unit: "", color: "#f472b6", subtitle: "Custom metric" }),
        key: k,
        custom: true,
      })),
    ];

    const grid = $("chart-grid");
    grid.innerHTML = charts.map((c, i) => {
      const vals = pts.map((p) => Number(p[c.key] || 0));
      const cur = vals.length ? vals[vals.length - 1] : Number(latest[c.key] || 0);
      const peak = vals.length ? Math.max(...vals) : cur;
      const avg = vals.length ? vals.reduce((a, b) => a + b, 0) / vals.length : cur;
      const fmtVal = (v) => c.integer ? `${Math.round(v)}` : `${v.toFixed(c.unit === "GB" ? 2 : 1)}${c.unit ? " " + c.unit : ""}`;
      return `
        <div class="card chart-card">
          <div class="chart-head">
            <div class="chart-title-wrap">
              <div class="chart-title">
                <span class="chart-swatch" style="background:${c.color}"></span>
                <span>${escapeHTML(c.title)}</span>
              </div>
              <span class="chart-sub">${escapeHTML(c.subtitle || "")}</span>
            </div>
            <div class="row gap">
              <div class="chart-stats">
                <span>Now <strong>${fmtVal(cur)}</strong></span>
                <span>Avg <strong>${fmtVal(avg)}</strong></span>
                <span>Peak <strong>${fmtVal(peak)}</strong></span>
              </div>
              ${c.custom ? `<button class="btn ghost xs" title="Remove chart" onclick="window._removeCustomChart('${c.key}')">✕</button>` : ""}
            </div>
          </div>
          <div class="chart-canvas-wrap">
            <canvas id="chart-${i}"></canvas>
            <div id="chart-tt-${i}" class="chart-tooltip hidden"></div>
          </div>
        </div>
      `;
    }).join("");

    charts.forEach((c, i) => {
      drawInteractiveChart($(`chart-${i}`), $(`chart-tt-${i}`), pts, c);
    });
  }

  function drawInteractiveChart(canvas, tooltipEl, samples, cfg) {
    if (!canvas) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const cssW = canvas.clientWidth || 440;
    const cssH = canvas.clientHeight || 220;
    canvas.width = Math.floor(cssW * dpr);
    canvas.height = Math.floor(cssH * dpr);

    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);

    const padL = 58;
    const padR = 16;
    const padT = 18;
    const padB = 30;
    const plotW = Math.max(40, cssW - padL - padR);
    const plotH = Math.max(40, cssH - padT - padB);

    const values = samples.map((p) => Number(p[cfg.key] || 0));
    const timestamps = samples.map((p) => Number(p.timestamp || 0));

    let yMax;
    if (cfg.fixedMax && cfg.fixedMax > 0) {
      yMax = cfg.fixedMax;
    } else {
      const rawMax = Math.max(...values, cfg.integer ? 2 : 1);
      yMax = cfg.integer ? Math.max(2, Math.ceil(rawMax * 1.25)) : rawMax * 1.2;
    }
    const yMin = 0;

    function fmtY(v) {
      if (cfg.unit === "%") return `${Math.round(v)}%`;
      if (cfg.unit === "GB") return `${v.toFixed(v < 10 ? 1 : 0)}G`;
      if (cfg.unit === "MB") return v >= 1024 ? `${(v / 1024).toFixed(1)}G` : `${Math.round(v)}M`;
      if (cfg.unit === "KB/s") return `${Math.round(v)}K`;
      return cfg.integer ? `${Math.round(v)}` : v.toFixed(1);
    }

    function render(hoverIdx = -1) {
      ctx.clearRect(0, 0, cssW, cssH);

      // Horizontal gridlines + Y-axis labels
      const ticks = 4;
      ctx.font = "11px Inter, -apple-system, sans-serif";
      ctx.textAlign = "right";
      ctx.textBaseline = "middle";

      for (let t = 0; t <= ticks; t++) {
        const frac = t / ticks;
        const val = yMin + (yMax - yMin) * (1 - frac);
        const y = padT + plotH * frac;

        ctx.strokeStyle = t === 0 && cfg.fixedMax ? "rgba(148, 163, 184, 0.28)" : "rgba(148, 163, 184, 0.11)";
        ctx.lineWidth = 1;
        ctx.setLineDash(t === 0 && cfg.fixedMax ? [5, 4] : []);
        ctx.beginPath();
        ctx.moveTo(padL, y);
        ctx.lineTo(padL + plotW, y);
        ctx.stroke();

        ctx.fillStyle = "#8b9bb4";
        ctx.fillText(fmtY(val), padL - 8, y);
      }
      ctx.setLineDash([]);

      // Capacity ceiling label
      if (cfg.capacityLabel) {
        ctx.textAlign = "right";
        ctx.textBaseline = "bottom";
        ctx.fillStyle = "rgba(148, 163, 184, 0.65)";
        ctx.font = "10.5px Inter, -apple-system, sans-serif";
        ctx.fillText(cfg.capacityLabel, padL + plotW - 4, padT - 3);
      }

      if (!values.length) {
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillStyle = "#8b9bb4";
        ctx.font = "12.5px Inter, -apple-system, sans-serif";
        ctx.fillText("Collecting samples… (updates automatically every 15–30s)", padL + plotW / 2, padT + plotH / 2);
        return;
      }

      // Compute coordinates
      const ptsXY = values.map((v, idx) => {
        const x = values.length === 1
          ? padL + plotW / 2
          : padL + (idx / (values.length - 1)) * plotW;
        const clamped = Math.max(yMin, Math.min(yMax, v));
        const y = padT + plotH - ((clamped - yMin) / (yMax - yMin || 1)) * plotH;
        return { x, y, v, ts: timestamps[idx] };
      });

      // X-axis time labels
      ctx.font = "11px Inter, -apple-system, sans-serif";
      ctx.fillStyle = "#8b9bb4";
      ctx.textBaseline = "top";
      const xTickCount = Math.min(5, ptsXY.length);
      for (let i = 0; i < xTickCount; i++) {
        const idx = xTickCount === 1 ? 0 : Math.round((i / (xTickCount - 1)) * (ptsXY.length - 1));
        const pt = ptsXY[idx];
        ctx.textAlign = i === 0 ? "left" : i === xTickCount - 1 ? "right" : "center";
        ctx.fillText(fmtAxisTime(pt.ts, currentRange), pt.x, padT + plotH + 8);
      }

      // Gradient area fill
      if (ptsXY.length > 1) {
        const grad = ctx.createLinearGradient(0, padT, 0, padT + plotH);
        grad.addColorStop(0, cfg.color + "44");
        grad.addColorStop(1, cfg.color + "02");

        ctx.beginPath();
        ctx.moveTo(ptsXY[0].x, padT + plotH);
        ptsXY.forEach((p) => ctx.lineTo(p.x, p.y));
        ctx.lineTo(ptsXY[ptsXY.length - 1].x, padT + plotH);
        ctx.closePath();
        ctx.fillStyle = grad;
        ctx.fill();
      }

      // Line stroke
      ctx.strokeStyle = cfg.color;
      ctx.lineWidth = 2.2;
      ctx.lineJoin = "round";
      ctx.lineCap = "round";
      ctx.beginPath();
      ptsXY.forEach((p, idx) => {
        if (idx === 0) ctx.moveTo(p.x, p.y);
        else ctx.lineTo(p.x, p.y);
      });
      ctx.stroke();

      // Latest point dot
      const last = ptsXY[ptsXY.length - 1];
      ctx.fillStyle = cfg.color;
      ctx.beginPath();
      ctx.arc(last.x, last.y, 3.5, 0, Math.PI * 2);
      ctx.fill();

      // Hover crosshair & point
      if (hoverIdx >= 0 && hoverIdx < ptsXY.length) {
        const hp = ptsXY[hoverIdx];
        ctx.strokeStyle = "rgba(226, 232, 240, 0.35)";
        ctx.lineWidth = 1;
        ctx.setLineDash([3, 3]);
        ctx.beginPath();
        ctx.moveTo(hp.x, padT);
        ctx.lineTo(hp.x, padT + plotH);
        ctx.stroke();
        ctx.setLineDash([]);

        ctx.fillStyle = "#070b14";
        ctx.strokeStyle = cfg.color;
        ctx.lineWidth = 2.5;
        ctx.beginPath();
        ctx.arc(hp.x, hp.y, 5, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
      }
    }

    render(-1);

    if (!values.length) return;

    canvas.onmousemove = (e) => {
      const rect = canvas.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const frac = Math.max(0, Math.min(1, (mx - padL) / plotW));
      const idx = Math.round(frac * (values.length - 1));
      render(idx);

      const v = values[idx];
      const ts = timestamps[idx];
      const xPx = values.length === 1 ? padL + plotW / 2 : padL + (idx / (values.length - 1)) * plotW;
      const clamped = Math.max(yMin, Math.min(yMax, v));
      const yPx = padT + plotH - ((clamped - yMin) / (yMax - yMin || 1)) * plotH;

      let capInfo = "";
      if (cfg.fixedMax && cfg.fixedMax > 0) {
        const pct = (v / cfg.fixedMax) * 100;
        const freePct = Math.max(0, 100 - pct);
        capInfo = `<div class="muted" style="font-size:11px">${pct.toFixed(1)}% of capacity • ${freePct.toFixed(1)}% headroom</div>`;
      }
      const valStr = cfg.integer ? `${Math.round(v)}` : `${v.toFixed(cfg.unit === "GB" ? 2 : 1)}${cfg.unit ? " " + cfg.unit : ""}`;
      tooltipEl.innerHTML = `
        <div class="tt-time">${escapeHTML(fmtTimestamp(ts))}</div>
        <div><strong style="color:${cfg.color}">${escapeHTML(valStr)}</strong></div>
        ${capInfo}
      `;
      tooltipEl.style.left = `${Math.max(70, Math.min(cssW - 70, xPx))}px`;
      tooltipEl.style.top = `${Math.max(44, yPx)}px`;
      tooltipEl.classList.remove("hidden");
    };

    canvas.onmouseleave = () => {
      render(-1);
      tooltipEl.classList.add("hidden");
    };
  }

  let resizeTimer = null;
  window.addEventListener("resize", () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      if (currentTab === "metrics" && lastOverview) renderCharts(lastOverview);
    }, 150);
  });

  // ---------- TAB 2: SCRIPTS, TEMPLATES & CONFIG ----------
  $("btn-from-template").onclick = async () => {
    const tpls = await api("/api/templates");
    openModal("Starter Template Gallery", `
      <p class="muted sm-text">Deploy a ready-to-run Python script with pre-configured <code>import orch</code> progress bars and dynamic inputs:</p>
      <div class="stack mt">
        ${(tpls || []).map((t) => `
          <div class="card item-card">
            <div>
              <div class="row gap">
                <strong>${escapeHTML(t.name)}</strong>
                <span class="badge sky">${escapeHTML(t.trigger_type)}</span>
              </div>
              <div class="muted sm-text mt-sm">${escapeHTML(t.description)}</div>
            </div>
            <button class="btn primary sm" onclick="window._openInstallTpl('${escapeHTML(t.id)}')">Install Template</button>
          </div>
        `).join("")}
      </div>
    `);
  };

  window._openInstallTpl = (tplID) => {
    openModal("Install Starter Template", `
      <form id="install-tpl-form" class="stack-md">
        <label class="field">
          <span>Script Folder Name</span>
          <input name="name" required value="${escapeHTML(tplID)}" placeholder="my-script">
          <small class="field-hint">Lowercase letters, numbers, and hyphens. Created inside <code>scripts/</code>.</small>
        </label>
        <div class="row between">
          <button type="button" class="btn ghost" onclick="document.getElementById('modal-close').click()">Cancel</button>
          <button type="submit" class="btn primary">Install &amp; Create</button>
        </div>
      </form>
    `);
    $("install-tpl-form").onsubmit = async (e) => {
      e.preventDefault();
      const name = e.target.name.value.trim();
      if (!name) return;
      try {
        await api("/api/scripts/from-template", { method: "POST", body: JSON.stringify({ template_id: tplID, name }) });
        closeModal();
        loadScripts();
        toast(`Installed template "${name}"`, "success");
      } catch (err) {
        toast(err.message, "error");
      }
    };
  };

  $("btn-new-script").onclick = () => {
    openModal("Create New Python Script", `
      <form id="new-script-form" class="stack-md">
        <div class="form-grid-2">
          <label class="field">
            <span>Script Name</span>
            <input name="name" required placeholder="daily-scraper">
          </label>
          <label class="field">
            <span>Trigger Mode</span>
            <select name="trigger_type">
              <option value="manual">Manual (On-Demand)</option>
              <option value="cron">Alarm-Style Cron</option>
              <option value="24x7">24/7 Continuous Daemon</option>
              <option value="interval">Interval (Gap-Time)</option>
              <option value="webhook">Webhook (Bearer Auth)</option>
            </select>
          </label>
        </div>
        <label class="field">
          <span>Cron Expression (only if Trigger = Cron)</span>
          <input name="cron_expr" placeholder="0 8 * * 1,3,5  (8:00 AM Mon/Wed/Fri)">
        </label>
        <div class="form-grid-2">
          <label class="field">
            <span>Execution Timeout (minutes, 0 = none)</span>
            <input name="timeout_minutes" type="number" min="0" value="0" placeholder="e.g. 10">
          </label>
          <label class="field">
            <span>Log Delivery Format</span>
            <select name="log_delivery">
              <option value="file_html" selected>HTML File (.html) — Default</option>
              <option value="file_md">Markdown File (.md)</option>
              <option value="link" disabled>Via Link (Disabled for now)</option>
              <option value="none">Summary Only (No Log File)</option>
            </select>
          </label>
        </div>
        <label class="field">
          <span>Python Packages (optional — <code>requirements.txt</code>, isolated per script via <code>uv</code>)</span>
          <textarea name="requirements" rows="3" placeholder="requests==2.32.3&#10;beautifulsoup4&#10;pandas"></textarea>
          <small class="field-hint">One package per line. Each script gets its own isolated <code>.venv</code> so package versions never conflict.</small>
        </label>
        <label class="field">
          <span>Python Code (main.py)</span>
          <textarea name="code" rows="8">import time
import orch

orch.progress(20, "Starting task...")
time.sleep(1)
print("Hello from Micro-Orch!")
orch.progress(100, "Completed successfully")
</textarea>
        </label>
        <div class="row between">
          <button type="button" class="btn ghost" onclick="document.getElementById('modal-close').click()">Cancel</button>
          <button type="submit" class="btn primary">Create Script</button>
        </div>
      </form>
    `);
    $("new-script-form").onsubmit = async (e) => {
      e.preventDefault();
      try {
        const fd = new FormData(e.target);
        const payload = Object.fromEntries(fd);
        payload.timeout_seconds = Math.max(0, Math.round(Number(payload.timeout_minutes || 0) * 60));
        delete payload.timeout_minutes;
        const res = await api("/api/scripts", { method: "POST", body: JSON.stringify(payload) });
        closeModal();
        loadScripts();
        if (res.webhook_token) {
          openModal("Webhook Token Created", `
            <p class="muted">Save this Bearer token now — it is stored as a SHA-256 hash and will not be shown again:</p>
            <pre class="code-box mt-sm">POST /api/webhooks/${res.id}\nAuthorization: Bearer ${escapeHTML(res.webhook_token)}</pre>
            <div class="row gap mt">
              <button class="btn primary sm" onclick="navigator.clipboard.writeText('${escapeHTML(res.webhook_token)}')">Copy Token</button>
            </div>
          `);
        } else {
          toast(`Created script "${res.name}"`, "success");
        }
      } catch (err) {
        toast(err.message, "error");
      }
    };
  };

  function triggerBadgeClass(t) {
    if (t === "24x7") return "green";
    if (t === "cron") return "sky";
    if (t === "webhook") return "violet";
    if (t === "interval") return "amber";
    return "";
  }

  let scriptsPollTimer = null;
  function logDeliveryLabel(d) {
    if (d === "file_md") return ".md";
    if (d === "none") return "no-file";
    return ".html";
  }

  async function loadScripts() {
    if (scriptsPollTimer) { clearTimeout(scriptsPollTimer); scriptsPollTimer = null; }
    scriptsCache = (await api("/api/scripts")) || [];
    if (!scriptsCache.length) {
      let tpls = [];
      try { tpls = (await api("/api/templates")) || []; } catch {}
      $("scripts-list").innerHTML = `
        <div class="empty-state">
          <div class="empty-icon">🐍</div>
          <h3>No Python scripts configured yet</h3>
          <p>Create your first script from scratch or deploy one of the 4 built-in starter templates below in a single click:</p>
          <div class="tpl-quick-grid">
            ${tpls.map((t) => `
              <div class="tpl-card">
                <div>
                  <div class="row between">
                    <strong>${escapeHTML(t.name)}</strong>
                    <span class="badge sky">${escapeHTML(t.trigger_type)}</span>
                  </div>
                  <div class="muted sm-text mt-sm">${escapeHTML(t.description)}</div>
                </div>
                <button class="btn primary sm full" onclick="window._openInstallTpl('${escapeHTML(t.id)}')">+ Install ${escapeHTML(t.name)}</button>
              </div>
            `).join("")}
          </div>
        </div>
      `;
      return;
    }

    $("scripts-list").innerHTML = scriptsCache.map((s) => `
      <div class="card item-card">
        <div class="item-main">
          <div class="item-icon">🐍</div>
          <div style="min-width:0">
            <div class="row gap wrap">
              <strong>${escapeHTML(s.name)}</strong>
              <span class="badge ${triggerBadgeClass(s.trigger_type)}">${escapeHTML(s.trigger_type)}</span>
              ${s.cron_expr ? `<span class="badge">⏰ ${escapeHTML(s.cron_expr)}</span>` : ""}
              ${s.timeout_seconds > 0 ? `<span class="badge">⏱ ${Math.max(1, Math.round(s.timeout_seconds / 60))}m</span>` : ""}
              <span class="badge">📄 ${logDeliveryLabel(s.log_delivery)}</span>
              ${s.max_retries > 0 ? `<span class="badge amber">↻ ${s.max_retries} retries</span>` : ""}
              ${s.git_repo_url ? `<span class="badge violet">⎇ ${escapeHTML(s.git_branch || "main")}</span>` : ""}
            </div>
            <div class="item-meta">
              <span>Entry: <code>${escapeHTML(s.entry_file)}</code></span>
              <span>TZ: ${escapeHTML(s.timezone || "UTC")}</span>
              ${s.next_run_at ? `<span>Next run: ${fmtTimestamp(s.next_run_at)}</span>` : ""}
              ${s.last_synced_at ? `<span>Synced: ${fmtTimestamp(s.last_synced_at)}</span>` : ""}
            </div>
          </div>
        </div>
        <div class="row gap wrap">
          ${s.is_running
            ? `<button class="btn running sm" data-run-btn="${s.id}" onclick="window._openLiveTerminal(${s.running_exec_id}, '${escapeHTML(s.name)}')"><span class="pulse-dot"></span> Running…</button>`
            : `<button class="btn primary sm" data-run-btn="${s.id}" onclick="window._runScript(${s.id})">▶ Run Now</button>`}
          <button class="btn sm" onclick="window._configScript(${s.id})">Configure</button>
          ${s.git_repo_url ? `<button class="btn sm" onclick="window._syncGit(${s.id})">Sync Git</button>` : ""}
          <button class="btn danger sm" onclick="window._delScript(${s.id})">Delete</button>
        </div>
      </div>
    `).join("");

    if (scriptsCache.some((x) => x.is_running) && currentTab === "scripts") {
      scriptsPollTimer = setTimeout(() => {
        if (currentTab === "scripts") loadScripts();
      }, 3000);
    }
  }

  window._configScript = (id) => {
    const s = scriptsCache.find((x) => x.id === id);
    if (!s) return;
    const otherScripts = scriptsCache.filter((x) => x.id !== id);
    const chainOpts = (sel) => `<option value="">None</option>` + otherScripts.map((o) =>
      `<option value="${o.id}" ${sel === o.id ? "selected" : ""}>${escapeHTML(o.name)} (#${o.id})</option>`
    ).join("");

    openModal(`Configure — ${s.name}`, `
      <form id="cfg-script-form" class="stack-md">
        <div class="form-grid-2">
          <label class="field">
            <span>Trigger Mode</span>
            <select name="trigger_type">
              ${["manual", "cron", "24x7", "interval", "webhook"].map((m) => `<option value="${m}" ${s.trigger_type === m ? "selected" : ""}>${m}</option>`).join("")}
            </select>
          </label>
          <label class="field">
            <span>Cron Expression</span>
            <input name="cron_expr" value="${escapeHTML(s.cron_expr || "")}" placeholder="0 8 * * *">
          </label>
          <label class="field">
            <span>Timezone</span>
            <input name="timezone" value="${escapeHTML(s.timezone || "UTC")}">
          </label>
          <label class="field">
            <span>Execution Timeout (minutes, 0 = none)</span>
            <input name="timeout_minutes" type="number" min="0" value="${s.timeout_seconds ? Math.max(1, Math.round(s.timeout_seconds / 60)) : 0}" placeholder="e.g. 10">
          </label>
          <label class="field">
            <span>Log Delivery Format</span>
            <select name="log_delivery">
              <option value="file_html" ${(!s.log_delivery || s.log_delivery === "file_html") ? "selected" : ""}>HTML File (.html) — Default</option>
              <option value="file_md" ${s.log_delivery === "file_md" ? "selected" : ""}>Markdown File (.md)</option>
              <option value="link" disabled>Via Link (Disabled for now)</option>
              <option value="none" ${s.log_delivery === "none" ? "selected" : ""}>Summary Only (No Log File)</option>
            </select>
          </label>
          <label class="field">
            <span>Auto-Retry Count (0–5)</span>
            <input name="max_retries" type="number" min="0" max="5" value="${s.max_retries || 0}">
          </label>
          <label class="field">
            <span>Retry Backoff (seconds)</span>
            <input name="retry_backoff_sec" type="number" min="5" value="${s.retry_backoff_sec || 30}">
          </label>
          <label class="field">
            <span>Duration Anomaly Alert (sec, 0 = auto 3x)</span>
            <input name="anomaly_threshold_sec" type="number" min="0" value="${s.anomaly_threshold_sec || 0}">
          </label>
          <label class="field">
            <span>Chain On Success</span>
            <select name="on_success_script_id">${chainOpts(s.on_success_script_id)}</select>
          </label>
          <label class="field">
            <span>Chain On Failure</span>
            <select name="on_failure_script_id">${chainOpts(s.on_failure_script_id)}</select>
          </label>
        </div>

        <div class="form-grid-2">
          <label class="field">
            <span>Git HTTPS Repo URL (optional)</span>
            <input name="git_repo_url" value="${escapeHTML(s.git_repo_url || "")}" placeholder="https://github.com/user/repo.git">
          </label>
          <label class="field">
            <span>Git Branch</span>
            <input name="git_branch" value="${escapeHTML(s.git_branch || "main")}" placeholder="main">
          </label>
        </div>

        <label class="field">
          <span>Python Packages (<code>requirements.txt</code> — Isolated Per-Script <code>.venv</code>)</span>
          <textarea name="requirements" rows="4" placeholder="requests==2.32.3&#10;pandas">${escapeHTML(s.requirements || "")}</textarea>
          <small class="field-hint">One package per line (e.g. <code>requests==2.32.3</code>). Installed automatically in this script's isolated <code>.venv</code> on next run — zero version conflicts with other scripts.</small>
        </label>

        <label class="field">
          <span>Dynamic Run Inputs Schema (JSON Array)</span>
          <textarea name="inputs_schema_json" rows="4">${escapeHTML(s.inputs_schema_json || "[]")}</textarea>
          <small class="field-hint">Example: <code>[{"name":"ROWS","label":"Row Count","type":"number","default":"500"}]</code></small>
        </label>

        <div class="row between">
          <button type="button" class="btn ghost" onclick="document.getElementById('modal-close').click()">Cancel</button>
          <button type="submit" class="btn primary">Save Configuration</button>
        </div>
      </form>
    `);

    $("cfg-script-form").onsubmit = async (e) => {
      e.preventDefault();
      const f = e.target;
      const toOptInt = (v) => (v ? Number(v) : null);
      try {
        await api(`/api/scripts/${id}/config`, {
          method: "PUT",
          body: JSON.stringify({
            trigger_type: f.trigger_type.value,
            cron_expr: f.cron_expr.value.trim(),
            timezone: f.timezone.value.trim() || "UTC",
            max_retries: Number(f.max_retries.value || 0),
            retry_backoff_sec: Number(f.retry_backoff_sec.value || 30),
            anomaly_threshold_sec: Number(f.anomaly_threshold_sec.value || 0),
            on_success_script_id: toOptInt(f.on_success_script_id.value),
            on_failure_script_id: toOptInt(f.on_failure_script_id.value),
            git_repo_url: f.git_repo_url.value.trim(),
            git_branch: f.git_branch.value.trim() || "main",
            timeout_seconds: Math.max(0, Math.round(Number(f.timeout_minutes.value || 0) * 60)),
            log_delivery: f.log_delivery.value || "file_html",
            inputs_schema_json: f.inputs_schema_json.value.trim() || "[]",
            requirements: f.requirements.value,
          }),
        });
        closeModal();
        loadScripts();
        toast("Script configuration saved", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    };
  };

  window._runScript = async (id) => {
    const sc = scriptsCache.find((s) => s.id === id);
    let schema = [];
    try { schema = JSON.parse((sc && sc.inputs_schema_json) || "[]"); } catch {}

    if (Array.isArray(schema) && schema.length > 0) {
      openModal(`Run ${sc.name} — Parameters`, `
        <form id="dyn-inputs-form" class="stack-md">
          ${schema.map((f) => {
            const req = f.required ? "required" : "";
            const def = escapeHTML(f.default || "");
            if (f.type === "select" && Array.isArray(f.options)) {
              return `<label class="field"><span>${escapeHTML(f.label || f.name)}</span><select name="${escapeHTML(f.name)}" ${req}>${f.options.map((o) => `<option value="${escapeHTML(o)}" ${o === f.default ? "selected" : ""}>${escapeHTML(o)}</option>`).join("")}</select></label>`;
            }
            if (f.type === "boolean") {
              return `<label class="check-row"><input type="checkbox" name="${escapeHTML(f.name)}" ${f.default === "true" ? "checked" : ""}> ${escapeHTML(f.label || f.name)}</label>`;
            }
            return `<label class="field"><span>${escapeHTML(f.label || f.name)}</span><input type="${f.type === "number" ? "number" : "text"}" name="${escapeHTML(f.name)}" value="${def}" ${req}></label>`;
          }).join("")}
          <div class="row between">
            <button type="button" class="btn ghost" onclick="document.getElementById('modal-close').click()">Cancel</button>
            <button type="submit" class="btn primary">▶ Start Execution</button>
          </div>
        </form>
      `);
      $("dyn-inputs-form").onsubmit = async (e) => {
        e.preventDefault();
        const inputs = {};
        for (const f of schema) {
          const el = e.target.elements[f.name];
          inputs[f.name] = f.type === "boolean" ? (el.checked ? "true" : "false") : el.value;
        }
        try {
          const res = await api(`/api/scripts/${id}/run`, { method: "POST", body: JSON.stringify({ inputs }) });
          closeModal();
          loadScripts();
          window._openLiveTerminal(res.execution_id, sc.name);
        } catch (err) {
          toast(err.message, "error");
        }
      };
      return;
    }

    const btn = document.querySelector(`[data-run-btn="${id}"]`);
    if (btn) {
      btn.classList.remove("primary");
      btn.classList.add("running");
      btn.disabled = true;
      btn.innerHTML = `<span class="pulse-dot"></span> Running…`;
    }
    try {
      const res = await api(`/api/scripts/${id}/run`, { method: "POST" });
      loadScripts();
      window._openLiveTerminal(res.execution_id, sc ? sc.name : `Script #${id}`);
    } catch (err) {
      loadScripts();
      toast(err.message, "error");
    }
  };

  window._syncGit = async (id) => {
    toast("Syncing Git repository…", "info");
    try {
      await api(`/api/scripts/${id}/sync`, { method: "POST" });
      toast("Git repository synced!", "success");
      loadScripts();
    } catch (err) {
      toast("Git sync failed: " + err.message, "error");
    }
  };

  window._delScript = async (id) => {
    if (!confirm("Delete this script and its folder?")) return;
    try {
      await api(`/api/scripts/${id}`, { method: "DELETE" });
      loadScripts();
      toast("Script deleted", "info");
    } catch (err) {
      toast(err.message, "error");
    }
  };

  // ---------- TAB 3: MODERN FILE MANAGER ----------
  const ROOT_META = {
    scripts: {
      title: "scripts/",
      desc: "Your Python script folders, entry files (main.py), requirements.txt, and isolated .venv environments.",
      bg: "var(--sky-soft)", color: "#38bdf8",
    },
    storage: {
      title: "storage/",
      desc: "Persistent execution logs (storage/logs/) and files saved by your scripts via orch.save_output().",
      bg: "var(--green-soft)", color: "#10b981",
    },
    temp: {
      title: "temp/",
      desc: "Temporary scratch workspace for uploads, intermediate datasets, and downloads.",
      bg: "var(--amber-soft)", color: "#f59e0b",
    },
  };

  function fileIconSVG(entry) {
    if (entry.is_dir) {
      return `<span class="file-ico" style="background:var(--amber-soft);color:#fbbf24"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg></span>`;
    }
    const ext = (entry.name.split(".").pop() || "").toLowerCase();
    let bg = "rgba(148,163,184,0.12)", col = "#94a3b8";
    if (ext === "py") { bg = "var(--sky-soft)"; col = "#38bdf8"; }
    else if (["json", "yaml", "yml", "toml"].includes(ext)) { bg = "var(--violet-soft)"; col = "#c4b5fd"; }
    else if (["csv", "tsv", "log", "txt"].includes(ext)) { bg = "var(--green-soft)"; col = "#34d399"; }
    else if (["html", "htm", "md"].includes(ext)) { bg = "var(--rose-soft)"; col = "#fb7185"; }
    return `<span class="file-ico" style="background:${bg};color:${col}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg></span>`;
  }

  function renderBreadcrumbs(dir) {
    const parts = dir ? dir.split("/").filter(Boolean) : [];
    let html = `<button class="crumb-btn ${!parts.length ? "current" : ""}" onclick="window._openDir('')">Workspace</button>`;
    let acc = "";
    parts.forEach((p, idx) => {
      acc = acc ? `${acc}/${p}` : p;
      const isLast = idx === parts.length - 1;
      html += `<span class="crumb-sep">›</span><button class="crumb-btn ${isLast ? "current" : ""}" onclick="window._openDir('${escapeHTML(acc)}')">${escapeHTML(p)}</button>`;
    });
    $("fm-breadcrumbs").innerHTML = html;
  }

  async function loadFiles(dir) {
    currentDir = dir || "";
    renderBreadcrumbs(currentDir);
    $("fm-search").value = "";
    try {
      currentFilesCache = (await api(`/api/files/list?path=${encodeURIComponent(currentDir)}`)) || [];
      renderFilesView();
    } catch (err) {
      toast(`Could not list folder: ${err.message}`, "error");
    }
  }

  function renderFilesView() {
    const q = ($("fm-search").value || "").trim().toLowerCase();
    const entries = currentFilesCache.filter((e) => !q || e.name.toLowerCase().includes(q));
    const rootCards = $("fm-root-cards");

    if (!currentDir && !q) {
      rootCards.classList.remove("hidden");
      rootCards.innerHTML = entries.map((e) => {
        const meta = ROOT_META[e.name] || { title: e.name + "/", desc: "Workspace directory", bg: "var(--sky-soft)", color: "#38bdf8" };
        return `
          <div class="folder-card" onclick="window._openDir('${escapeHTML(e.rel_path)}')">
            <div class="folder-card-head">
              <div class="folder-icon-box" style="background:${meta.bg};color:${meta.color}">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>
              </div>
              <span class="badge">Open →</span>
            </div>
            <strong>${escapeHTML(meta.title)}</strong>
            <p class="muted sm-text">${escapeHTML(meta.desc)}</p>
          </div>
        `;
      }).join("");
      $("fm-list").classList.add("hidden");
      return;
    }

    rootCards.classList.add("hidden");
    $("fm-list").classList.remove("hidden");

    const parentDir = currentDir.includes("/") ? currentDir.slice(0, currentDir.lastIndexOf("/")) : "";
    const upRow = currentDir ? `
      <tr>
        <td colspan="4">
          <a class="file-link" href="#" onclick="window._openDir('${escapeHTML(parentDir)}');return false;">
            <span class="file-ico" style="background:rgba(148,163,184,0.12);color:#94a3b8">↩</span>
            <span>.. (Parent Folder)</span>
          </a>
        </td>
      </tr>
    ` : "";

    const rows = entries.map((e) => `
      <tr>
        <td>
          ${e.is_dir
            ? `<a class="file-link" href="#" onclick="window._openDir('${escapeHTML(e.rel_path)}');return false;">${fileIconSVG(e)}<span>${escapeHTML(e.name)}/</span></a>`
            : `<a class="file-link" href="#" onclick="window._previewFile('${escapeHTML(e.rel_path)}');return false;">${fileIconSVG(e)}<span>${escapeHTML(e.name)}</span></a>`
          }
        </td>
        <td class="tnum muted">${e.is_dir ? "Folder" : fmtBytes(e.size)}</td>
        <td class="tnum muted sm-text">${fmtTimestamp(e.mod_time)}</td>
        <td>
          <div class="row gap wrap">
            ${!e.is_dir ? `<button class="btn xs" onclick="window._previewFile('${escapeHTML(e.rel_path)}')">View</button>` : ""}
            ${!e.is_dir ? `<a class="btn xs" href="/api/files/download?path=${encodeURIComponent(e.rel_path)}" download>Download</a>` : ""}
            <button class="btn xs" onclick="window._copyPath('${escapeHTML(e.abs_path)}')">Copy Path</button>
            ${currentDir ? `<button class="btn danger xs" onclick="window._deleteFile('${escapeHTML(e.rel_path)}')">Delete</button>` : ""}
          </div>
        </td>
      </tr>
    `).join("");

    const emptyRow = !entries.length ? `
      <tr><td colspan="4" style="text-align:center;padding:34px" class="muted">
        ${q ? "No files match your filter." : "This folder is empty. Drag & drop a file here or click Upload File."}
      </td></tr>
    ` : "";

    $("fm-list").innerHTML = `
      <table class="fm-table">
        <thead><tr><th>Name</th><th>Size</th><th>Modified</th><th>Actions</th></tr></thead>
        <tbody>${upRow}${rows}${emptyRow}</tbody>
      </table>
      <div class="drop-hint-bar">Tip: Drag &amp; drop files anywhere in this panel to stream-upload directly into <code>${escapeHTML(currentDir || "temp")}/</code></div>
    `;
  }

  $("fm-search").addEventListener("input", renderFilesView);
  window._openDir = (p) => loadFiles(p);
  window._copyPath = (abs) => copyText(abs, "Absolute path copied!");

  window._deleteFile = async (rel) => {
    if (!confirm(`Permanently delete "${rel}"?`)) return;
    try {
      await api(`/api/files?path=${encodeURIComponent(rel)}`, { method: "DELETE" });
      toast(`Deleted ${rel}`, "info");
      loadFiles(currentDir);
    } catch (err) {
      toast(err.message, "error");
    }
  };

  let lastPreviewContent = "";
  window._previewFile = async (rel) => {
    try {
      const prev = await api(`/api/files/preview?path=${encodeURIComponent(rel)}`);
      lastPreviewContent = prev.content || "";
      $("fm-preview").classList.remove("hidden");
      $("fm-preview-title").textContent = prev.rel_path;

      const badge = $("fm-preview-badge");
      if (prev.truncated) {
        badge.textContent = "Truncated at 2 MB";
        badge.className = "badge amber";
      } else {
        badge.className = "badge hidden";
      }

      $("fm-preview-code").textContent = lastPreviewContent;
      $("fm-preview-code").classList.remove("hidden");
      $("fm-preview-frame").classList.add("hidden");
      $("btn-preview-raw").classList.add("active");
      $("btn-preview-render").classList.remove("active");

      const isHTML = prev.mode === "html";
      $("btn-preview-render").classList.toggle("hidden", !isHTML);
      $("btn-preview-render").onclick = () => {
        $("fm-preview-code").classList.add("hidden");
        $("fm-preview-frame").classList.remove("hidden");
        $("fm-preview-frame").srcdoc = lastPreviewContent;
        $("btn-preview-render").classList.add("active");
        $("btn-preview-raw").classList.remove("active");
      };
      $("btn-preview-raw").onclick = () => {
        $("fm-preview-frame").classList.add("hidden");
        $("fm-preview-code").classList.remove("hidden");
        $("btn-preview-raw").classList.add("active");
        $("btn-preview-render").classList.remove("active");
      };
      $("btn-preview-copy").onclick = () => copyText(lastPreviewContent, "File content copied!");
      $("fm-preview").scrollIntoView({ behavior: "smooth", block: "nearest" });
    } catch (err) {
      toast(`Preview failed: ${err.message}`, "error");
    }
  };
  $("btn-preview-close").onclick = () => $("fm-preview").classList.add("hidden");

  $("btn-fm-mkdir").onclick = () => {
    const defPath = currentDir ? `${currentDir}/new-folder` : "temp/new-folder";
    openModal("Create New Folder", `
      <form id="mkdir-form" class="stack-md">
        <label class="field">
          <span>Folder Path (inside temp/, scripts/, or storage/)</span>
          <input name="path" required value="${escapeHTML(defPath)}">
        </label>
        <div class="row between">
          <button type="button" class="btn ghost" onclick="document.getElementById('modal-close').click()">Cancel</button>
          <button type="submit" class="btn primary">Create Folder</button>
        </div>
      </form>
    `);
    $("mkdir-form").onsubmit = async (e) => {
      e.preventDefault();
      try {
        await api("/api/files/mkdir", { method: "POST", body: JSON.stringify({ path: e.target.path.value.trim() }) });
        closeModal();
        loadFiles(currentDir);
        toast("Folder created", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    };
  };

  async function uploadSingleFile(file) {
    const target = (currentDir || "temp") + "/" + file.name;
    toast(`Uploading ${file.name}…`, "info");
    try {
      const res = await fetch(`/api/files/upload?path=${encodeURIComponent(target)}`, {
        method: "POST",
        credentials: "same-origin",
        body: file,
      });
      if (!res.ok) throw new Error(await res.text());
      toast(`Uploaded ${file.name} (${fmtBytes(file.size)})`, "success");
      loadFiles(currentDir || "temp");
    } catch (err) {
      toast(`Upload failed: ${err.message}`, "error");
    }
  }

  $("fm-upload").onchange = async (e) => {
    const file = e.target.files[0];
    if (file) await uploadSingleFile(file);
    e.target.value = "";
  };

  const dz = $("fm-dropzone");
  dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("drag-over"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("drag-over"));
  dz.addEventListener("drop", async (e) => {
    e.preventDefault();
    dz.classList.remove("drag-over");
    const files = Array.from(e.dataTransfer?.files || []);
    for (const f of files) await uploadSingleFile(f);
  });

  // ---------- TAB 4: SECRETS VAULT ----------
  async function loadSecrets() {
    const entries = (await api("/api/secrets")) || [];
    if (!entries.length) {
      $("secrets-list").innerHTML = `
        <div class="empty-state">
          <div class="empty-icon">🔐</div>
          <h3>Your Vault is empty</h3>
          <p>Store API keys, tokens, or shared environment variables here. Secrets are encrypted with AES-256-GCM and automatically scrubbed from script logs.</p>
          <div class="row gap" style="justify-content:center">
            <button class="btn primary sm" onclick="document.getElementById('btn-add-secret').click()">+ Add First Secret</button>
            <button class="btn sm" onclick="document.getElementById('btn-add-var').click()">+ Add Variable</button>
          </div>
        </div>
      `;
      return;
    }

    $("secrets-list").innerHTML = entries.map((e) => `
      <div class="card item-card">
        <div class="item-main">
          <div class="item-icon" style="background:${e.is_secret ? "var(--violet-soft)" : "var(--sky-soft)"};color:${e.is_secret ? "#c4b5fd" : "#38bdf8"}">
            ${e.is_secret ? "🔒" : "🏷️"}
          </div>
          <div style="min-width:0;flex:1">
            <div class="row gap wrap">
              <strong>${escapeHTML(e.key_name)}</strong>
              <span class="badge ${e.is_secret ? "violet" : "sky"}">${e.is_secret ? "AES-256-GCM SECRET" : "VARIABLE"}</span>
              <span class="badge">Scope: ${escapeHTML(e.scope)}</span>
            </div>
            <div id="sec-val-${e.id}" class="secret-val-box">${e.is_secret ? "••••••••••••••••••••" : escapeHTML(e.value)}</div>
            <div id="sec-prog-${e.id}" class="prog-track hidden" style="max-width:260px"><div class="prog-fill" style="width:0%"></div></div>
          </div>
        </div>
        <div class="row gap">
          ${e.is_secret ? `<button class="btn sm" id="sec-btn-${e.id}" onclick="window._revealSecret(${e.id})">Reveal (10s)</button>` : `<button class="btn sm" onclick="window._copyPlainVal('${escapeHTML(e.value)}')">Copy</button>`}
          <button class="btn danger sm" onclick="window._delSecret(${e.id})">Delete</button>
        </div>
      </div>
    `).join("");
  }

  window._copyPlainVal = (v) => copyText(v, "Variable value copied!");

  window._revealSecret = async (id) => {
    try {
      const req = await api("/api/secrets/reveal/request", { method: "POST", body: JSON.stringify({ secret_id: id }) });
      const el = $(`sec-val-${id}`);
      const prog = $(`sec-prog-${id}`);
      const fill = prog.querySelector(".prog-fill");
      const btn = $(`sec-btn-${id}`);
      if (btn) btn.disabled = true;
      prog.classList.remove("hidden");

      let secs = 10;
      el.textContent = "Backend security delay: 10s remaining…";
      fill.style.width = "5%";

      const timer = setInterval(async () => {
        secs--;
        if (secs > 0) {
          el.textContent = `Backend security delay: ${secs}s remaining…`;
          fill.style.width = `${((10 - secs) / 10) * 100}%`;
          return;
        }
        clearInterval(timer);
        fill.style.width = "100%";
        try {
          const res = await api("/api/secrets/reveal/complete", { method: "POST", body: JSON.stringify({ token: req.token }) });
          el.innerHTML = `<span style="color:#34d399">${escapeHTML(res.value)}</span> <button class="btn xs" style="margin-left:8px" onclick="navigator.clipboard.writeText('${escapeHTML(res.value)}')">Copy</button>`;
          prog.classList.add("hidden");
          toast("Secret revealed (audit logged)", "warn");
        } catch (err) {
          el.textContent = `Reveal failed: ${err.message}`;
        }
      }, 1000);
    } catch (err) {
      toast(err.message, "error");
    }
  };

  window._delSecret = async (id) => {
    if (!confirm("Permanently delete this vault entry?")) return;
    await api(`/api/secrets/${id}`, { method: "DELETE" });
    loadSecrets();
    toast("Entry deleted", "info");
  };

  function openVaultModal(isSecret) {
    openModal(isSecret ? "Add Encrypted Secret" : "Add Plaintext Variable", `
      <form id="vault-form" class="stack-md">
        <label class="field">
          <span>Key Name (Environment Variable)</span>
          <input name="key_name" required placeholder="OPENAI_API_KEY">
        </label>
        <label class="field">
          <span>Value</span>
          <input name="value" type="${isSecret ? "password" : "text"}" required placeholder="${isSecret ? "••••••••••••" : "production"}">
        </label>
        <label class="field">
          <span>Scope</span>
          <input name="scope" value="global" placeholder="global or [1,2]">
          <small class="field-hint">Use <code>global</code> for all scripts, or a JSON array of script IDs like <code>[1,2]</code>.</small>
        </label>
        <div class="row between">
          <button type="button" class="btn ghost" onclick="document.getElementById('modal-close').click()">Cancel</button>
          <button type="submit" class="btn primary">Save to Vault</button>
        </div>
      </form>
    `);
    $("vault-form").onsubmit = async (e) => {
      e.preventDefault();
      try {
        const fd = new FormData(e.target);
        await api("/api/secrets", {
          method: "POST",
          body: JSON.stringify({ ...Object.fromEntries(fd), is_secret: isSecret }),
        });
        closeModal();
        loadSecrets();
        toast(isSecret ? "Secret encrypted & saved" : "Variable saved", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    };
  }
  $("btn-add-secret").onclick = () => openVaultModal(true);
  $("btn-add-var").onclick = () => openVaultModal(false);

  $("btn-export-vault").onclick = () => {
    openModal("Export Encrypted Vault Backup", `
      <form id="export-vault-form" class="stack-md">
        <p class="muted sm-text">Your backup will be encrypted with Argon2id + AES-256-GCM using the password below.</p>
        <label class="field">
          <span>Backup Encryption Password</span>
          <input name="master_password" type="password" required placeholder="Enter a strong password">
        </label>
        <div class="row between">
          <button type="button" class="btn ghost" onclick="document.getElementById('modal-close').click()">Cancel</button>
          <button type="submit" class="btn primary">Download Backup JSON</button>
        </div>
      </form>
    `);
    $("export-vault-form").onsubmit = async (e) => {
      e.preventDefault();
      const pw = e.target.master_password.value;
      const res = await fetch("/api/secrets/export", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ master_password: pw }),
      });
      if (!res.ok) return toast("Vault export failed", "error");
      const blob = await res.blob();
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "micro-orch-vault-backup.json";
      a.click();
      closeModal();
      toast("Encrypted vault backup downloaded", "success");
    };
  };

  // ---------- TAB 5: EXECUTIONS & LIVE TERMINAL ----------
  $("exec-filters").addEventListener("click", (e) => {
    const btn = e.target.closest("button");
    if (!btn) return;
    document.querySelectorAll("#exec-filters button").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    execFilter = btn.dataset.filter;
    renderExecutions();
  });
  $("btn-refresh-execs").onclick = () => { loadExecutions(); toast("Executions refreshed", "info"); };

  function statusBadge(st) {
    if (st === "success") return `<span class="badge green">✓ success</span>`;
    if (st === "running") return `<span class="badge sky"><span class="dot up pulse"></span> running</span>`;
    if (st === "queued") return `<span class="badge amber">⏳ queued</span>`;
    if (st === "failed" || st === "timeout") return `<span class="badge rose">✕ ${escapeHTML(st)}</span>`;
    return `<span class="badge">${escapeHTML(st)}</span>`;
  }

  async function loadExecutions() {
    execsCache = (await api("/api/executions")) || [];
    renderExecutions();
  }

  function renderExecutions() {
    const list = execsCache.filter((ex) => {
      if (execFilter === "all") return true;
      if (execFilter === "running") return ex.status === "running" || ex.status === "queued";
      if (execFilter === "failed") return ex.status === "failed" || ex.status === "timeout";
      return ex.status === execFilter;
    });

    if (!list.length) {
      $("executions-list").innerHTML = `
        <div class="empty-state">
          <div class="empty-icon">🖥️</div>
          <h3>${execFilter === "all" ? "No executions recorded yet" : `No "${execFilter}" executions`}</h3>
          <p>Run any script from the <strong>Python Scripts</strong> tab to watch its live ANSI console stream, progress bar, and peak RAM usage here.</p>
          ${execFilter === "all" ? `<button class="btn primary sm" onclick="document.querySelector('[data-tab=scripts]').click()">Go to Python Scripts</button>` : ""}
        </div>
      `;
      return;
    }

    $("executions-list").innerHTML = list.map((ex) => `
      <div class="card">
        <div class="row between wrap">
          <div>
            <div class="row gap wrap">
              <strong>Run #${ex.id} — ${escapeHTML(ex.script_name)}</strong>
              ${statusBadge(ex.status)}
              <span class="badge">${escapeHTML(ex.trigger_source)}</span>
              ${ex.attempt_number > 1 ? `<span class="badge amber">attempt #${ex.attempt_number}</span>` : ""}
              ${ex.chain_depth > 0 ? `<span class="badge violet">chain #${ex.chain_depth}</span>` : ""}
            </div>
            <div class="item-meta">
              <span>Started: ${fmtTimestamp(ex.created_at)}</span>
              <span>Peak RAM: <strong class="tnum">${Number(ex.peak_ram_mb || 0).toFixed(1)} MB</strong></span>
              ${ex.status !== "running" && ex.status !== "queued" ? `<span>Exit: ${ex.exit_code}</span>` : ""}
            </div>
          </div>
          <div class="row gap wrap">
            <button class="btn primary sm" onclick="window._openLiveTerminal(${ex.id}, '${escapeHTML(ex.script_name)}')">Live Terminal</button>
            <button class="btn sm" onclick="window._copyDebugContext(${ex.id})">Copy Debug Context</button>
            ${(ex.status === "running" || ex.status === "queued") ? `<button class="btn danger sm" onclick="window._stopExec(${ex.id})">Stop</button>` : ""}
          </div>
        </div>
        ${(ex.progress_pct > 0 || ex.progress_msg) ? `
          <div class="muted sm-text mt-sm tnum">${ex.progress_pct}% — ${escapeHTML(ex.progress_msg)}</div>
          <div class="prog-track"><div class="prog-fill" style="width:${ex.progress_pct}%"></div></div>
        ` : ""}
        ${ex.summary_md ? `<pre class="code-box mt-sm">${escapeHTML(ex.summary_md)}</pre>` : ""}
      </div>
    `).join("");
  }

  window._openLiveTerminal = (execID, name) => {
    openModal(`Live Terminal — Run #${execID} (${name})`, `
      <div class="row between wrap">
        <span id="live-prog-text" class="muted sm-text">Connecting to live SSE stream…</span>
        <div class="row gap">
          <button id="btn-copy-term" class="btn xs">Copy Output</button>
          <label class="check-row"><input id="live-autoscroll" type="checkbox" checked> Auto-scroll</label>
        </div>
      </div>
      <div class="prog-track"><div id="live-prog-fill" class="prog-fill" style="width:0%"></div></div>
      <div class="term-chrome mt-sm">
        <div class="term-dots"><span></span><span></span><span></span></div>
        <span id="term-status-pill" class="badge sky">SSE Streaming</span>
      </div>
      <pre id="live-term" class="code-box term-body"></pre>
    `);

    const term = $("live-term");
    $("btn-copy-term").onclick = () => copyText(term.textContent || "", "Terminal output copied!");

    activeSSE = new EventSource(`/api/executions/${execID}/stream`);
    activeSSE.onmessage = (e) => {
      try {
        const ev = JSON.parse(e.data);
        if (ev.type === "log") {
          term.insertAdjacentHTML("beforeend", ansiToHTML(ev.line) + "\n");
          if ($("live-autoscroll") && $("live-autoscroll").checked) {
            term.scrollTop = term.scrollHeight;
          }
        } else if (ev.type === "progress") {
          $("live-prog-fill").style.width = `${ev.percent || 0}%`;
          $("live-prog-text").textContent = `${ev.percent || 0}% — ${ev.message || ""}`;
        } else if (ev.type === "done") {
          $("live-prog-text").textContent = `Execution finished (${ev.status})`;
          const pill = $("term-status-pill");
          if (pill) {
            pill.textContent = ev.status;
            pill.className = `badge ${ev.status === "success" ? "green" : "rose"}`;
          }
          closeSSE();
          if (currentTab === "executions") loadExecutions();
        }
      } catch {}
    };
  };

  window._copyDebugContext = async (id) => {
    try {
      const res = await api(`/api/executions/${id}/debug-context`);
      await copyText(res.markdown, "Redacted debug context copied!");
    } catch (err) {
      toast("Failed to fetch debug context: " + err.message, "error");
    }
  };

  window._stopExec = async (id) => {
    try {
      await api(`/api/executions/${id}/stop`, { method: "POST" });
      toast(`Stop signal sent to Run #${id}`, "warn");
      loadExecutions();
    } catch (err) {
      toast(err.message, "error");
    }
  };

  $("btn-clear-execs").onclick = async () => {
    if (!confirm("Clear all completed execution history?")) return;
    await api("/api/executions", { method: "DELETE" });
    loadExecutions();
    toast("Execution history cleared", "info");
  };

  // ---------- TAB 6: SETTINGS, ACCOUNT & 2FA QR ----------
  async function loadSettings() {
    try {
      const [cfg, twofa, me] = await Promise.all([
        api("/api/settings"),
        api("/api/auth/2fa/status"),
        api("/api/auth/me"),
      ]);

      const form = $("settings-form");
      if (cfg.max_concurrent) form.max_concurrent.value = cfg.max_concurrent;
      form.protection_2gb.checked = cfg.protection_2gb === "true";

      const tzSel = $("settings-timezone");
      const savedTZ = cfg.timezone || "UTC";
      if (!Array.from(tzSel.options).some((o) => o.value === savedTZ)) {
        const opt = document.createElement("option");
        opt.value = savedTZ;
        opt.textContent = savedTZ;
        tzSel.appendChild(opt);
      }
      tzSel.value = savedTZ;

      form.cf_worker_url.value = cfg.cf_worker_url || "";
      form.telegram_chat_id.value = cfg.telegram_chat_id || "";
      form.telegram_token.value = "";

      const tgBadge = $("tg-token-badge");
      if (cfg.telegram_token_set === "true") {
        tgBadge.textContent = cfg.telegram_chat_id ? "✓ Bot Configured" : "Token Saved (Add User ID)";
        tgBadge.className = cfg.telegram_chat_id ? "badge green" : "badge amber";
      } else {
        tgBadge.textContent = "Not Configured";
        tgBadge.className = "badge";
      }

      if (me && me.username) {
        $("acct-username").value = me.username;
      }

      render2FAStatus(twofa);
      $("settings-msg").textContent = "";
      $("account-msg").textContent = "";
    } catch (err) {
      toast(`Failed to load settings: ${err.message}`, "error");
    }
  }

  function render2FAStatus(twofa) {
    const enabled = !!(twofa && twofa.enabled);
    const badge = $("twofa-status-badge");
    const meta = $("twofa-meta");
    badge.textContent = enabled ? "✓ 2FA Enabled" : "Not Enabled";
    badge.className = enabled ? "badge green" : "badge amber";
    meta.textContent = enabled
      ? `Authenticator app is active (${twofa.recovery_codes_remaining || 0} single-use recovery codes remaining).`
      : "Scan a QR code with Google Authenticator, Authy, or Bitwarden to protect your login.";

    $("btn-2fa-setup").textContent = enabled ? "Rotate / Re-setup QR Code" : "Setup 2FA via QR Code";
    $("btn-2fa-disable").classList.toggle("hidden", !enabled);
    $("twofa-setup-box").classList.add("hidden");
  }

  $("settings-form").onsubmit = async (e) => {
    e.preventDefault();
    const form = e.target;
    try {
      await api("/api/settings", {
        method: "PUT",
        body: JSON.stringify({
          max_concurrent: form.max_concurrent.value,
          protection_2gb: form.protection_2gb.checked ? "true" : "false",
          timezone: form.timezone.value,
          cf_worker_url: form.cf_worker_url.value.trim(),
          telegram_token: form.telegram_token.value.trim(),
          telegram_chat_id: form.telegram_chat_id.value.trim(),
        }),
      });
      $("settings-msg").textContent = "All settings saved and applied live.";
      toast("Settings saved & applied immediately!", "success");
      loadSettings();
    } catch (err) {
      toast(err.message, "error");
    }
  };

  $("btn-test-notify").onclick = async () => {
    const btn = $("btn-test-notify");
    btn.disabled = true;
    btn.textContent = "Sending…";
    try {
      await api("/api/settings/test-notification", { method: "POST" });
      toast("Test message sent to Telegram!", "success");
    } catch (err) {
      toast(err.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Send Test Message";
    }
  };

  $("account-form").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    try {
      const res = await api("/api/auth/account", {
        method: "PUT",
        body: JSON.stringify({
          current_password: f.current_password.value,
          new_username: f.new_username.value.trim(),
          new_password: f.new_password.value,
        }),
      });
      f.current_password.value = "";
      f.new_password.value = "";
      if (res.username) $("sidebar-user").textContent = res.username;
      $("account-msg").textContent = "Account credentials updated.";
      toast("Account updated successfully!", "success");
    } catch (err) {
      toast(err.message, "error");
    }
  };

  let pending2FASecret = "";
  $("btn-2fa-setup").onclick = async () => {
    try {
      const res = await api("/api/auth/2fa/setup", { method: "POST" });
      pending2FASecret = res.secret;
      $("twofa-qr").innerHTML = window.MicroOrchQR.toSVG(res.otpauth_uri, 196);
      $("twofa-secret-text").textContent = res.secret;
      $("twofa-verify-code").value = "";
      $("twofa-setup-box").classList.remove("hidden");
      $("twofa-verify-code").focus();
    } catch (err) {
      toast(err.message, "error");
    }
  };

  $("btn-copy-2fa-secret").onclick = () => copyText(pending2FASecret, "2FA Secret Key copied!");

  $("twofa-verify-form").onsubmit = async (e) => {
    e.preventDefault();
    const code = $("twofa-verify-code").value.trim();
    try {
      const res = await api("/api/auth/2fa/verify", {
        method: "POST",
        body: JSON.stringify({ code }),
      });
      toast("2FA Authenticator verified & enabled!", "success");
      const codes = res.recovery_codes || [];
      openModal("2FA Enabled — Save Your Recovery Codes", `
        <p class="muted sm-text">Store these 5 single-use recovery codes in a safe place. If you ever lose your Authenticator phone, you can sign in with one of these codes:</p>
        <div class="recovery-grid">
          ${codes.map((c) => `<div class="recovery-chip">${escapeHTML(c)}</div>`).join("")}
        </div>
        <div class="row between mt">
          <button class="btn sm" onclick="navigator.clipboard.writeText('${escapeHTML(codes.join("\n"))}')">Copy All Codes</button>
          <button class="btn primary sm" onclick="document.getElementById('modal-close').click()">I Saved Them</button>
        </div>
      `);
      loadSettings();
    } catch (err) {
      toast(err.message, "error");
    }
  };

  $("btn-2fa-disable").onclick = () => {
    openModal("Disable 2-Step Verification", `
      <form id="disable-2fa-form" class="stack-md">
        <p class="muted sm-text">Enter your current Master Password to disable Authenticator 2FA for this account.</p>
        <label class="field">
          <span>Current Master Password</span>
          <input name="current_password" type="password" required placeholder="••••••••••••">
        </label>
        <div class="row between">
          <button type="button" class="btn ghost" onclick="document.getElementById('modal-close').click()">Cancel</button>
          <button type="submit" class="btn danger">Disable 2FA</button>
        </div>
      </form>
    `);
    $("disable-2fa-form").onsubmit = async (e) => {
      e.preventDefault();
      try {
        await api("/api/auth/2fa/disable", {
          method: "POST",
          body: JSON.stringify({ current_password: e.target.current_password.value }),
        });
        closeModal();
        toast("2FA disabled", "warn");
        loadSettings();
      } catch (err) {
        toast(err.message, "error");
      }
    };
  };

  // Boot
  api("/api/auth/me").then(showApp).catch(showLogin);
})();
