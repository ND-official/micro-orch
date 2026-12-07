(() => {
  let currentRange = "1h";
  let currentDir = "";
  let customCharts = [];
  let scriptsCache = [];
  let activeSSE = null;

  const $ = (id) => document.getElementById(id);

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    if (res.status === 401) {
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

  function showLogin() {
    $("app-shell").classList.add("hidden");
    $("login-view").classList.remove("hidden");
  }

  function showApp(me) {
    $("login-view").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    if (me && me.version) $("version-badge").textContent = me.version;
    loadMetrics();
  }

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

  // XSS-safe ANSI SGR to HTML renderer: escapes HTML entities FIRST before adding <span> tags.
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

  // Navigation
  $("nav-tabs").addEventListener("click", (e) => {
    const btn = e.target.closest(".tab");
    if (!btn) return;
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    const tab = btn.dataset.tab;
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.add("hidden"));
    $(`tab-${tab}`).classList.remove("hidden");
    if (tab === "metrics") loadMetrics();
    if (tab === "scripts") loadScripts();
    if (tab === "files") loadFiles(currentDir);
    if (tab === "secrets") loadSecrets();
    if (tab === "executions") loadExecutions();
    if (tab === "settings") loadSettings();
  });

  // Login / Logout / Restart
  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("login-error").textContent = "";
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
    } catch (err) {
      $("login-error").textContent = err.message;
    }
  });

  $("btn-logout").onclick = async () => {
    await fetch("/api/auth/logout", { method: "POST" });
    showLogin();
  };

  $("btn-restart").onclick = async () => {
    if (!confirm("Restart the Micro-Orch service? Host OS will not be affected.")) return;
    try { await api("/api/system/restart", { method: "POST" }); } catch {}
    alert("Restart signal sent. Reloading in 3 seconds...");
    setTimeout(() => location.reload(), 3000);
  };

  // Tab 1: Metrics
  $("range-buttons").addEventListener("click", (e) => {
    const btn = e.target.closest("button");
    if (!btn) return;
    document.querySelectorAll("#range-buttons button").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    currentRange = btn.dataset.range;
    loadMetrics();
  });

  $("btn-add-chart").onclick = () => {
    const metric = prompt("Add custom chart metric (net_rx_kb, net_tx_kb, swap_used_mb):", "net_rx_kb");
    if (metric && !customCharts.includes(metric)) {
      customCharts.push(metric);
      loadMetrics();
    }
  };

  async function loadMetrics() {
    try {
      const ov = await api(`/api/metrics/overview?range=${encodeURIComponent(currentRange)}`);
      $("health-score").textContent = `${ov.health.score}%`;
      const inds = [
        ["Orchestrator", true],
        ["Scheduler", ov.services.scheduler],
        ["Bot Service", ov.services.bot],
        ["Cloudflare Tunnel", ov.services.tunnel],
      ];
      $("svc-indicators").innerHTML = inds
        .map(([name, up]) => `<span class="ind-pill"><span class="dot ${up ? "up" : "down"}"></span>${name}</span>`)
        .join("");

      const charts = [
        { title: "CPU Usage (%)", key: "cpu_pct", color: "#58a6ff" },
        { title: "RAM Usage (MB)", key: "ram_used_mb", color: "#3fb950" },
        { title: "Storage Usage (GB)", key: "disk_used_gb", color: "#d29922" },
        { title: "Active Scripts", key: "active_scripts_count", color: "#bc8cff" },
        ...customCharts.map((k) => ({ title: `Custom: ${k}`, key: k, color: "#f78166" })),
      ];
      const grid = $("chart-grid");
      grid.innerHTML = charts
        .map((c, i) => `<div class="card chart-card"><strong>${c.title}</strong><canvas id="chart-${i}"></canvas></div>`)
        .join("");
      const pts = ov.samples || [];
      charts.forEach((c, i) => drawSparkline($(`chart-${i}`), pts.map((p) => Number(p[c.key] || 0)), c.color));
    } catch {}
  }

  function drawSparkline(canvas, values, color) {
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    const w = (canvas.width = canvas.clientWidth || 320);
    const h = (canvas.height = 150);
    ctx.clearRect(0, 0, w, h);
    if (!values.length) {
      ctx.fillStyle = "#8b949e";
      ctx.fillText("No samples yet", 12, h / 2);
      return;
    }
    const max = Math.max(...values, 1);
    const min = Math.min(...values, 0);
    const span = max - min || 1;
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.beginPath();
    values.forEach((v, idx) => {
      const x = (idx / Math.max(values.length - 1, 1)) * (w - 20) + 10;
      const y = h - 18 - ((v - min) / span) * (h - 32);
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.stroke();
    ctx.fillStyle = "#8b949e";
    ctx.fillText(`Latest: ${values[values.length - 1]}`, 10, 14);
  }

  // Tab 2: Scripts, Starter Templates & Dynamic Run Inputs
  $("btn-from-template").onclick = async () => {
    const tpls = await api("/api/templates");
    openModal("Starter Template Gallery", `
      <div class="stack">
        ${(tpls || []).map((t) => `
          <div class="card row between wrap">
            <div>
              <strong>${escapeHTML(t.name)}</strong>
              <span class="badge">${escapeHTML(t.trigger_type)}</span>
              <div class="muted">${escapeHTML(t.description)}</div>
            </div>
            <button class="btn primary sm" onclick="window._installTpl('${escapeHTML(t.id)}')">Install</button>
          </div>
        `).join("")}
      </div>
    `);
  };

  window._installTpl = async (tplID) => {
    const name = prompt("Script name:", tplID);
    if (!name) return;
    try {
      await api("/api/scripts/from-template", { method: "POST", body: JSON.stringify({ template_id: tplID, name }) });
      closeModal();
      loadScripts();
    } catch (err) {
      alert(err.message);
    }
  };

  $("btn-new-script").onclick = () => {
    openModal("Create New Script", `
      <form id="new-script-form">
        <label>Script Name<input name="name" required placeholder="yt-downloader"></label>
        <label>Trigger Mode
          <select name="trigger_type">
            <option value="manual">Manual</option>
            <option value="24x7">24/7 Continuous</option>
            <option value="cron">Alarm-Style Cron</option>
            <option value="interval">Interval (Gap-Time)</option>
            <option value="webhook">Webhook (After Got Request)</option>
          </select>
        </label>
        <label>Cron Expression (if Cron)<input name="cron_expr" placeholder="0 8 * * 1,3,5"></label>
        <label>Python Code (main.py)<textarea name="code" rows="8">import orch\norch.progress(50, "working...")\nprint("Hello from Micro-Orch!")\norch.progress(100, "done")\n</textarea></label>
        <button type="submit" class="btn primary">Create Script</button>
      </form>
    `);
    $("new-script-form").onsubmit = async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      await api("/api/scripts", { method: "POST", body: JSON.stringify(Object.fromEntries(fd)) });
      closeModal();
      loadScripts();
    };
  };

  async function loadScripts() {
    scriptsCache = (await api("/api/scripts")) || [];
    $("scripts-list").innerHTML = scriptsCache.map((s) => `
      <div class="card row between wrap">
        <div>
          <strong>${escapeHTML(s.name)}</strong>
          <span class="badge">${escapeHTML(s.trigger_type)}</span>
          ${s.max_retries > 0 ? `<span class="badge">retries: ${s.max_retries}</span>` : ""}
          <div class="muted">Entry: ${escapeHTML(s.entry_file)}${s.git_repo_url ? ` • Git: ${escapeHTML(s.git_branch || "main")}` : ""}</div>
        </div>
        <div class="row gap">
          <button class="btn primary sm" onclick="window._runScript(${s.id})">Run Now</button>
          ${s.git_repo_url ? `<button class="btn sm" onclick="window._syncGit(${s.id})">Sync Git</button>` : ""}
          <button class="btn danger sm" onclick="window._delScript(${s.id})">Delete</button>
        </div>
      </div>
    `).join("") || `<div class="muted">No scripts yet. Click "+ From Template" or "+ Create New Script".</div>`;
  }

  window._runScript = async (id) => {
    const sc = scriptsCache.find((s) => s.id === id);
    let schema = [];
    try { schema = JSON.parse((sc && sc.inputs_schema_json) || "[]"); } catch {}

    if (Array.isArray(schema) && schema.length > 0) {
      openModal(`Run ${sc.name} — Inputs`, `
        <form id="dyn-inputs-form">
          ${schema.map((f) => {
            const req = f.required ? "required" : "";
            const def = escapeHTML(f.default || "");
            if (f.type === "select" && Array.isArray(f.options)) {
              return `<label>${escapeHTML(f.label || f.name)}<select name="${escapeHTML(f.name)}" ${req}>${f.options.map((o) => `<option value="${escapeHTML(o)}" ${o === f.default ? "selected" : ""}>${escapeHTML(o)}</option>`).join("")}</select></label>`;
            }
            if (f.type === "boolean") {
              return `<label class="check-row"><input type="checkbox" name="${escapeHTML(f.name)}" ${f.default === "true" ? "checked" : ""}> ${escapeHTML(f.label || f.name)}</label>`;
            }
            return `<label>${escapeHTML(f.label || f.name)}<input type="${f.type === "number" ? "number" : "text"}" name="${escapeHTML(f.name)}" value="${def}" ${req}></label>`;
          }).join("")}
          <button type="submit" class="btn primary">Start Execution</button>
        </form>
      `);
      $("dyn-inputs-form").onsubmit = async (e) => {
        e.preventDefault();
        const inputs = {};
        for (const f of schema) {
          const el = e.target.elements[f.name];
          inputs[f.name] = f.type === "boolean" ? (el.checked ? "true" : "false") : el.value;
        }
        const res = await api(`/api/scripts/${id}/run`, { method: "POST", body: JSON.stringify({ inputs }) });
        closeModal();
        window._openLiveTerminal(res.execution_id, sc.name);
      };
      return;
    }

    const res = await api(`/api/scripts/${id}/run`, { method: "POST" });
    window._openLiveTerminal(res.execution_id, sc ? sc.name : `Script #${id}`);
  };

  window._syncGit = async (id) => {
    try {
      await api(`/api/scripts/${id}/sync`, { method: "POST" });
      alert("Git repository synced successfully!");
      loadScripts();
    } catch (err) {
      alert("Git sync failed: " + err.message);
    }
  };

  window._delScript = async (id) => {
    if (!confirm("Delete this script and its folder?")) return;
    await api(`/api/scripts/${id}`, { method: "DELETE" });
    loadScripts();
  };

  // Tab 3: File Manager
  async function loadFiles(dir) {
    currentDir = dir || "";
    $("fm-breadcrumbs").innerHTML = `<button class="btn sm" onclick="window._openDir('')">root</button> / ${escapeHTML(currentDir)}`;
    const entries = await api(`/api/files/list?path=${encodeURIComponent(currentDir)}`);
    $("fm-list").innerHTML = `<table><thead><tr><th>Name</th><th>Size</th><th>Actions</th></tr></thead><tbody>` +
      (entries || []).map((e) => `
        <tr>
          <td>${e.is_dir ? `<a href="#" onclick="window._openDir('${escapeHTML(e.rel_path)}');return false;">📁 ${escapeHTML(e.name)}</a>` : `📄 ${escapeHTML(e.name)}`}</td>
          <td>${e.is_dir ? "-" : e.size + " B"}</td>
          <td class="row gap">
            <button class="btn sm" onclick="navigator.clipboard.writeText('${escapeHTML(e.abs_path)}')">Copy Path</button>
            ${!e.is_dir ? `<button class="btn sm" onclick="window._previewFile('${escapeHTML(e.rel_path)}')">View</button>` : ""}
          </td>
        </tr>`).join("") + `</tbody></table>`;
  }
  window._openDir = (p) => loadFiles(p);
  window._previewFile = async (rel) => {
    const prev = await api(`/api/files/preview?path=${encodeURIComponent(rel)}`);
    $("fm-preview").classList.remove("hidden");
    $("fm-preview-title").textContent = prev.rel_path;
    $("fm-preview-code").textContent = prev.content;
    $("fm-preview-code").classList.remove("hidden");
    $("fm-preview-frame").classList.add("hidden");
    $("btn-preview-render").onclick = () => {
      $("fm-preview-code").classList.add("hidden");
      $("fm-preview-frame").classList.remove("hidden");
      $("fm-preview-frame").srcdoc = prev.content;
    };
    $("btn-preview-raw").onclick = () => {
      $("fm-preview-frame").classList.add("hidden");
      $("fm-preview-code").classList.remove("hidden");
    };
  };
  $("btn-preview-close").onclick = () => $("fm-preview").classList.add("hidden");
  $("btn-fm-mkdir").onclick = async () => {
    const name = prompt("New folder path (inside temp/, scripts/, or storage/):", currentDir ? `${currentDir}/new-folder` : "temp/new-folder");
    if (!name) return;
    await api("/api/files/mkdir", { method: "POST", body: JSON.stringify({ path: name }) });
    loadFiles(currentDir);
  };
  $("fm-upload").onchange = async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const target = (currentDir || "temp") + "/" + file.name;
    await fetch(`/api/files/upload?path=${encodeURIComponent(target)}`, { method: "POST", body: file });
    loadFiles(currentDir);
  };

  // Tab 4: Secrets & Variables
  async function loadSecrets() {
    const entries = await api("/api/secrets");
    $("secrets-list").innerHTML = (entries || []).map((e) => `
      <div class="card row between wrap">
        <div>
          <strong>${escapeHTML(e.key_name)}</strong>
          <span class="badge">${e.is_secret ? "SECRET (AES-256-GCM)" : "VARIABLE"}</span>
          <span class="muted">Scope: ${escapeHTML(e.scope)}</span>
          <div id="sec-val-${e.id}" class="muted">${e.is_secret ? "••••••••••••" : escapeHTML(e.value)}</div>
        </div>
        <div class="row gap">
          ${e.is_secret ? `<button class="btn sm" onclick="window._revealSecret(${e.id})">Reveal (10s)</button>` : ""}
          <button class="btn danger sm" onclick="window._delSecret(${e.id})">Delete</button>
        </div>
      </div>
    `).join("") || `<div class="muted">No secrets or variables stored yet.</div>`;
  }

  window._revealSecret = async (id) => {
    const req = await api("/api/secrets/reveal/request", { method: "POST", body: JSON.stringify({ secret_id: id }) });
    const el = $(`sec-val-${id}`);
    let secs = 10;
    const timer = setInterval(async () => {
      secs--;
      if (secs > 0) {
        el.textContent = `Backend security countdown: ${secs}s...`;
        return;
      }
      clearInterval(timer);
      try {
        const res = await api("/api/secrets/reveal/complete", { method: "POST", body: JSON.stringify({ token: req.token }) });
        el.textContent = res.value;
      } catch (err) {
        el.textContent = `Reveal failed: ${err.message}`;
      }
    }, 1000);
    el.textContent = "Backend security countdown: 10s...";
  };
  window._delSecret = async (id) => {
    if (!confirm("Permanently delete this entry?")) return;
    await api(`/api/secrets/${id}`, { method: "DELETE" });
    loadSecrets();
  };

  function openVaultModal(isSecret) {
    openModal(isSecret ? "Add Secret" : "Add Variable", `
      <form id="vault-form">
        <label>Key Name<input name="key_name" required placeholder="API_KEY"></label>
        <label>Value<input name="value" type="${isSecret ? "password" : "text"}" required></label>
        <label>Scope<input name="scope" value="global" placeholder="global or [1,2]"></label>
        <button type="submit" class="btn primary">Save</button>
      </form>
    `);
    $("vault-form").onsubmit = async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      await api("/api/secrets", {
        method: "POST",
        body: JSON.stringify({ ...Object.fromEntries(fd), is_secret: isSecret }),
      });
      closeModal();
      loadSecrets();
    };
  }
  $("btn-add-secret").onclick = () => openVaultModal(true);
  $("btn-add-var").onclick = () => openVaultModal(false);
  $("btn-export-vault").onclick = async () => {
    const pw = prompt("Enter Master Password to encrypt Vault backup:");
    if (!pw) return;
    const res = await fetch("/api/secrets/export", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ master_password: pw }),
    });
    if (!res.ok) return alert("Export failed");
    const blob = await res.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "micro-orch-vault-backup.json";
    a.click();
  };

  // Tab 5: Executions, Live SSE ANSI Terminal & 1-Click Copy Debug Context
  async function loadExecutions() {
    const list = await api("/api/executions");
    $("executions-list").innerHTML = (list || []).map((ex) => `
      <div class="card">
        <div class="row between wrap">
          <div>
            <strong>Run #${ex.id} — ${escapeHTML(ex.script_name)}</strong>
            ${ex.attempt_number > 1 ? `<span class="badge">attempt #${ex.attempt_number}</span>` : ""}
            ${ex.chain_depth > 0 ? `<span class="badge">chain #${ex.chain_depth}</span>` : ""}
          </div>
          <div class="row gap">
            <span class="badge">${escapeHTML(ex.status)}</span>
            <button class="btn sm" onclick="window._openLiveTerminal(${ex.id}, '${escapeHTML(ex.script_name)}')">Live Terminal</button>
            <button class="btn sm" onclick="window._copyDebugContext(${ex.id})">📋 Copy Debug Context</button>
            ${(ex.status === "running" || ex.status === "queued") ? `<button class="btn danger sm" onclick="window._stopExec(${ex.id})">Stop</button>` : ""}
          </div>
        </div>
        ${(ex.progress_pct > 0 || ex.progress_msg) ? `
          <div class="muted mt">${ex.progress_pct}% — ${escapeHTML(ex.progress_msg)}</div>
          <div class="prog-track"><div class="prog-fill" style="width:${ex.progress_pct}%"></div></div>
        ` : ""}
        ${ex.summary_md ? `<pre class="code-box mt">${escapeHTML(ex.summary_md)}</pre>` : ""}
      </div>
    `).join("") || `<div class="muted">No executions recorded yet.</div>`;
  }

  window._openLiveTerminal = (execID, name) => {
    openModal(`Live Terminal — Run #${execID} (${name})`, `
      <div class="row between">
        <span id="live-prog-text" class="muted">Connecting to live stream...</span>
        <label class="check-row"><input id="live-autoscroll" type="checkbox" checked> Auto-scroll</label>
      </div>
      <div class="prog-track"><div id="live-prog-fill" class="prog-fill" style="width:0%"></div></div>
      <pre id="live-term" class="code-box mt"></pre>
    `);

    const term = $("live-term");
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
          $("live-prog-text").textContent = `Finished (${ev.status})`;
          closeSSE();
        }
      } catch {}
    };
  };

  window._copyDebugContext = async (id) => {
    try {
      const res = await api(`/api/executions/${id}/debug-context`);
      await navigator.clipboard.writeText(res.markdown);
      alert("Debug context copied to clipboard!");
    } catch (err) {
      alert("Failed to copy debug context: " + err.message);
    }
  };

  window._stopExec = async (id) => {
    await api(`/api/executions/${id}/stop`, { method: "POST" });
    loadExecutions();
  };
  $("btn-clear-execs").onclick = async () => {
    if (!confirm("Clear completed execution history?")) return;
    await api("/api/executions", { method: "DELETE" });
    loadExecutions();
  };

  // Tab 6: Settings
  async function loadSettings() {
    const cfg = await api("/api/settings");
    const form = $("settings-form");
    if (cfg.max_concurrent) form.max_concurrent.value = cfg.max_concurrent;
    form.protection_2gb.checked = cfg.protection_2gb === "true";
    if (cfg.timezone) form.timezone.value = cfg.timezone;
    if (cfg.cf_worker_url) form.cf_worker_url.value = cfg.cf_worker_url;
    if (cfg.telegram_chat_id) form.telegram_chat_id.value = cfg.telegram_chat_id;
  }
  $("settings-form").onsubmit = async (e) => {
    e.preventDefault();
    const form = e.target;
    await api("/api/settings", {
      method: "PUT",
      body: JSON.stringify({
        max_concurrent: form.max_concurrent.value,
        protection_2gb: form.protection_2gb.checked ? "true" : "false",
        timezone: form.timezone.value,
        cf_worker_url: form.cf_worker_url.value,
        telegram_token: form.telegram_token.value,
        telegram_chat_id: form.telegram_chat_id.value,
      }),
    });
    $("settings-msg").textContent = "Settings saved.";
  };

  function escapeHTML(s) {
    return String(s || "").replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
  }

  // Boot
  api("/api/auth/me").then(showApp).catch(showLogin);
})();
