&lt;div align=&quot;center&quot;&gt;

# ⚡ Micro-Orch

**Ultra-Low RAM, Single-Binary Go Orchestrator & Control Panel for Python Scripts**

Run, schedule, chain, monitor, and debug isolated Python workloads 24/7 on a $0–$5 VPS (even 1 GB RAM) — with zero Docker overhead, zero open firewall ports, and zero telemetry.

[Release](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FND-official%2Fmicro-orch%2Freleases)
[CI](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2FND-official%2Fmicro-orch%2Factions%2Fworkflows%2Fci.yml)
[License: MIT](https://www.google.com/search?q=LICENSE)
[Go](https://www.google.com/search?q=go.mod)
[Platform](https://www.google.com/search?q=scripts%2Finstall.sh)

&lt;/div&gt;

---

## ✨ Why Micro-Orch?

Running Python automation scripts on a small VPS usually forces you to choose between messy `crontab` entries with broken virtualenvs or heavy platforms like Airflow/Prefect/n8n that eat 1–2 GB of RAM just sitting idle.

**Micro-Orch** takes a hybrid approach:
* **The Control Plane** (Web Dashboard, Scheduler, Worker Pool, Secrets Vault, Metrics, Notifications, and WebSocket Tunnel) compiles into a **single static Go binary** using **~18 MB RAM at idle**.
* **The Workers** execute inside **isolated Python environments** managed automatically by [uv](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2Fastral-sh%2Fuv), releasing 100% of their memory the moment a script finishes.

---

## 🚀 Key Features

### ⚙️ Execution & Isolation Engine
* **Automatic Per-Script Isolation (`uv`):** Automatically creates `.venv` environments from `requirements.txt` (with SHA-256 hash caching) or runs single-file PEP 723 (`# /// script`) scripts directly via `uv run`.
* **Zero-RAM Log Streaming:** `stdout`/`stderr` streams straight to disk through a real-time Secret Redactor — printing millions of lines adds **0 KB** to orchestrator RAM.
* **Zero Zombie Processes (`Setpgid`):** Runs every script in its own process group and cleanly tears down the entire tree (`SIGTERM` → 5s grace → `SIGKILL`) on stop or timeout.
* **Kernel Resource Limits (`cgroups v2`):** Caps heavy workloads via `systemd-run --scope` (`MemoryHigh`, `MemoryMax`, `CPUQuota`) with graceful fallback on restricted VPS/container hosts.
* **2 GB RAM Protection Mode:** Auto-detected on low-memory servers (`GOMEMLIMIT=24MiB`, `GOGC=50`, optional 2 GB Swap setup).

### 🖥️ Embedded 6-Tab Web Dashboard (`//go:embed`)
* **Metrics:** Live Service Alive indicators, real-time **System Health %**, and 7-day historical charts (`2m` | `1h` | `12h` | `24h` | `7d`) collected directly from Linux `/proc`.
* **Scripts:** Alarm-style Cron scheduler, Interval, One-Time, 24/7 Continuous (auto-restart with backoff), and per-script Bearer-authenticated Webhooks.
* **Live Terminal & Progress Bar:** Real-time SSE log streaming (`64 KB` tail + live chunks) with an XSS-safe ANSI color renderer (`rich`, `colorama`, `tqdm` friendly).
* **Dynamic Run Inputs:** Define `text`, `number`, `select`, or `boolean` schemas per script to auto-generate interactive run forms.
* **Script Chaining, Auto-Retry & Anomaly Alerts:** Trigger `On Success` / `On Failure` follow-up scripts (with save-time DFS cycle detection & max chain depth 5), restart-safe exponential-backoff retries, and 3x-average duration anomaly alerts.
* **1-Click Git Repo Sync:** Shallow-clone and sync public or private HTTPS repos without storing plaintext tokens on disk (`.git/config` stays token-free, git hooks disabled).
* **Sandboxed File Manager:** Kernel-confined (`os.Root`) workspace with 1-click path copy, safe `<iframe sandbox>` previews, and `32 KB` streaming transfers for multi-GB datasets.
* **Secrets & Variables Vault:** AES-256-GCM encrypted storage, Global or Per-Script scoping, backend-enforced 10-second reveal delay with audit logging, and password-encrypted vault backup/restore.
* **Starter Templates & Copy Debug Context:** 4 built-in embedded templates (`uptime-monitor`, `media-downloader`, `synthetic-csv-gen`, `temp-cleaner`) and a 1-click **Copy Debug Context** button with redacted logs.

### 🔔 Notifications & Zero-Port Temporary Log Links
* **Modular Notification Drivers:** Telegram (authorized user whitelist, `/clear` chat cleanup), Discord, Slack, and `ntfy.sh` with `Errors Only` anti-spam protection.
* **Zero-Port Outbound Tunnel:** Pure-Go on-demand WebSocket client connecting to your own **Free Cloudflare Worker + SQLite Durable Object** (WebSocket Hibernation API = **0 GB-s** idle, **0 MB RAM** when no links are active). Share read-only temporary HTTPS log links without opening a single firewall port.

---

## 🐍 Zero-Install Built-in Python SDK (`import orch`)

Every script automatically receives an embedded `orch.py` helper via `PYTHONPATH` — no `pip install` required:

```python
import time
import orch

rows = int(orch.input("ROWS", default="1000"))

for i in range(1, 5):
    time.sleep(1)
    orch.progress(i * 25, f"Processed {i * 25}% of {rows} rows")

# Save a file into storage/outputs/ (validated via os.Root)
output_path = "storage/outputs/report.csv"
with open(output_path, "w") as f:
    f.write("id,status\n1,ok\n")
orch.save_output(output_path)

# Send a rate-limited mid-run notification
orch.notify("Report generation almost complete!")

# Render a GitHub Actions-style Markdown summary in the dashboard & notifications
orch.summary(f"""
### ✅ Run Summary
| Metric | Value |
| :--- | :--- |
| Rows Processed | `{rows}` |
| Output File | `{output_path}` |
""")
```

---

## 🏗️ Architecture Overview

```text
                    ┌──────────────────────────────────────────┐
   Browser (Local)  │          Micro-Orch (Single Go Binary)   │
   via SSH / Tailscale ──► Web UI (//go:embed) + HTTP API      │
                    │  ├─ Auth (Argon2id + TOTP 2FA + CSRF)    │
                    │  ├─ SQLite WAL (Pure-Go, 2MB cache)      │
                    │  ├─ Scheduler + 24/7 Supervisor + Queue  │
                    │  ├─ Streaming Redactor + SSE Broker      │
                    │  ├─ os.Root File Manager + Vault         │
                    │  └─ On-Demand WS Tunnel ──► Cloudflare   │
                    └──────────────────┬───────────────────────┘
                                       │ Setpgid + cgroups v2 + uv
                       ┌───────────────┴───────────────┐
                       ▼                               ▼
              [ Python Worker 1 ]             [ Python Worker N ]
               isolated .venv                  isolated .venv
```

### Memory Footprint Targets (Orchestrator Only)

| State | Target RAM | Notes |
| :--- | :---: | :--- |
| **Idle** (Dashboard closed, 0 active links) | **~18 MB** | Tunnel disconnected (`0 MB`), SQLite cache capped at 2 MB |
| **Active** (Dashboard + Live SSE + 10–15 links) | **~26–28 MB** | Single multiplexed WebSocket, zero log buffering in RAM |

---

## ⚡ Quick Start (1-Command Install)

Supported on **Linux `amd64` and `arm64`** (`Ubuntu`, `Debian`, `Oracle Linux`, `Raspberry Pi OS`, etc.) with `systemd`.

### 1. Run the Installer

```bash
curl -fsSL https://raw.githubusercontent.com/ND-official/micro-orch/main/scripts/install.sh | bash
```

What the installer does automatically:
1. Detects your OS architecture (`amd64` / `arm64`) and downloads the latest static binary from GitHub Releases.
2. Installs the standalone [uv](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2Fastral-sh%2Fuv) Python environment manager.
3. Checks system RAM — if under 2 GB, safely offers to configure a 2 GB Swap file and enables **2 GB RAM Protection Mode**.
4. Creates a dedicated non-root `micro-orch` system user and workspace (`/var/lib/micro-orch`).
5. Launches the interactive **CLI Setup Wizard** (`--init`) to configure your Admin account, **TOTP 2FA** (+ 5 single-use Recovery Codes), optional Notification Bots, and Cloudflare Tunnel.
6. Registers and starts the hardened `systemd` service (`OOMScoreAdjust=-500`, `Delegate=yes`, `Restart=always`).

### 2. Access the Dashboard Securely

By default, Micro-Orch binds strictly to **`127.0.0.1:8443`** so your control panel is never exposed to the public internet.

* **Option A — SSH Port Forwarding (Recommended):**
  ```bash
  ssh -L 8443:127.0.0.1:8443 <your-user>@<your-server-ip>
  ```
  Then open **http://127.0.0.1:8443** in your local browser.

* **Option B — Tailscale / Private Mesh VPN:**
  Access via your private Tailscale tunnel or a TLS reverse proxy.

### 3. Manage the Service (`systemd`)

```bash
sudo systemctl status micro-orch      # Check status
sudo journalctl -u micro-orch -f      # View live daemon logs
sudo systemctl restart micro-orch     # Restart service
sudo systemctl stop micro-orch        # Stop service
```

---

## ☁️ Optional: Zero-Port Temporary Log Links (Cloudflare Free Tier)

To view temporary HTTPS log links from your phone without opening firewall ports:

1. Deploy the included SQLite-backed Durable Object Worker in [cloudflare-worker/](https://www.google.com/search?q=cloudflare-worker%2F) to your free Cloudflare account:
   ```bash
   cd cloudflare-worker
   npx wrangler deploy
   npx wrangler secret put TUNNEL_SECRET   # Use the same secret generated during --init
   ```
2. Paste your deployed Worker URL (`https://<your-worker>.workers.dev`) and `TUNNEL_SECRET` into **Settings → Cloudflare Tunnel** in the Micro-Orch dashboard.

> Uses Cloudflare's **WebSocket Hibernation API** (`ctx.acceptWebSocket` + `setWebSocketAutoResponse`), keeping idle Durable Object compute at **0 GB-s** within the Free Plan limits.

---

## 🔒 Security Architecture

| Layer | Implementation |
| :--- | :--- |
| **Filesystem Sandboxing** | Go `os.Root` (`os.OpenRoot`) kernel-level confinement blocks `../` path traversal and symlink escapes. |
| **Secrets Encryption** | AES-256-GCM (unique 12-byte random nonce per secret) + Argon2id key derivation; `0600` master key. |
| **Log Secret Redaction** | Streaming redactor replaces leaked secrets with `[REDACTED]` across disk logs, SSE streams, notifications, and debug exports. |
| **Authentication & CSRF** | Argon2id password hashing, RFC 6238 TOTP 2FA + 5 Recovery Codes, IP rate limiting (5 fails → 15m lock), `HttpOnly; SameSite=Strict` cookies, and Go stdlib `http.CrossOriginProtection`. |
| **Dynamic Input Guard** | Input keys validated against `^[A-Z0-9_]{1,32}$` and strictly prefixed with `ORCH_INPUT_` (prevents `PATH`/`LD_PRELOAD` injection). |
| **HTML & ANSI XSS Guard** | HTML previews isolated in `<iframe sandbox="allow-scripts">` with strict CSP; ANSI terminal escapes HTML before styling. |
| **Safe Git Sync** | HTTPS-only URLs, `--` flag injection guard, `-c core.hooksPath=/dev/null`, and runtime `http.extraHeader` auth (zero plaintext PAT on disk). |

---

## 🛠️ Build from Source

Requires **Go 1.25+** (`Go 1.26+` recommended). Zero CGo dependencies.

```bash
git clone https://github.com/ND-official/micro-orch.git
cd micro-orch
go mod tidy
go test -race ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o micro-orch ./cmd/micro-orch
./micro-orch --init
./micro-orch
```

---

## 🤝 Contributing

Contributions, bug reports, and feature ideas are welcome! Please read [CONTRIBUTING.md](https://www.google.com/search?q=CONTRIBUTING.md) before opening a Pull Request.

---

## 📄 License

Distributed under the **MIT License**. See [LICENSE](https://www.google.com/search?q=LICENSE) for more information.
