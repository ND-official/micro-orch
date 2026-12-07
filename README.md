# Micro-Orch (v1.0)

> **Self-Hosted, Ultra-Low RAM, Single-Binary Go Orchestrator & Control Panel for Python Scripts**

Micro-Orch runs a single static Go binary (`~18–28 MB RAM`) to schedule, isolate, monitor, chain, and control Python scripts 24/7 — with zero port forwarding and 100% privacy.

## Key Features
- **Single Static Go Binary (`CGO_ENABLED=0`)**: Embedded 6-tab Dark-Mode Web Dashboard (`//go:embed`), pure-Go SQLite (`modernc.org/sqlite` WAL mode), and `GOMEMLIMIT=24MiB` 2 GB RAM Protection Mode.
- **Zero-Install Python SDK (`import orch`)**: Built-in embedded `orch.py` injected via `PYTHONPATH` for `orch.progress()`, `orch.summary()`, rate-limited `orch.notify()`, `os.Root`-validated `orch.save_output()`, and `orch.input()`.
- **Per-Script Python Isolation (`uv`)**: Automatic `.venv` with `requirements.txt` SHA-256 caching, PEP 723 (`# /// script`), `Setpgid` graceful stop (`SIGTERM → 5s → SIGKILL`), `cgroups v2` limits with graceful fallback, and zero-RAM streaming log redaction (`[REDACTED]`).
- **Live SSE Terminal & Dynamic Inputs**: Real-time SSE log streaming with 64 KB disk tail, XSS-safe ANSI color rendering, Live Progress Bar, auto-generated Run Input forms (`ORCH_INPUT_` injection-protected), 4 embedded Starter Templates, and 1-Click **Copy Debug Context**.
- **Workflows & Reliability**: Cycle-checked Script Chaining (`On Success` / `On Failure`, `chain_depth < 5`), persistent exponential-backoff Auto-Retry, 3x average Duration Anomaly Alerts, and secure 1-Click Git Repo Sync (`https://` only, `core.hooksPath=/dev/null`, zero plaintext PAT on disk).
- **Deep Security**: Argon2id + RFC 6238 TOTP 2FA + 5 single-use recovery codes, IP rate limiting, Go stdlib `http.CrossOriginProtection` CSRF defense, kernel-confined `os.Root` File Manager, AES-256-GCM Secrets Vault with backend-enforced 10s reveal delay & audit logs, and Free-Plan Cloudflare Worker Durable Object WebSocket Hibernation tunnel.

## Build & Verify
```bash
go mod tidy
go vet ./...
go test -v -race ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o micro-orch ./cmd/micro-orch
```

## Quick Start
```bash
# Run interactive CLI setup wizard
./micro-orch --init

# Start daemon (binds to 127.0.0.1:8443 by default)
./micro-orch
```

## License
MIT License — see [LICENSE](LICENSE).
