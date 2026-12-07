import time
import urllib.request
import orch

url = orch.input("URL", "https://example.com")
orch.progress(20, f"Checking {url}...")

start = time.time()
status = "ERR"
try:
    req = urllib.request.Request(url, headers={"User-Agent": "Micro-Orch-Uptime/1.0"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        status = str(resp.status)
except Exception as exc:
    status = f"FAIL: {exc}"
    orch.notify(f"Uptime alert for {url}: {exc}")

elapsed_ms = int((time.time() - start) * 1000)
orch.progress(100, f"Done ({status}, {elapsed_ms}ms)")
orch.summary(
    f"### Uptime Check\n\n| Target | Status | Latency |\n|---|---|---|\n| `{url}` | `{status}` | `{elapsed_ms} ms` |\n"
)
print(f"\x1b[32mChecked {url} -> {status} in {elapsed_ms}ms\x1b[0m")
