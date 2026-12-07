import os
import urllib.request
import orch

url = orch.input("URL", "https://example.com")
filename = os.path.basename(orch.input("FILENAME", "downloaded.html"))
out_dir = os.path.abspath(os.path.join(os.getcwd(), "..", "..", "storage", "outputs"))
os.makedirs(out_dir, exist_ok=True)
dest = os.path.join(out_dir, filename)

orch.progress(10, f"Downloading {url}...")
req = urllib.request.Request(url, headers={"User-Agent": "Micro-Orch-Fetcher/1.0"})
with urllib.request.urlopen(req, timeout=30) as resp, open(dest, "wb") as f:
    total = int(resp.headers.get("Content-Length") or 0)
    downloaded = 0
    while True:
        chunk = resp.read(32768)
        if not chunk:
            break
        f.write(chunk)
        downloaded += len(chunk)
        if total > 0:
            pct = min(99, int(downloaded * 100 / total))
            orch.progress(pct, f"{downloaded // 1024} KB / {total // 1024} KB")

orch.save_output(f"storage/outputs/{filename}")
orch.progress(100, "Download complete")
orch.summary(f"### Download Complete\n- **Source:** `{url}`\n- **Saved:** `storage/outputs/{filename}` ({downloaded} bytes)\n")
print(f"\x1b[36mSaved {downloaded} bytes to {dest}\x1b[0m")
