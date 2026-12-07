import os
import time
import orch

max_age_hours = float(orch.input("MAX_AGE_HOURS", "24"))
cutoff = time.time() - (max_age_hours * 3600)
temp_dir = os.path.abspath(os.path.join(os.getcwd(), "..", "..", "temp"))

removed = 0
freed = 0
orch.progress(10, f"Scanning {temp_dir}...")
if os.path.isdir(temp_dir):
    for name in os.listdir(temp_dir):
        path = os.path.join(temp_dir, name)
        if os.path.isfile(path) and os.path.getmtime(path) < cutoff:
            size = os.path.getsize(path)
            os.remove(path)
            removed += 1
            freed += size

orch.progress(100, f"Removed {removed} files")
orch.summary(f"### Workspace Temp Cleanup\n- **Files Removed:** `{removed}`\n- **Space Freed:** `{freed / 1024:.1f} KB`\n")
print(f"\x1b[33mCleaned {removed} temp files ({freed} bytes)\x1b[0m")
