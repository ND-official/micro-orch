import csv
import os
import random
import orch

rows = int(orch.input("ROWS", "1000"))
cols = int(orch.input("COLUMNS", "5"))
out_dir = os.path.abspath(os.path.join(os.getcwd(), "..", "..", "storage", "outputs"))
os.makedirs(out_dir, exist_ok=True)
dest = os.path.join(out_dir, "synthetic_data.csv")

orch.progress(0, f"Generating {rows}x{cols} synthetic CSV...")
step = max(1, rows // 10)
with open(dest, "w", newline="", encoding="utf-8") as f:
    writer = csv.writer(f)
    writer.writerow([f"col_{i+1}" for i in range(cols)])
    for r in range(1, rows + 1):
        writer.writerow([round(random.random() * 100, 3) for _ in range(cols)])
        if r % step == 0:
            orch.progress(int(r * 100 / rows), f"Generated {r}/{rows} rows")

orch.save_output("storage/outputs/synthetic_data.csv")
orch.progress(100, "Generation complete")
orch.summary(f"### Synthetic CSV Ready\n- **Rows:** `{rows}`\n- **Columns:** `{cols}`\n- **File:** `storage/outputs/synthetic_data.csv`\n")
print(f"\x1b[32mGenerated {rows} rows -> {dest}\x1b[0m")
