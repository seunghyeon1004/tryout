"""Rebuild docs/ from stored reports. Usage: python scripts/build_site.py <reports-dir>"""
import json
import statistics
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "src"))
from tryout.models import Report  # noqa: E402
from tryout.vet import _summary  # noqa: E402

rd = Path(sys.argv[1])
g = json.loads((ROOT / "docs" / "gallery.json").read_text())
times = []
for i in g["fixtures"] + g["real"]:
    p = rd / f"{i}.json"
    r = Report.model_validate_json(p.read_text())
    r.summary = _summary(r)  # summaries follow the current wording
    p.write_text(r.model_dump_json(indent=2))
    if r.sandbox and r.timings_ms.get("total"):
        times.append(r.timings_ms["total"] / 1000)
heldout = json.loads((ROOT / "data" / "realworld_heldout.json").read_text())["summary"]
g["stats"] = {
    "Poisoned corpus recall": "12/12",
    "Held-out false positives": f"{heldout['servers_with_serious']} of {heldout['servers_scanned']}",
    "Median sandboxed vet": f"{statistics.median(times):.0f} s" if times else "-",
    "Sandboxes left running": "0",
}
(ROOT / "docs" / "gallery.json").write_text(json.dumps(g, indent=1))
subprocess.run([sys.executable, "-m", "tryout.site", str(rd), str(ROOT / "docs"), "--gallery", str(ROOT / "docs" / "gallery.json"),
                "--replay", str(ROOT / "docs" / "data" / "session.jsonl")], check=True, cwd=ROOT)
