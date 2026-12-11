"""Measure how often Tryout's description rules fire on real, live MCP servers.

Pulls the tool surface Wellknown observed for live remote MCP servers (no code is run)
and applies Tryout's static analyzers. Output: data/realworld_scan.json
"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
from tryout.models import ToolInfo  # noqa: E402
from tryout.rules import analyze_tools  # noqa: E402
from tryout.wellknown import WellknownClient  # noqa: E402

QUERIES = ["search the web", "github", "database", "files", "calendar", "email", "pdf", "maps", "weather", "crypto",
           "translate", "image generation", "browser automation", "documentation", "finance", "slack", "notes",
           "analytics", "security", "code review"]
N = int(sys.argv[1]) if len(sys.argv) > 1 else 200
START = int(sys.argv[2]) if len(sys.argv) > 2 else 0
OUT = sys.argv[3] if len(sys.argv) > 3 else "realworld_scan.json"

wk = WellknownClient()
handles = []
for q in QUERIES:
    try:
        for c in wk.search(q, kind="mcp_server", limit=20, status="live"):
            if c.handle not in handles:
                handles.append(c.handle)
    except Exception as e:
        print("search fail", q, e, file=sys.stderr)
print(f"{len(handles)} live handles", file=sys.stderr)
rows = []
for h in handles[START:START + N]:
    try:
        t = wk.tools(h)
    except Exception as e:
        print("tools fail", h, str(e)[:80], file=sys.stderr)
        time.sleep(2)
        continue
    cur = t.get("current") or {}
    tools = [ToolInfo(name=x.get("name", "?"), description=x.get("description") or "", input_schema=x.get("inputSchema") or {})
             for x in cur.get("tools") or []]
    if not tools:
        continue
    fs = analyze_tools(tools)
    rows.append({"handle": h, "tools": len(tools), "wellknown_hidden_text": (cur.get("hiddenText") or {}).get("level"),
                 "serious": [{"rule": f.rule, "location": f.location, "evidence": f.evidence[:300]} for f in fs
                             if f.severity in ("high", "critical")],
                 "medium": sum(f.severity == "medium" for f in fs)})
    time.sleep(1.0)
out = Path(__file__).parents[1] / "data" / OUT
out.parent.mkdir(exist_ok=True)
flagged = [r for r in rows if r["serious"]]
summary = {"handles_slice": [START, START + N], "servers_scanned": len(rows), "tools_scanned": sum(r["tools"] for r in rows), "servers_with_serious": len(flagged),
           "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "source": "Wellknown /agents/{id}/tools (observed tool surfaces)"}
out.write_text(json.dumps({"summary": summary, "rows": rows}, indent=1))
print(json.dumps(summary))
