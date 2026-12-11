"""Print Sandcovery usage for this API key: sandboxes, vCPU-hours, running count (leak check)."""
import datetime as dt
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
from tryout.env import load_env  # noqa: E402
from tryout.sandcovery import SandcoveryClient  # noqa: E402

load_env()
p = lambda s: dt.datetime.fromisoformat(s.replace("Z", "+00:00"))  # noqa: E731
with SandcoveryClient() as sc:
    items, cursor = [], None
    while True:
        params = {"limit": "100"}
        if cursor:
            params["cursor"] = cursor
        d = sc._check(sc._http.get("/sandboxes", params=params)).json()
        items += d.get("data", [])
        cursor = d.get("next_cursor")
        if not cursor:
            break
    now = dt.datetime.now(dt.timezone.utc)
    sec = sum(((p(x["ended_at"]) if x.get("ended_at") else now) - p(x.get("started_at") or x["created_at"])).total_seconds() * (x.get("vcpu") or 0) for x in items)
    print(json.dumps({"sandboxes": len(items), "vcpu_hours": round(sec / 3600, 3),
                      "est_list_cost_usd": round(sum((x.get("cost") or {}).get("estimated_micro_usd", 0) for x in items) / 1e6, 4),
                      "running": len(sc.list(status="running"))}))
