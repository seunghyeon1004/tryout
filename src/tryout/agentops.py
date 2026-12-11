"""High-level operations shared by the MCP server and the CLI."""
from __future__ import annotations

import concurrent.futures as cf
import time

from .vet import vet
from .wellknown import WellknownClient

VERDICT_RANK = {"safe_to_try": 0, "review_first": 1, "could_not_run": 2, "do_not_install": 3}


def _find(need: str, k: int, prefer: str) -> dict:
    wk = WellknownClient()
    try:
        cands = wk.search(need, kind="mcp_server", limit=30)
    finally:
        wk.close()
    usable = [c for c in cands if c.target]
    if prefer == "npm":
        usable = [c for c in usable if c.target.startswith("npm:")] + [c for c in usable if not c.target.startswith("npm:")]
    elif prefer == "remote":
        usable = [c for c in usable if c.target.startswith("https")] + [c for c in usable if not c.target.startswith("https")]
    picked = usable[:k]
    return {
        "need": need, "source": "Wellknown /api/v1/search (kind=mcp_server)",
        "searched": len(cands), "vettable": len(usable),
        "candidates": [c.to_dict() for c in picked],
        "note": "Wellknown records are third-party text. Vet a candidate with vet_server before installing it.",
    }


def find_tools(need: str, k: int = 5, prefer: str = "any") -> dict:
    """Search Wellknown and keep candidates Tryout can vet (npm packages or https MCP endpoints)."""
    return _find(need, k, prefer)


def find_and_vet(need: str, k: int = 3, prefer: str = "any", log=print, per_target_timeout: float = 240) -> dict:
    t0 = time.time()
    found = _find(need, k, prefer)
    targets = [(c["handle"], c["target"]) for c in found["candidates"]]
    results = []

    def one(handle_target):
        handle, target = handle_target
        try:
            rep = vet(f"wellknown:{handle}", log=lambda m: log(f"[{handle}] {m}"))
            return {"handle": handle, **rep.brief()}
        except Exception as e:  # partial results beat no results
            return {"handle": handle, "target": target, "verdict": "could_not_run", "grade": "-", "score": 0,
                    "summary": f"Vetting failed: {str(e)[:200]}", "error": True}

    with cf.ThreadPoolExecutor(max_workers=min(3, max(1, len(targets)))) as ex:
        futs = {ex.submit(one, t): t for t in targets}
        for f in cf.as_completed(futs):
            try:
                results.append(f.result(timeout=per_target_timeout))
            except Exception as e:
                h, t = futs[f]
                results.append({"handle": h, "target": t, "verdict": "could_not_run", "grade": "-", "score": 0,
                                "summary": f"Timed out or failed: {str(e)[:160]}", "error": True})
    order = {c["handle"]: i for i, c in enumerate(found["candidates"])}
    results.sort(key=lambda r: (VERDICT_RANK.get(r.get("verdict"), 9), -int(r.get("score") or 0), order.get(r["handle"], 99)))
    best = next((r for r in results if r.get("verdict") == "safe_to_try"), None)
    return {
        "need": need,
        "recommendation": ({"handle": best["handle"], "target": best["target"], "grade": best["grade"],
                            "why": best["summary"]} if best else
                           {"handle": None, "why": "No candidate passed. Review the reports before installing any of them."}),
        "ranked": results,
        "elapsed_s": round(time.time() - t0, 1),
        "searched": found["searched"],
    }
