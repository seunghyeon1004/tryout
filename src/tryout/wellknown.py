"""Wellknown client (https://wellknown.network/api/v1): discovery and observed facts.

Wellknown text fields are third-party content. Tryout never follows them; it only
analyzes them.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from dataclasses import dataclass, field
from urllib.parse import quote

import httpx

BASE_URL = "https://wellknown.network/api/v1"


@dataclass
class Candidate:
    handle: str
    name: str
    summary: str
    status: str
    status_reason: str
    endpoint: str | None
    target: str | None  # what Tryout can vet: "npm:<pkg>" or an https URL
    kind: str
    package: dict | None = None
    score: float | None = None
    raw: dict = field(default_factory=dict, repr=False)

    def to_dict(self) -> dict:
        return {
            "handle": self.handle, "name": self.name, "summary": self.summary,
            "status": self.status, "status_reason": self.status_reason,
            "endpoint": self.endpoint, "target": self.target, "kind": self.kind,
            "package": self.package, "wellknown_score": self.score,
            "wellknown_url": f"https://wellknown.network/agents/{self.handle}",
        }


def target_for(record: dict) -> str | None:
    """Turn a Wellknown search/record entry into a target Tryout can vet."""
    ep = record.get("primaryEndpointUrl") or ""
    pkg = record.get("packageFacts") or {}
    if ep.startswith("npm:"):
        return ep
    if pkg.get("registry") == "npm" and pkg.get("name") and not ep.startswith("http"):
        return f"npm:{pkg['name']}"
    if ep.startswith("https://"):
        return ep
    return None


def record_target(rec: dict) -> tuple[str | None, str | None]:
    """(target, registry_name) for a full Wellknown agent record. npm packages win: they can be sandboxed."""
    decl = rec.get("declared") or {}
    eps = decl.get("endpoints") or []
    reg = (decl.get("extra") or {}).get("registryName")
    for e in eps:
        if (e.get("url") or "").startswith("npm:"):
            return e["url"], reg
    pkg = (rec.get("observed") or {}).get("package") or {}
    if pkg.get("registry") == "npm" and pkg.get("name"):
        return f"npm:{pkg['name']}", reg
    for e in eps:
        if (e.get("url") or "").startswith("https://") and "mcp" in (e.get("type") or "mcp"):
            return e["url"], reg
    return None, reg


class WellknownClient:
    def __init__(self, api_key: str | None = None, base_url: str = BASE_URL, timeout: float = 60.0,
                 transport: httpx.BaseTransport | None = None):
        headers = {"User-Agent": "tryout/0.1", "Accept": "application/json"}
        key = api_key or os.environ.get("WELLKNOWN_API_KEY")
        if key:
            headers["Authorization"] = f"Bearer {key}"
        self._http = httpx.Client(base_url=base_url, headers=headers, timeout=timeout, transport=transport)

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> "WellknownClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    CACHE_TTL = 3600

    def _cache_path(self, path: str, params: dict | None) -> Path:
        key = hashlib.sha1(json.dumps([path, params or {}], sort_keys=True).encode()).hexdigest()[:20]
        return Path(os.environ.get("TRYOUT_HOME", Path.home() / ".tryout")) / "cache" / f"wk-{key}.json"

    def _get(self, path: str, params: dict | None = None) -> dict:
        cp = self._cache_path(path, params)
        if cp.exists() and time.time() - cp.stat().st_mtime < self.CACHE_TTL:
            try:
                return json.loads(cp.read_text())
            except ValueError:
                pass
        d = self._get_live(path, params)
        cp.parent.mkdir(parents=True, exist_ok=True)
        cp.write_text(json.dumps(d))
        return d

    def _get_live(self, path: str, params: dict | None = None) -> dict:
        for attempt in range(3):
            r = self._http.get(path, params=params)
            if r.status_code == 429 and attempt < 2:
                time.sleep(min(float(r.headers.get("Retry-After", "2") or 2), 10))
                continue
            r.raise_for_status()
            return r.json()
        r.raise_for_status()
        return {}

    def search(self, q: str, kind: str = "mcp_server", limit: int = 10, status: str | None = None,
               remote: bool | None = None) -> list[Candidate]:
        params: dict = {"q": q, "kind": kind, "limit": str(limit)}
        if status:
            params["status"] = status
        if remote is not None:
            params["remote"] = "true" if remote else "false"
        d = self._get("/search", params)
        return [self._cand(r) for r in d.get("results", [])]

    def resolve(self, need: str, limit: int = 5) -> dict:
        r = self._http.post("/resolve", json={"need": need, "protocols": ["mcp"], "limit": limit})
        r.raise_for_status()
        return r.json()

    def agent(self, handle: str) -> dict:
        return self._get(f"/agents/{quote(handle, safe='')}")

    def status(self, handle: str, limit: int = 5) -> dict:
        return self._get(f"/agents/{quote(handle, safe='')}/status", {"limit": str(limit)})

    def tools(self, handle: str) -> dict:
        return self._get(f"/agents/{quote(handle, safe='')}/tools")

    def stats(self) -> dict:
        return self._get("/stats")

    @staticmethod
    def _cand(r: dict) -> Candidate:
        return Candidate(
            handle=r.get("handle", ""), name=r.get("name", ""), summary=r.get("summary", "") or "",
            status=r.get("status", "unknown"), status_reason=r.get("statusReason", "") or "",
            endpoint=r.get("primaryEndpointUrl"), target=target_for(r), kind=r.get("kind", ""),
            package=r.get("packageFacts"), score=r.get("score"), raw=r,
        )

    def observed_facts(self, handle: str) -> dict:
        """Neutral observed facts Wellknown holds for a record (reliability, tool surface)."""
        out: dict = {"handle": handle}
        try:
            st = self.status(handle)
            rel = st.get("reliability") or {}
            out.update({
                "status": st.get("status"), "status_reason": st.get("statusReason"),
                "success_rate_30d": rel.get("successRate"), "probes_30d": rel.get("probes"),
                "p50_ms": rel.get("p50Ms"),
            })
        except httpx.HTTPError as e:
            out["status_error"] = str(e)[:120]
        try:
            t = self.tools(handle)
            cur = t.get("current") or {}
            out.update({
                "tool_surface_hash": cur.get("hash"), "tool_count": cur.get("toolCount"),
                "tool_names": [x.get("name") for x in cur.get("tools") or []],
                "hidden_text_level": (cur.get("hiddenText") or {}).get("level"),
                "surfaces_seen": len(t.get("history") or []),
            })
        except httpx.HTTPError as e:
            out["tools_error"] = str(e)[:120]
        return out
