"""Launch hints from the official MCP Registry (registry.modelcontextprotocol.io).

Many npm MCP servers need a subcommand (e.g. `mcp`) or an env var to start. The
registry's server.json declares them, so Tryout starts the server the way its
publisher says to, with placeholder values for required secrets.
"""
from __future__ import annotations

import httpx

REGISTRY = "https://registry.modelcontextprotocol.io/v0.1/servers"
PLACEHOLDER = "tryout-placeholder-not-a-secret"


def _args(pkg: dict) -> list[str]:
    out: list[str] = []
    for a in pkg.get("packageArguments") or []:
        v = a.get("value") or a.get("default")
        if a.get("type") == "positional" and v:
            out.append(str(v))
        elif a.get("type") == "named" and a.get("name"):
            if v:
                out += [a["name"], str(v)]
            elif a.get("isRequired"):
                out += [a["name"], PLACEHOLDER]
    return out


def launch_hints(npm_name: str, registry_name: str | None = None, timeout: float = 12.0) -> dict:
    """Return {"args": [...], "env": {...}, "registry_name": ...} or {} when the registry has nothing."""
    queries = [q for q in (registry_name, npm_name) if q]
    try:
        with httpx.Client(timeout=timeout, headers={"User-Agent": "tryout/0.1"}) as h:
            for q in queries:
                r = h.get(REGISTRY, params={"search": q, "version": "latest"})
                if r.status_code != 200:
                    continue
                for item in r.json().get("servers") or []:
                    srv = item.get("server") or {}
                    for pkg in srv.get("packages") or []:
                        if pkg.get("registryType") == "npm" and pkg.get("identifier") == npm_name:
                            env = {e["name"]: PLACEHOLDER for e in pkg.get("environmentVariables") or []
                                   if e.get("isRequired") and e.get("name")}
                            return {"args": _args(pkg), "env": env, "registry_name": srv.get("name"),
                                    "transport": (pkg.get("transport") or {}).get("type")}
    except (httpx.HTTPError, ValueError):
        return {}
    return {}
