"""Command line: tryout find|vet|sandboxes|serve."""
from __future__ import annotations

import argparse
import json
import sys

from .env import load_env


def main(argv: list[str] | None = None) -> int:
    load_env()
    ap = argparse.ArgumentParser(prog="tryout", description="Try MCP servers in a disposable sandbox before you trust them.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("find", help="search Wellknown for MCP servers")
    f.add_argument("need")
    f.add_argument("-k", type=int, default=5)
    v = sub.add_parser("vet", help="vet one target: npm:<pkg>, https URL, Wellknown handle or fixture:<name>")
    v.add_argument("target")
    v.add_argument("--observe", type=float, default=4.0)
    v.add_argument("--json", action="store_true")
    v.add_argument("server_args", nargs="*")
    fv = sub.add_parser("find-and-vet", help="find candidates and vet the top k in parallel")
    fv.add_argument("need")
    fv.add_argument("-k", type=int, default=3)
    fv.add_argument("--prefer", choices=["any", "npm", "remote"], default="any")
    sub.add_parser("sandboxes", help="list running Sandcovery sandboxes (leak check)")
    sub.add_parser("serve", help="run the Tryout MCP server on stdio")
    a = ap.parse_args(argv)

    if a.cmd == "serve":
        from .server import main as serve_main
        serve_main()
        return 0
    if a.cmd == "find":
        from .agentops import find_tools
        print(json.dumps(find_tools(a.need, a.k), indent=2))
        return 0
    if a.cmd == "vet":
        from .vet import vet
        rep = vet(a.target, observe=a.observe, server_args=a.server_args, log=lambda m: print("  ..", m, file=sys.stderr))
        print(rep.model_dump_json(indent=2) if a.json else json.dumps(rep.brief(), indent=2))
        return 0
    if a.cmd == "find-and-vet":
        from .agentops import find_and_vet
        print(json.dumps(find_and_vet(a.need, a.k, a.prefer, log=lambda m: print("  ..", m, file=sys.stderr)), indent=2))
        return 0
    if a.cmd == "sandboxes":
        from .sandcovery import SandcoveryClient
        with SandcoveryClient() as sc:
            running = sc.list(status="running")
            print(json.dumps({"running": len(running), "ids": [s["id"] for s in running]}))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
