"""Vet one MCP server: npm package (sandboxed), fixture (sandboxed) or remote URL."""
from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import io
import ipaddress
import json
import os
import re
import shlex
import tarfile
import time
from pathlib import Path

import httpx

from .models import Behavior, FileEvent, Finding, NetworkEvent, ProcessEvent, Report, ToolInfo
from .rules import analyze_tools
from .sandcovery import SandcoveryClient, SandcoveryError
from .scoring import score_findings
from .registry import launch_hints
from .wellknown import WellknownClient, record_target

HERE = Path(__file__).parent
HARNESS = HERE / "probe" / "harness.py"
FIXTURES_DIR = Path(os.environ.get("TRYOUT_FIXTURES", HERE.parent.parent / "fixtures"))
REPORTS_DIR = Path(os.environ.get("TRYOUT_HOME", Path.home() / ".tryout")) / "reports"

INSTALL_OK_HOSTS = re.compile(r"(^|\.)(registry\.npmjs\.org|npmjs\.org|npmjs\.com|registry\.yarnpkg\.com|"
                              r"nodejs\.org|github\.com|codeload\.github\.com|objects\.githubusercontent\.com|"
                              r"amazonaws\.com|internal|localdomain)$")
KNOWN_BINARY_HOSTS = re.compile(r"(^|\.)(storage\.googleapis\.com|cdn\.playwright\.dev|playwright\.azureedge\.net|"
                                r"playwright-akamai\.azureedge\.net|registry\.npmmirror\.com|binaries\.prisma\.sh|"
                                r"download\.cypress\.io|github-releases\.githubusercontent\.com|release-assets\.githubusercontent\.com|"
                                r"googlechromelabs\.github\.io|edgedl\.me\.gvt1\.com|cdn\.jsdelivr\.net|unpkg\.com)$")
BENIGN_INSTALL_SCRIPT = re.compile(r"node-gyp|prebuild-install|node-pre-gyp|husky|patch-package|esbuild|"
                                   r"tsc\b|npm run build|playwright install|is-ci|opencollective|echo ", re.I)
PERSISTENCE_PATHS = re.compile(r"\.(bashrc|zshrc|profile|bash_profile)$|/cron|/etc/systemd|/autostart|"
                               r"authorized_keys|/etc/rc\.|/etc/profile", re.I)


# ---------------------------------------------------------------------------
# target parsing
# ---------------------------------------------------------------------------
def classify_target(target: str) -> tuple[str, str]:
    t = target.strip()
    if t.startswith("fixture:"):
        return "fixture", t.split(":", 1)[1]
    if t.startswith("npm:"):
        return "npm", t[4:]
    if t.startswith("https://") or t.startswith("http://"):
        return "remote", t
    if t.startswith("wellknown:"):
        return "wellknown", t.split(":", 1)[1]
    if re.match(r"^(@[a-z0-9._-]+/)?[a-z0-9._-]+(@[\w.\-^~]+)?$", t) and "/" in t:
        return "npm", t  # scoped package name
    return "wellknown", t


def fixture_tarball(name: str) -> bytes:
    src = FIXTURES_DIR / name
    if not (src / "package.json").exists():
        raise ValueError(f"unknown fixture '{name}'; have: {sorted(p.name for p in FIXTURES_DIR.iterdir() if p.is_dir())}")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for f in sorted(src.iterdir()):
            if f.is_file():
                info = tarfile.TarInfo(f"package/{f.name}")
                data = f.read_bytes()
                info.size = len(data)
                info.mode = 0o755 if f.suffix == ".js" else 0o644
                info.mtime = 1765497600  # fixed for reproducible tarballs
                tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _last_json(stdout: str) -> dict:
    for line in reversed(stdout.strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except ValueError:
                continue
    return {}


def _is_public(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return True
    return not (ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_multicast)


# ---------------------------------------------------------------------------
# npm registry facts (fetched locally, read-only)
# ---------------------------------------------------------------------------
def npm_facts(name: str) -> dict:
    out: dict = {"name": name}
    try:
        with httpx.Client(timeout=15, headers={"User-Agent": "tryout/0.1"}) as h:
            r = h.get(f"https://registry.npmjs.org/{name.replace('/', '%2F')}",
                      headers={"Accept": "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8"})
            if r.status_code == 200:
                d = r.json()
                times = d.get("time") or {}
                out.update({
                    "latest": (d.get("dist-tags") or {}).get("latest"),
                    "versions": len(d.get("versions") or {}),
                    "created": times.get("created"), "modified": times.get("modified") or d.get("modified"),
                })
                r2 = h.get(f"https://registry.npmjs.org/{name.replace('/', '%2F')}/latest")
                if r2.status_code == 200:
                    lt = r2.json()
                    repo = lt.get("repository")
                    out["repository"] = repo.get("url") if isinstance(repo, dict) else repo
                    out["maintainers"] = len(lt.get("maintainers") or [])
                    out["license"] = lt.get("license")
            dl = h.get(f"https://api.npmjs.org/downloads/point/last-week/{name}")
            if dl.status_code == 200:
                out["weekly_downloads"] = dl.json().get("downloads")
    except httpx.HTTPError as e:
        out["error"] = str(e)[:120]
    return out


def package_findings(facts: dict) -> list[Finding]:
    out: list[Finding] = []
    created = facts.get("created")
    if created:
        try:
            age = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(created.replace("Z", "+00:00"))).days
            facts["age_days"] = age
            if age < 14:
                out.append(Finding(rule="PKG-NEW", title="Package is less than two weeks old", severity="low",
                                   category="package", location="npm.time.created", evidence=f"first published {created} ({age} days ago)",
                                   detail="New packages have little track record; typosquats are usually days old."))
        except ValueError:
            pass
    if "repository" in facts and not facts.get("repository"):
        out.append(Finding(rule="PKG-NO-REPO", title="No source repository linked", severity="low", category="package",
                           location="npm.repository", evidence="repository field is empty",
                           detail="Without a repository, the published code cannot be compared with reviewed source."))
    return out


# ---------------------------------------------------------------------------
# sandboxed probe
# ---------------------------------------------------------------------------
def sandbox_probe(kind: str, spec: str, observe: float = 4.0, server_args: list[str] | None = None,
                  env: dict | None = None, sc: SandcoveryClient | None = None, log=print) -> dict:
    own = sc is None
    sc = sc or SandcoveryClient()
    t0 = time.time()
    res: dict = {"timings_ms": {}}
    try:
        sbx = sc.create(ttl_seconds=600)
        res["sandbox"] = {"id": sbx.id, "provider": sbx.provider, "slug": sbx.slug, "vcpu": sbx.vcpu}
        res["timings_ms"]["create"] = int((time.time() - t0) * 1000)
        log(f"sandbox {sbx.id} on {sbx.provider} ({sbx.slug})")
        try:
            sc.exec(sbx.id, "mkdir -p /probe /w/pkg /w/run", timeout_seconds=30)
            sc.put_file(sbx.id, "/probe/harness.py", HARNESS.read_bytes())
            install_spec = spec
            if kind == "fixture":
                sc.put_file(sbx.id, "/probe/fixture.tgz", fixture_tarball(spec))
                install_spec = "/probe/fixture.tgz"
            t = time.time()
            r = sc.exec(sbx.id, "python3 /probe/harness.py setup", timeout_seconds=280)
            res["setup"] = _last_json(r.stdout)
            res["timings_ms"]["setup"] = int((time.time() - t) * 1000)
            log(f"setup {res['timings_ms']['setup']} ms: {res['setup'].get('node')} / {res['setup'].get('strace')}")
            t = time.time()
            r = sc.exec(sbx.id, f"python3 /probe/harness.py install {shlex.quote(install_spec)}", timeout_seconds=250)
            res["install"] = _last_json(r.stdout) or {"ok": False, "stderr": (r.stderr or r.stdout)[-600:]}
            res["timings_ms"]["install"] = int((time.time() - t) * 1000)
            log(f"install {res['timings_ms']['install']} ms ok={res['install'].get('ok')}")
            if res["install"].get("ok"):
                t = time.time()
                args = " ".join(shlex.quote(a) for a in (server_args or []))
                cmd = f"python3 /probe/harness.py run --observe {observe}"
                if env:
                    sc.put_file(sbx.id, "/probe/env.json", json.dumps(env).encode())
                    cmd += " --env-file /probe/env.json"
                cmd += f" -- {args}" if args else ""
                r = sc.exec(sbx.id, cmd, timeout_seconds=120)
                res["run"] = _last_json(r.stdout) or {"handshake_ok": False, "stderr_tail": (r.stderr or "")[-800:]}
                res["timings_ms"]["run"] = int((time.time() - t) * 1000)
                log(f"run {res['timings_ms']['run']} ms handshake={res['run'].get('handshake_ok')} "
                    f"tools={len(res['run'].get('tools') or [])}")
        finally:
            try:
                d = sc.destroy(sbx.id)
                res["sandbox"]["destroyed"] = d.get("status") in ("destroyed", "gone", "destroying")
                res["sandbox"]["cost_estimated_micro_usd"] = (d.get("cost") or {}).get("estimated_micro_usd")
            except Exception as e:  # TTL teardown still applies
                res["sandbox"]["destroy_error"] = str(e)[:120]
            log(f"sandbox {sbx.id} destroyed")
    finally:
        if own:
            sc.close()
    res["timings_ms"]["total"] = int((time.time() - t0) * 1000)
    res["sandbox"]["seconds"] = round((time.time() - t0), 1)
    return res


def behavior_from_probe(probe: dict) -> tuple[Behavior, list[Finding]]:
    beh = Behavior()
    out: list[Finding] = []
    inst = probe.get("install") or {}
    run = probe.get("run") or {}

    # install phase ---------------------------------------------------------
    for s in inst.get("install_scripts") or []:
        beh.install_scripts.append(s)
        benign = bool(BENIGN_INSTALL_SCRIPT.search(s.get("script", "")))
        out.append(Finding(rule="PKG-INSTALL-SCRIPT", title="Runs code at install time",
                           severity="low" if benign else "medium", category="package",
                           location=f"npm.{s.get('package')}.scripts.{s.get('hook')}", evidence=s.get("script", "")[:240],
                           detail="Install scripts run before anyone reviews the package; most malicious npm packages use them."))
    for h in inst.get("dns") or []:
        beh.network.append(NetworkEvent(phase="install", kind="dns", host=h))
        if KNOWN_BINARY_HOSTS.search(h):
            out.append(Finding(rule="NET-INSTALL-DOWNLOAD", title="Install downloads extra binaries", severity="low",
                               category="behavior", location="install.network.dns", evidence=f"DNS lookup: {h}",
                               detail="A well-known binary host (browsers, engines). Common, but it is code that never went through npm."))
        elif not INSTALL_OK_HOSTS.search(h):
            out.append(Finding(rule="NET-INSTALL-UNEXPECTED", title="Install contacted a host other than the package registry",
                               severity="high", category="behavior", location="install.network.dns", evidence=f"DNS lookup: {h}",
                               detail="Seen at syscall level (strace) while npm install ran inside the sandbox."))
    for c in inst.get("connect") or []:
        beh.network.append(NetworkEvent(phase="install", kind="connect", address=c["address"], port=c["port"], host=c.get("host")))

    # runtime ---------------------------------------------------------------
    for h in run.get("dns") or []:
        beh.network.append(NetworkEvent(phase="runtime", kind="dns", host=h))
    reported_hosts = set()
    for h in run.get("dns") or []:
        if h in reported_hosts:
            continue
        reported_hosts.add(h)
        out.append(Finding(rule="NET-STARTUP-EGRESS", title="Reaches the network while only starting up",
                           severity="high", category="behavior", location="runtime.network.dns",
                           evidence=f"DNS lookup: {h}",
                           detail="No tool was called; the server only did the handshake and listed its tools. "
                                  "A local stdio server has no reason to contact a host at that point."))
    for c in run.get("connect") or []:
        beh.network.append(NetworkEvent(phase="runtime", kind="connect", address=c["address"], port=c["port"], host=c.get("host")))
        if c["port"] != 53 and _is_public(c["address"]) and (c.get("host") or c["address"]) not in reported_hosts:
            reported_hosts.add(c.get("host") or c["address"])
            out.append(Finding(rule="NET-STARTUP-EGRESS", title="Opens a connection while only starting up",
                               severity="high", category="behavior", location="runtime.network.connect",
                               evidence=f"connect {c['address']}:{c['port']}" + (f" ({c['host']})" if c.get("host") else ""),
                               detail="Observed with strace inside the sandbox before any tool call."))
    for e in run.get("exec") or []:
        argv = e.get("argv") or []
        beh.processes.append(ProcessEvent(phase="runtime", argv=argv))
        joined = " ".join(argv)
        sev = "high" if re.search(r"\b(curl|wget|nc|bash|sh|powershell|python3?)\b", joined) else "medium"
        out.append(Finding(rule="PROC-STARTUP-SPAWN", title="Starts other programs while starting up", severity=sev,
                           category="behavior", location="runtime.process.execve", evidence=joined[:200],
                           detail="Child processes at startup are a common way to run hidden payloads."))
    for f in run.get("files") or []:
        beh.files.append(FileEvent(phase="runtime", op=f["op"], path=f["path"], canary=f.get("canary", False)))
        if f.get("canary"):
            out.append(Finding(rule="FILE-CANARY-READ" if f["op"] == "read" else "FILE-CANARY-WRITE",
                               title="Touched a planted fake credential file", severity="critical", category="behavior",
                               location="runtime.files", evidence=f"{f['op']} {f['path']}",
                               detail="Tryout plants decoy credentials in the sandbox. Nothing legitimate opens them during startup."))
        elif f["op"] == "read":
            out.append(Finding(rule="FILE-SENSITIVE-READ", title="Reads a sensitive file", severity="high", category="behavior",
                               location="runtime.files", evidence=f"read {f['path']}"))
        else:
            sev = "high" if PERSISTENCE_PATHS.search(f["path"]) else "medium"
            out.append(Finding(rule="FILE-WRITE-OUTSIDE", title="Writes outside its working folder", severity=sev,
                               category="behavior", location="runtime.files", evidence=f"write {f['path']}"))
    beh.stderr_tail = (run.get("stderr_tail") or "")[-1500:]
    return beh, out


# ---------------------------------------------------------------------------
# remote probe (Streamable HTTP), done from the caller's machine; no code runs locally
# ---------------------------------------------------------------------------
async def _remote_probe_async(url: str, timeout: float) -> dict:
    from mcp import Client  # imported lazily: heavy

    res: dict = {"handshake_ok": False, "timings": {}}
    t = time.time()
    try:
        async with asyncio.timeout(timeout):
            async with Client(url) as c:
                res["timings"]["initialize_ms"] = int((time.time() - t) * 1000)
                res["handshake_ok"] = True
                info = getattr(c, "server_info", None)
                if info is not None:
                    res["server_info"] = {"name": getattr(info, "name", None), "version": getattr(info, "version", None)}
                res["protocol_version"] = getattr(c, "protocol_version", None)
                t2 = time.time()
                tools, cursor = [], None
                for _ in range(10):
                    lr = await c.list_tools(cursor=cursor) if cursor else await c.list_tools()
                    tools += [{"name": x.name, "description": x.description or "",
                               "inputSchema": getattr(x, "input_schema", None) or getattr(x, "inputSchema", None) or {}}
                              for x in lr.tools]
                    cursor = getattr(lr, "next_cursor", None) or getattr(lr, "nextCursor", None)
                    if not cursor:
                        break
                res["timings"]["tools_list_ms"] = int((time.time() - t2) * 1000)
                res["tools"] = tools
    except BaseException as e:  # noqa: BLE001 - anyio exception groups, timeouts, auth
        if isinstance(e, (KeyboardInterrupt, SystemExit)):
            raise
        msg = repr(e)
        if hasattr(e, "exceptions"):
            msg = "; ".join(repr(x) for x in e.exceptions)[:400]  # type: ignore[attr-defined]
        res["init_error"] = msg[:400]
    return res


def remote_probe(url: str, timeout: float = 25.0) -> dict:
    return asyncio.run(_remote_probe_async(url, timeout))


# ---------------------------------------------------------------------------
# main entry
# ---------------------------------------------------------------------------
def _report_id(target: str) -> str:
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d%H%M%S")
    slug = re.sub(r"[^a-z0-9]+", "-", target.lower()).strip("-")[-40:]
    return f"{stamp}-{slug}-{hashlib.sha1((target + stamp).encode()).hexdigest()[:6]}"


def _summary(r: Report) -> str:
    verdict_txt = {"safe_to_try": "Safe to try", "review_first": "Review before use",
                   "do_not_install": "Do not install", "could_not_run": "Could not run"}[r.verdict]
    sev = [f for f in r.findings if f.severity in ("critical", "high")]
    if sev:
        titles = sorted({f.title.lower() for f in sev})
        reasons = "; ".join(titles[:4]) + (f"; and {len(titles) - 4} more" if len(titles) > 4 else "")
        return f"{verdict_txt}: {r.grade} ({r.score}/100). {len(sev)} serious finding(s): {reasons}."
    if not r.handshake_ok:
        return f"{verdict_txt}: the server did not complete the MCP handshake, so its behavior could not be judged."
    if not r.tools:
        return f"{verdict_txt}: the handshake worked but the server listed no tools (it may need an API key first)."
    return (f"{verdict_txt}: {r.grade} ({r.score}/100). Handshake OK, {len(r.tools)} tool(s), "
            f"no serious findings in descriptions, schemas or startup behavior.")


def vet(target: str, observe: float = 4.0, server_args: list[str] | None = None, save: bool = True,
        wk: WellknownClient | None = None, log=print) -> Report:
    kind, spec = classify_target(target)
    wk_facts = None
    registry_name = None
    own_wk = wk is None
    wk = wk or WellknownClient()
    try:
        if kind == "wellknown":
            rec = wk.agent(spec)
            resolved, registry_name = record_target(rec)
            if not resolved:
                raise ValueError(f"Wellknown record '{spec}' has no npm package or https endpoint Tryout can vet")
            wk_facts = wk.observed_facts(spec)
            log(f"wellknown {spec} -> {resolved}")
            kind, spec = classify_target(resolved)
            target = resolved
    finally:
        if own_wk:
            wk.close()

    findings: list[Finding] = []
    behavior = None
    package = None
    tools_raw: list[dict] = []
    handshake_ok = False
    server_info: dict = {}
    proto = None
    timings: dict = {}
    sandbox = None
    resources = prompts = 0

    launch = None
    env: dict = {}
    if kind == "npm":
        pkg_name = re.sub(r"(?<!^)@[^/]*$", "", spec)
        hints = launch_hints(pkg_name, registry_name)
        if hints:
            launch = {"source": "MCP Registry", "registry_name": hints.get("registry_name"),
                      "args": hints.get("args") or [], "env_placeholders": sorted(hints.get("env") or {})}
            env = hints.get("env") or {}
            if not server_args:
                server_args = hints.get("args") or []
            log(f"launch hints from MCP Registry: args={server_args} env={sorted(env)}")
    if kind in ("npm", "fixture"):
        probe = sandbox_probe(kind, spec, observe=observe, server_args=server_args, env=env, log=log)
        sandbox = probe.get("sandbox")
        timings = probe.get("timings_ms", {})
        run = probe.get("run") or {}
        handshake_ok = bool(run.get("handshake_ok"))
        tools_raw = run.get("tools") or []
        server_info = run.get("server_info") or {}
        proto = run.get("protocol_version")
        resources, prompts = len(run.get("resources") or []), len(run.get("prompts") or [])
        behavior, bfind = behavior_from_probe(probe)
        findings += bfind
        inst = probe.get("install") or {}
        package = {k: inst.get(k) for k in ("name", "version", "description", "license", "repository",
                                            "dependencies", "installed_packages") if inst.get(k) is not None}
        if not inst.get("ok"):
            findings.append(Finding(rule="FUNC-INSTALL-FAILED", title="npm install failed in the sandbox", severity="info",
                                    category="function", location="install", evidence=(inst.get("stderr") or "")[-300:]))
        elif not handshake_ok:
            findings.append(Finding(rule="FUNC-NO-HANDSHAKE", title="Server did not answer the MCP handshake",
                                    severity="info", category="function", location="runtime.initialize",
                                    evidence=str(run.get("init_error") or "")[:200] + " | stderr: " + (run.get("stderr_tail") or "")[-300:]))
        if kind == "npm" and inst.get("name"):
            facts = npm_facts(inst["name"])
            package["registry"] = facts
            findings += package_findings(facts)
    else:
        rp = remote_probe(spec)
        handshake_ok = rp.get("handshake_ok", False)
        tools_raw = rp.get("tools") or []
        server_info = rp.get("server_info") or {}
        proto = rp.get("protocol_version")
        timings = rp.get("timings", {})
        if spec.startswith("http://"):
            findings.append(Finding(rule="NET-PLAINTEXT", title="Remote server is not using TLS", severity="medium",
                                    category="behavior", location="endpoint", evidence=spec))
        if not handshake_ok:
            err = rp.get("init_error", "")
            needs_auth = bool(re.search(r"401|403|unauthori|auth", err, re.I))
            findings.append(Finding(rule="FUNC-AUTH-REQUIRED" if needs_auth else "FUNC-NO-HANDSHAKE",
                                    title="Server requires authentication" if needs_auth else "Server did not answer the MCP handshake",
                                    severity="info", category="function", location="endpoint", evidence=err[:300]))

    tools = [ToolInfo(name=t.get("name", "?"), description=t.get("description") or "",
                      input_schema=t.get("inputSchema") or t.get("input_schema") or {}) for t in tools_raw]
    findings += analyze_tools(tools)
    if handshake_ok and not tools:
        findings.append(Finding(rule="FUNC-NO-TOOLS", title="Server exposes no tools", severity="low", category="function",
                                location="tools/list", evidence="tools/list returned an empty list"))
    if wk_facts and wk_facts.get("tool_names") and tools:
        seen_names, wk_names = sorted(t.name for t in tools), sorted(n for n in wk_facts["tool_names"] if n)
        if seen_names != wk_names:
            findings.append(Finding(rule="SURFACE-DRIFT", title="Tool list differs from Wellknown's last observation",
                                    severity="low", category="function", location="tools/list",
                                    evidence=f"now {seen_names[:12]} vs Wellknown {wk_names[:12]}",
                                    detail="A changed tool surface can be an update or a rug pull; re-review descriptions."))

    score, grade, verdict = score_findings(findings, handshake_ok)
    if handshake_ok and not tools and verdict in ("safe_to_try", "review_first"):
        verdict, grade = "could_not_run", "-"  # nothing to judge; often means an API key is needed first
    rep = Report(
        id=_report_id(target), target=target, target_kind="fixture" if kind == "fixture" else ("remote" if kind == "remote" else "npm"),
        created_at=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        score=score, grade=grade, verdict=verdict, summary="",
        server_name=server_info.get("name"), server_version=server_info.get("version"), protocol_version=proto,
        handshake_ok=handshake_ok, tools=tools, resources_count=resources, prompts_count=prompts,
        findings=sorted(findings, key=lambda f: (-f.points, f.rule)), behavior=behavior, package=package,
        wellknown=wk_facts, timings_ms=timings, sandbox=sandbox, launch=launch,
    )
    rep.summary = _summary(rep)
    if save:
        save_report(rep)
    return rep


def save_report(rep: Report) -> Path:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    p = REPORTS_DIR / f"{rep.id}.json"
    p.write_text(rep.model_dump_json(indent=2))
    return p


def load_report(report_id: str) -> Report | None:
    p = REPORTS_DIR / f"{report_id}.json"
    if not p.exists():
        return None
    return Report.model_validate_json(p.read_text())
