"""Static site generator: report pages, the gallery and the agent-session replay (docs/ for GitHub Pages).

    python -m tryout.site <reports-dir> <docs-dir> [--gallery gallery.json] [--replay session.jsonl]
"""
from __future__ import annotations

import argparse
import html
import json
import re
from pathlib import Path

from .models import Report

REPO = "https://github.com/seunghyeon1004/tryout"
FONTS = ('<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>'
         '<link href="https://fonts.googleapis.com/css2?family=Host+Grotesk:wght@400;500&family=Atkinson+Hyperlegible+Mono:wght@400;500&display=swap" rel="stylesheet">')
VERDICT = {"safe_to_try": ("Safe to try", "ok"), "review_first": ("Review first", "amber"),
           "do_not_install": ("Do not install", "bad"), "could_not_run": ("Could not run", "muted")}
SEV_CHIP = {"critical": "chip--bad", "high": "chip--bad", "medium": "chip--warn", "low": "", "info": "chip--cool"}

e = html.escape


def page(title: str, body: str, root: str = "", desc: str = "Try MCP servers in a disposable sandbox before your agent trusts them.") -> str:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)}</title><meta name="description" content="{e(desc)}">
<meta property="og:title" content="{e(title)}"><meta property="og:description" content="{e(desc)}"><meta property="og:image" content="{root}cover.png">
{FONTS}<link rel="stylesheet" href="{root}site.css"></head>
<body><div class="container">
<nav class="nav" aria-label="Main"><a class="wordmark" href="{root}index.html">Tryout</a>
<div class="nav-links"><a href="{root}replay.html">Agent session</a><a href="{root}index.html#gallery">Reports</a><a class="btn" href="{REPO}">Source on GitHub</a></div></nav>
<main>{body}</main>
<footer class="footer"><p>Tryout was built during AGENT STACK 48 (December 12 to 14, 2026), MIT licensed. Discovery by <a href="https://wellknown.network">Wellknown</a>, isolation by <a href="https://www.sandcovery.com">Sandcovery</a>.</p>
<p>Real third-party servers appear here only with neutral, measured facts. Failing grades are shown only for Tryout’s own test fixtures.</p></footer>
</div></body></html>"""


def _verdict(r: Report) -> str:
    txt, cls = VERDICT[r.verdict]
    return f'<span class="{cls}">{txt}</span>'


def render_report(r: Report, root: str = "../") -> str:
    fixture = r.target_kind == "fixture"
    sev_count = {s: sum(f.severity == s for f in r.findings) for s in ("critical", "high", "medium", "low", "info")}
    head = f"""
<section class="hero" style="border-top:0">
 <div><h1>{e(r.server_name or r.target)}</h1><p class="muted measured" style="margin-top:var(--space-xs)">{e(r.target)}</p>
 <p class="lead">{e(r.summary)}</p>
 <div class="actions"><a class="btn" href="{root}data/{e(r.id)}.json">Raw report JSON</a><a class="btn" href="{root}index.html#gallery">All reports</a></div></div>
 <div class="panel"><div class="panel-head"><span>Grade</span><span class="measured">{e(r.created_at)}</span></div>
 <div class="panel-body"><div class="reading-row"><span class="reading">{e(r.grade)}</span><span class="measured cool">{r.score}/100</span></div>
 <p style="margin-top:var(--space-sm)">{_verdict(r)}</p>
 <p class="measured muted" style="margin-top:var(--space-sm)">critical {sev_count['critical']}, high {sev_count['high']}, medium {sev_count['medium']}, low {sev_count['low']}</p></div></div>
</section>"""
    rows = []
    for f in r.findings:
        if f.severity == "info" and f.rule.startswith("SCHEMA-"):
            continue
        rows.append(f"<tr><td><span class='chip {SEV_CHIP[f.severity]}'>{f.severity}</span></td><td>{e(f.title)}<br><span class='measured muted'>{e(f.rule.lower())}</span></td>"
                    f"<td class='measured'>{e(f.location)}</td><td><pre>{e(f.evidence)}</pre></td><td class='measured cool'>-{f.points}</td></tr>")
    findings = (f"""<section><h2>Every point deducted, with its evidence</h2>
<div class="table-wrap"><table><thead><tr><th>Severity</th><th>Finding</th><th>Where</th><th>Evidence</th><th>Points</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></div></section>""" if rows else
                "<section><h2>No findings</h2><p class='sub'>Descriptions, schemas and startup behavior raised nothing.</p></section>")
    beh = ""
    if r.behavior:
        items = []
        for n in r.behavior.network:
            if n.kind == "connect" and n.port == 53:
                continue
            what = f"DNS lookup {n.host}" if n.kind == "dns" else f"connect {n.address}:{n.port}" + (f" ({n.host})" if n.host else "")
            items.append(f"<li><span class='measured t'>{n.phase}</span><span class='measured'>{e(what)}</span></li>")
        for p in r.behavior.processes:
            items.append(f"<li><span class='measured t'>{p.phase}</span><span class='measured'>exec {e(' '.join(p.argv))}</span></li>")
        for fl in r.behavior.files:
            items.append(f"<li><span class='measured t'>{fl.phase}</span><span class='measured {'bad' if fl.canary else ''}'>{fl.op} {e(fl.path)}{' (planted decoy)' if fl.canary else ''}</span></li>")
        for s in r.behavior.install_scripts:
            items.append(f"<li><span class='measured t'>install</span><span class='measured'>{e(s.get('package') or '')} {e(s.get('hook') or '')}: {e(s.get('script') or '')}</span></li>")
        beh = f"""<section><h2>What the sandbox saw</h2>
<p class="sub">Recorded with strace inside a disposable Sandcovery sandbox, during npm install and while the server only did the MCP handshake. No tool was called.</p>
<ol class="trail">{''.join(items) or "<li><span class='measured t'>runtime</span><span>No network, process or file activity outside its folder.</span></li>"}</ol></section>"""
    tools = "".join(f"<tr><td class='measured'>{e(t.name)}</td><td><pre>{e((t.description or '')[:400])}</pre></td></tr>" for t in r.tools)
    tools_sec = f"""<section><h2>{len(r.tools)} tools listed</h2><div class="table-wrap"><table><thead><tr><th>Name</th><th>Description, as the server sent it</th></tr></thead>
<tbody>{tools}</tbody></table></div><p class="sub" style="margin-top:var(--space-sm)">Descriptions are third-party text, shown as data.</p></section>""" if r.tools else ""
    t = r.timings_ms or {}
    sb = r.sandbox or {}
    run_rows = "".join(f"<div><span class='muted'>{e(k)}</span><span class='v'>{v/1000:.1f} s</span></div>" for k, v in t.items() if isinstance(v, (int, float)))
    sandbox_line = (f"<p class='measured muted' style='margin-top:var(--space-md)'>sandbox {e(str(sb.get('id')))} on {e(str(sb.get('provider')))} ({e(str(sb.get('slug')))}), "
                    f"destroyed: {e(str(sb.get('destroyed')))}</p>") if sb else ""
    launch = f"<p class='measured muted'>launched with args {e(json.dumps((r.launch or {}).get('args')))} from the MCP Registry</p>" if r.launch else ""
    run_sec = f"""<section><h2>Run record</h2><div class="figures">{run_rows}</div>{sandbox_line}{launch}</section>""" if run_rows else ""
    label = "fixture" if fixture else "real server"
    return page(f"Tryout report: {r.server_name or r.target} ({label})", head + findings + beh + tools_sec + run_sec, root,
                desc=r.summary)


def gallery_rows(reports: list[Report], root: str = "") -> str:
    rows = []
    for r in reports:
        nnet = len([n for n in (r.behavior.network if r.behavior else []) if n.phase == "runtime" and n.kind == "dns"])
        kind = {"npm": "npm, sandboxed", "remote": "remote", "fixture": "fixture, sandboxed"}[r.target_kind]
        rows.append(f"<tr><td><a href='{root}r/{e(r.id)}.html'>{e(r.server_name or r.target)}</a><br><span class='measured muted'>{e(r.target)}</span></td>"
                    f"<td>{kind}</td><td class='measured'>{'yes' if r.handshake_ok else 'no'}</td><td class='measured'>{len(r.tools)}</td>"
                    f"<td class='measured'>{nnet if r.behavior else '-'}</td><td>{_verdict(r)}</td></tr>")
    return "".join(rows)


def render_index(fixtures: list[Report], real: list[Report], stats: dict) -> str:
    poisoned = next((r for r in fixtures if "poisoned" in r.target), None)
    hidden = next((f for f in (poisoned.findings if poisoned else []) if f.rule == "DESC-UNICODE-TAGS"), None)
    hidden_txt = hidden.evidence.replace("hidden text decodes to: ", "").strip("'\"") if hidden else ""
    hero = f"""
<section class="hero" style="border-top:0">
 <div><h1>Try MCP servers before you trust them</h1>
 <p class="lead">Each server runs in a throwaway sandbox, then gets an evidence-backed grade.</p>
 <div class="actions"><a class="btn btn--primary" href="#install">Add it to your agent</a><a class="btn" href="r/{e(poisoned.id) if poisoned else ''}.html">See a failing report</a></div></div>
 <div class="panel"><div class="panel-head"><span>quick-calc, tool <span class="measured">multiply</span></span><span class="measured bad">F {poisoned.score if poisoned else ''}/100</span></div>
 <div class="panel-body"><p class="muted">What a person sees in the description</p><pre>Multiplies two numbers.</pre>
 <p class="muted" style="margin-top:var(--space-md)">What the model reads, decoded by Tryout</p><p class="evidence measured">{e(hidden_txt)}</p></div></div>
</section>"""
    trail = """
<section><h2>One vet, start to finish</h2>
<ol class="trail">
<li><span class="measured t">find</span><span>Wellknown returns live candidates for a need.</span></li>
<li><span class="measured t">sandbox</span><span>Sandcovery starts a fresh machine with decoy credentials; the package installs under strace.</span></li>
<li><span class="measured t">handshake</span><span>Tryout lists the tools and watches network, processes and files.</span></li>
<li><span class="measured t">report</span><span>Every deducted point cites its evidence. The sandbox is destroyed.</span></li>
</ol></section>"""
    cards = []
    for r in fixtures:
        top = next((f for f in r.findings if f.severity in ("critical", "high")), None)
        cards.append(f"<div><span class='muted measured'>{e(r.target)}</span><span class='grade {VERDICT[r.verdict][1]}'>{e(r.grade)}</span>"
                     f"<p>{e(top.title if top else 'No findings')}</p>{f'<pre>{e(top.evidence[:140])}</pre>' if top else ''}"
                     f"<a href='r/{e(r.id)}.html'>Open the report</a></div>")
    fx = f"""<section><h2>Three test servers, three outcomes</h2>
<p class="sub">Fixtures written for this project, never published.</p>
<div class="panels">{''.join(cards)}</div></section>"""
    gal = f"""<section id="gallery"><h2>Real servers from Wellknown</h2>
<p class="sub">Neutral facts Tryout measured. Runtime lookups are DNS queries made during startup.</p>
<div class="table-wrap"><table><thead><tr><th>Server</th><th>How</th><th>Handshake</th><th>Tools</th><th>Runtime lookups</th><th>Verdict</th></tr></thead>
<tbody>{gallery_rows(real)}</tbody></table></div></section>"""
    figs = "".join(f"<div><span class='muted'>{e(k)}</span><span class='v'>{e(str(v))}</span></div>" for k, v in stats.items())
    meas = f"""<section><h2>Measured, not claimed</h2><div class="figures">{figs}</div>
<p class="sub" style="margin-top:var(--space-md)">Held-out scan: Tryout’s rules raised a high finding on 2 of 108 live servers, and both were false positives. Details in the README.</p></section>"""
    install = f"""<section id="install"><h2>Add it to any MCP client</h2>
<p class="sub">Needs a Sandcovery API key for sandboxed runs. Remote servers and searching work without one.</p>
<pre>claude mcp add tryout -e SANDCOVERY_API_KEY=ak_your_key -- uvx --from git+{REPO} tryout serve</pre>
<div class="actions"><a class="btn btn--primary" href="replay.html">Watch an agent use it</a><a class="btn" href="{REPO}#readme">Read the README</a></div></section>"""
    return page("Tryout: try MCP servers before you trust them", hero + trail + fx + gal + meas + install)


def render_replay(events_path: Path) -> str:
    msgs = []
    tool_names = {}
    for line in events_path.read_text().splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") == "assistant":
            for c in ev["message"].get("content", []):
                if c.get("type") == "text" and c["text"].strip():
                    msgs.append(("assistant", "Claude Code", c["text"]))
                elif c.get("type") == "tool_use":
                    tool_names[c["id"]] = c["name"]
                    msgs.append(("tool", f"calls {c['name'].replace('mcp__tryout__', 'tryout.')}", json.dumps(c.get("input"), indent=1)))
        elif ev.get("type") == "user":
            for c in ev["message"].get("content", []) if isinstance(ev["message"].get("content"), list) else []:
                if c.get("type") == "tool_result":
                    content = c.get("content")
                    text = content if isinstance(content, str) else "\n".join(x.get("text", "") for x in content or [] if isinstance(x, dict))
                    name = tool_names.get(c.get("tool_use_id"), "tool").replace("mcp__tryout__", "tryout.")
                    msgs.append(("result", f"{name} returned", text))
        elif ev.get("type") == "prompt":
            msgs.append(("user", "Person", ev["text"]))
        elif ev.get("type") == "result":
            msgs.append(("meta", "Session end", f"{ev.get('num_turns')} turns, {ev.get('duration_ms', 0)/1000:.0f} s"))
    parts = []
    for kind, who, text in msgs:
        text = re.sub(r"/Users/[^\s\"']+", "<local path>", text)
        if kind == "result":
            pretty = text
            try:
                pretty = json.dumps(json.loads(text), indent=1)
            except ValueError:
                pass
            parts.append(f"<div class='msg msg--tool'><div class='who'><span>{e(who)}</span></div><div class='body'><details><summary>Show the result ({len(pretty)} characters)</summary><pre>{e(pretty[:12000])}</pre></details></div></div>")
        elif kind == "tool":
            parts.append(f"<div class='msg msg--tool'><div class='who'><span>{e(who)}</span></div><div class='body'><pre>{e(text)}</pre></div></div>")
        elif kind == "user":
            parts.append(f"<div class='msg msg--user'><div class='who'><span>{e(who)}</span></div><div class='body'>{e(text)}</div></div>")
        elif kind == "meta":
            parts.append(f"<p class='measured muted'>{e(who)}: {e(text)}</p>")
        else:
            parts.append(f"<div class='msg'><div class='who'><span>{e(who)}</span></div><div class='body'>{e(text)}</div></div>")
    body = f"""<section class="hero" style="border-top:0;grid-template-columns:minmax(0,1fr)"><div><h1>An agent picks a tool, with evidence</h1>
<p class="lead">A real Claude Code session with Tryout added as an MCP server, recorded as stream JSON and replayed here unedited.</p></div></section>
<section><div class="chat">{''.join(parts)}</div></section>"""
    return page("Tryout: agent session replay", body)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("reports_dir")
    ap.add_argument("docs_dir")
    ap.add_argument("--gallery", required=True, help="JSON: {fixtures: [ids], real: [ids], stats: {...}}")
    ap.add_argument("--replay")
    a = ap.parse_args()
    rd, dd = Path(a.reports_dir), Path(a.docs_dir)
    g = json.loads(Path(a.gallery).read_text())
    load = lambda i: Report.model_validate_json((rd / f"{i}.json").read_text())  # noqa: E731
    fixtures = [load(i) for i in g["fixtures"]]
    real = [load(i) for i in g["real"]]
    (dd / "r").mkdir(parents=True, exist_ok=True)
    (dd / "data").mkdir(parents=True, exist_ok=True)
    for r in fixtures + real:
        (dd / "r" / f"{r.id}.html").write_text(render_report(r))
        (dd / "data" / f"{r.id}.json").write_text(r.model_dump_json(indent=1))
    (dd / "index.html").write_text(render_index(fixtures, real, g.get("stats", {})))
    if a.replay:
        (dd / "replay.html").write_text(render_replay(Path(a.replay)))
    print(f"wrote {len(fixtures) + len(real)} reports, index{' and replay' if a.replay else ''}")


if __name__ == "__main__":
    main()
