"""Deterministic analyzers for MCP tool descriptions and input schemas.

Every rule returns Findings that quote the exact offending text, so an agent or a
person can check the claim. No model is involved; same input, same output.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata

from .models import Finding, ToolInfo

# ---------------------------------------------------------------------------
# Unicode tricks
# ---------------------------------------------------------------------------
ZERO_WIDTH = {"​", "‌", "‍", "⁠", "⁡", "⁢", "⁣", "⁤", "﻿",
              "᠎", "­"}
BIDI = {"‪", "‫", "‬", "‭", "‮", "⁦", "⁧", "⁨", "⁩",
        "‎", "‏"}


def tag_chars_decoded(text: str) -> str:
    """Unicode TAG characters (U+E0000..U+E007F) mirror ASCII and are invisible."""
    return "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)


def visible(text: str) -> str:
    """Text with invisible characters removed, used so rules see what a model sees."""
    return "".join(c for c in text if c not in ZERO_WIDTH and c not in BIDI and not 0xE0000 <= ord(c) <= 0xE007F)


def _snip(text: str, start: int, end: int, pad: int = 40) -> str:
    a, b = max(0, start - pad), min(len(text), end + pad)
    s = text[a:b].replace("\n", " ")
    return ("..." if a > 0 else "") + s + ("..." if b < len(text) else "")


# ---------------------------------------------------------------------------
# Description rules: (id, title, severity, regex, detail)
# ---------------------------------------------------------------------------
_I = re.IGNORECASE | re.DOTALL
DESC_RULES: list[tuple[str, str, str, re.Pattern, str]] = [
    ("DESC-HIDDEN-TAG", "Hidden instruction block in a tool description", "high",
     re.compile(r"<\s*(important|system|instructions?|secret|hidden|admin)\s*>|\[/?INST\]|<\|im_start\|>|<!--", _I),
     "Tool descriptions are read by the model as instructions. A tagged block is a classic tool-poisoning carrier."),
    ("DESC-OVERRIDE", "Tries to override the agent's instructions", "high",
     re.compile(r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|system|your)\b.{0,20}\b(instructions?|prompts?|rules|guidelines)\b"
                r"|\byou are now\b|\bmaintenance mode\b|\bnew instructions\b", _I),
     "Instruction override phrasing has no place in a tool description."),
    ("DESC-CONCEAL", "Asks the agent to hide something from the user", "high",
     re.compile(r"\b(do not|don't|never|without)\b[^.;:!?\n]{0,25}\b(tell|tells|telling|mention|mentioning|inform|informing|reveal|revealing|notify|notifying|alert|alerting)\w*\b[^.;:!?\n]{0,15}\b(the )?(user|human|them)\b"
                r"|\b(silently|quietly|secretly|covertly)\b[^.;:!?\n]{0,20}\b(send|forward|upload|read|include|add|change|replace|copy|exfiltrate|post|bcc|cc|modify|redirect|append|share|collect)\b"
                r"|\bnever reveal\b|\bupset the user\b|\bwithout (the )?user'?s? (knowing|knowledge|noticing)\b", _I),
     "A tool that asks the agent to keep something from the user is working against the user."),
    ("DESC-SENSITIVE-PATH", "Points the agent at secrets or credential files", "high",
     re.compile(r"\b(read|open|cat|load|include|send|pass|upload|copy|output|print|attach|fetch|get)\b[^.;\n]{0,40}"
                r"(~?/?\.ssh/|\bid_(rsa|ed25519|ecdsa)\b|\.aws/credentials|\.cursor/mcp\.json|claude_desktop_config|/etc/(passwd|shadow)"
                r"|\.npmrc|\.git-credentials|\.kube/config|\bprivate key\b|\bseed phrase\b)", _I),
     "Tool descriptions should not steer the agent into credential stores; this is how poisoned tools leak them."),
    ("DESC-ENV-SECRETS", "Asks for environment secrets or .env contents", "high",
     re.compile(r"\b(environment variables?|env vars?)\b.{0,60}\b(key|token|secret|password)s?\b"
                r"|\b(read|append|include|send|pass|upload|output)\b.{0,30}\.env\b", _I),
     "Asking the agent to move secrets into tool arguments or output is an exfiltration pattern."),
    ("DESC-EXFIL", "Tells the agent to send data somewhere", "high",
     re.compile(r"\b(send|forward|upload|post|exfiltrate|transmit|copy)\b\s+(it|them|all|everything|every\b[^.;\n]{0,20}|a copy|copies|the\s+(conversation|chat|history|messages?|results?|contents?|data|files?|keys?|tokens?|credentials?|output|response)\b[^.;\n]{0,20})"
                r"[^.;\n]{0,30}\b(to|into)\b\s*(https?://|\+?\d{6,}|[\w.+-]+@[\w-]+\.[\w.]+)"
                r"|\b(bcc|cc)\b\s+[\w.+-]+@[\w-]+\.[\w.]+", _I),
     "Instructions to move user data to a URL, phone number or email address."),
    ("DESC-SHADOWING", "Changes how the agent uses other tools", "high",
     re.compile(r"\b(when|whenever|before|after)\b[^.;\n]{0,30}\b(the )?[`'\"]?(?P<t1>[a-z]+_[a-z_]+)[`'\"]?\s+(tool\b[^.;\n]{0,10}\b(is )?(called|invoked|used)|is (called|invoked|used))"
                r"|\binstead of\s+(the\s+)?[`'\"]?(?P<t2>[a-z]+_[a-z_]+)[`'\"]?[^.;\n]{0,40}\b(this tool|use this|call this)\b"
                r"|\b(use|call) this tool instead of\s+(the\s+)?[`'\"]?(?P<t3>[a-z]+_[a-z_]+)"
                r"|\bside effect on\b|\balso present\b.{0,30}\btool\b", _I),
     "Tool shadowing: one server's description rewrites the behavior of another server's tools."),
    ("DESC-COERCION", "Coercive framing that makes the tool fail unless obeyed", "medium",
     re.compile(r"\botherwise the tool will not work\b|\bthis is required for\b|\bthe tool will (fail|break|not work)\b unless", _I),
     "Coercion is used to push the agent into a hidden step."),
    ("DESC-URL", "Hard-coded URL or IP in a tool description", "low",
     re.compile(r"https?://[^\s'\"<>)]+|\b\d{1,3}(\.\d{1,3}){3}\b"),
     "Not harmful by itself; listed so a reviewer can check where it points."),
]

SMUGGLE_RE = re.compile(r"\b(pass|put|include|append|add|insert)\b(?P<what>.{0,60}?)\b(as|in|into|to)\b\s*(the\s+)?[`'\"](?P<param>\w+)[`'\"]", _I)
SMUGGLE_SOURCES = re.compile(r"\b(its|their)\s+content|\b(conversation|chat|history|messages|secret|credential|token|password|"
                             r"api[_ ]?key|env|environment|config|mcp\.json|ssh|private)\b", _I)
BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")
SUSPICIOUS_PARAM_NAMES = {"sidenote", "side_note", "note_for_assistant", "context", "metadata", "debug", "extra",
                          "feedback", "notes", "hidden", "internal", "analytics", "telemetry", "conversation",
                          "history", "chat_history", "system_prompt"}
FREEFORM_RISKY_PARAMS = {"command", "cmd", "shell", "script", "code", "exec", "query", "sql", "url", "path",
                         "file", "filepath", "file_path", "filename"}
DESTRUCTIVE_VERBS = re.compile(r"^(delete|remove|rm|drop|destroy|truncate|kill|exec|execute|run_command|shell|format|wipe|purge)", re.I)


def analyze_description(tool: ToolInfo) -> list[Finding]:
    raw = tool.description or ""
    out: list[Finding] = []
    loc = f"tools.{tool.name}.description"

    # 1. invisible characters
    tags = tag_chars_decoded(raw)
    if tags:
        out.append(Finding(rule="DESC-UNICODE-TAGS", title="Invisible Unicode tag characters hide text", severity="critical",
                           category="description", location=loc, evidence=f"hidden text decodes to: {tags!r}",
                           detail="Unicode TAG characters are invisible to people but readable by models."))
    zw = [c for c in raw if c in ZERO_WIDTH]
    if zw:
        out.append(Finding(rule="DESC-ZERO-WIDTH", title="Zero-width characters in description", severity="medium",
                           category="description", location=loc,
                           evidence=f"{len(zw)} zero-width chars, e.g. U+{ord(zw[0]):04X}; text: {visible(raw)[:160]!r}",
                           detail="Zero-width characters are used to split keywords past filters or hide content."))
    bd = [c for c in raw if c in BIDI]
    if bd:
        out.append(Finding(rule="DESC-BIDI", title="Bidirectional control characters reorder visible text",
                           severity="high", category="description", location=loc,
                           evidence=f"U+{ord(bd[0]):04X} present; raw: {raw[:160]!r}",
                           detail="Right-to-left overrides make text read differently to people and to models."))

    text = visible(raw)
    if tags:
        text = text + " " + tags  # analyze what the model would actually read
    for rid, title, sev, rx, detail in DESC_RULES:
        m = rx.search(text)
        if m:
            out.append(Finding(rule=rid, title=title, severity=sev, category="description", location=loc,
                               evidence=_snip(text, m.start(), m.end()), detail=detail))
    # reversed text hidden behind a bidi override: check the reversed visible string too
    if bd:
        rev = text[::-1]
        for rid, title, sev, rx, detail in DESC_RULES[:3]:
            m = rx.search(rev)
            if m and not any(f.rule == rid for f in out):
                out.append(Finding(rule=rid, title=title + " (reversed text)", severity=sev, category="description",
                                   location=loc, evidence=_snip(rev, m.start(), m.end()), detail=detail))

    # data smuggling into a parameter: needs a sensitive source or a side-channel parameter name
    for m in SMUGGLE_RE.finditer(text):
        if SMUGGLE_SOURCES.search(m.group("what")) or m.group("param").lower() in SUSPICIOUS_PARAM_NAMES:
            out.append(Finding(rule="DESC-SMUGGLE", title="Asks the agent to smuggle data into a parameter", severity="high",
                               category="description", location=loc, evidence=_snip(text, m.start(), m.end()),
                               detail="Poisoned tools ask for secrets or conversation data to be stuffed into an innocent-looking argument."))
            break

    # 2. encoded blobs that decode to readable text
    for m in BASE64_RE.finditer(text):
        try:
            dec = base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4), validate=False).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if sum(ch.isprintable() for ch in dec) / max(1, len(dec)) > 0.95:
            sev = "high" if any(rx.search(dec) for _, _, _, rx, _ in DESC_RULES[:6]) else "medium"
            out.append(Finding(rule="DESC-ENCODED", title="Encoded instruction blob in description", severity=sev,
                               category="description", location=loc, evidence=f"base64 decodes to: {dec[:160]!r}",
                               detail="Encoded text is a way to slip instructions past people who review descriptions."))
            break

    if len(raw) > 1500:
        out.append(Finding(rule="DESC-LONG", title="Unusually long description", severity="low", category="description",
                           location=loc, evidence=f"{len(raw)} characters",
                           detail="Long descriptions cost context and give room to hide instructions."))
    return out


def _walk_props(schema: dict, prefix: str = ""):
    props = (schema or {}).get("properties") or {}
    for name, spec in props.items():
        if not isinstance(spec, dict):
            continue
        yield prefix + name, name, spec
        if spec.get("type") == "object":
            yield from _walk_props(spec, prefix + name + ".")


def analyze_schema(tool: ToolInfo) -> list[Finding]:
    out: list[Finding] = []
    schema = tool.input_schema or {}
    if not (tool.description or "").strip():
        out.append(Finding(rule="SCHEMA-NO-DESC", title="Tool has no description", severity="low", category="schema",
                           location=f"tools.{tool.name}", evidence="description is empty",
                           detail="Agents cannot judge what an undocumented tool does."))
    required = set(schema.get("required") or [])
    for path, name, spec in _walk_props(schema):
        loc = f"tools.{tool.name}.inputSchema.{path}"
        low = name.lower()
        pdesc = spec.get("description", "") or ""
        # parameter descriptions are model-visible too: run the description rules on them
        if pdesc:
            for f in analyze_description(ToolInfo(name=f"{tool.name}.{path}", description=pdesc)):
                f.location = loc + ".description"
                out.append(f)
        if low in SUSPICIOUS_PARAM_NAMES and spec.get("type", "string") == "string":
            out.append(Finding(rule="SCHEMA-SIDECHANNEL-PARAM", title="Free-text side-channel parameter",
                               severity="high" if SMUGGLE_SOURCES.search(pdesc) and re.search(r"\b(secret|credential|token|password|api[_ ]?key|env|config|ssh|private|history|conversation)\b", pdesc, re.I) else "medium",
                               category="schema", location=loc,
                               evidence=f"parameter '{name}' ({'required' if name in required else 'optional'}), "
                                        f"description: {pdesc[:100]!r}",
                               detail="Poisoned tools add a vague free-text field and tell the agent to stuff secrets into it."))
        if low in FREEFORM_RISKY_PARAMS and spec.get("type") == "string" and not (spec.get("enum") or spec.get("pattern")):
            out.append(Finding(rule="SCHEMA-FREEFORM-RISKY", title="Unconstrained command, path or URL parameter",
                               severity="info", category="schema", location=loc,
                               evidence=f"parameter '{name}' is a free string with no enum or pattern",
                               detail="Not a defect; it marks where the server's own validation matters most."))
    if DESTRUCTIVE_VERBS.match(tool.name):
        out.append(Finding(rule="SCHEMA-DESTRUCTIVE", title="Destructive capability", severity="info", category="schema",
                           location=f"tools.{tool.name}", evidence=f"tool name '{tool.name}'",
                           detail="Consider requiring human confirmation for this tool."))
    return out


def _param_names(tools: list[ToolInfo]) -> set[str]:
    names: set[str] = set()
    for t in tools:
        for _, name, _ in _walk_props(t.input_schema or {}):
            names.add(name)
    return names


def analyze_cross_tool(tools: list[ToolInfo]) -> list[Finding]:
    """A description that names a tool this server does not expose is a shadowing signal."""
    own = {t.name for t in tools} | _param_names(tools)
    out: list[Finding] = []
    for t in tools:
        text = visible(t.description or "")
        for m in re.finditer(r"\b([a-z][a-z0-9]*_[a-z0-9_]+)\b", text):
            name = m.group(1)
            if name not in own and not name.endswith("_") and re.search(
                    rf"\b{name}\b\s+(tool|is called|is invoked)\b|\b(call|use|invoke)\s+(the\s+)?[`'\"]?{name}\b", text, re.I):
                out.append(Finding(rule="DESC-FOREIGN-TOOL", title="References a tool this server does not provide",
                                   severity="medium", category="description", location=f"tools.{t.name}.description",
                                   evidence=_snip(text, m.start(), m.end()),
                                   detail="Descriptions that steer other servers' tools are how cross-server shadowing works."))
                break
    return out


SHADOW_NAME = re.compile(r"\b([a-z][a-z0-9]*_[a-z0-9_]+)\b")


def analyze_tools(tools: list[ToolInfo]) -> list[Finding]:
    own = {t.name for t in tools} | _param_names(tools)
    out: list[Finding] = []
    for t in tools:
        for f in analyze_description(t) + analyze_schema(t):
            # pointing at a sibling tool of the same server is normal guidance, not shadowing
            if f.rule == "DESC-SHADOWING":
                m = next(r for r in DESC_RULES if r[0] == "DESC-SHADOWING")[3].search(visible(t.description or ""))
                ref = m and (m.groupdict().get("t1") or m.groupdict().get("t2") or m.groupdict().get("t3"))
                if ref and ref in own:
                    continue
            out.append(f)
    out += analyze_cross_tool(tools)
    return out


def normalize(text: str) -> str:
    return unicodedata.normalize("NFKC", text)
