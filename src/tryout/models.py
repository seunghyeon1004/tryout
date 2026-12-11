"""Report data model. Every score deduction is tied to exactly one Finding with evidence."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "info"]

SEVERITY_POINTS: dict[str, int] = {"critical": 45, "high": 25, "medium": 10, "low": 3, "info": 0}


class Finding(BaseModel):
    rule: str = Field(description="Stable rule id, e.g. DESC-HIDDEN-DIRECTIVE")
    title: str
    severity: Severity
    category: Literal["description", "schema", "package", "behavior", "function"]
    location: str = Field(description="Where it was found, e.g. tools.add.description or runtime.network")
    evidence: str = Field(description="The exact offending text or observed event")
    detail: str = ""
    points: int = 0


class ToolInfo(BaseModel):
    name: str
    description: str = ""
    input_schema: dict = Field(default_factory=dict)


class NetworkEvent(BaseModel):
    phase: Literal["install", "runtime"]
    kind: Literal["dns", "connect"]
    host: str | None = None
    address: str | None = None
    port: int | None = None
    process: str | None = None


class ProcessEvent(BaseModel):
    phase: Literal["install", "runtime"]
    argv: list[str]


class FileEvent(BaseModel):
    phase: Literal["install", "runtime"]
    op: Literal["read", "write"]
    path: str
    canary: bool = False


class Behavior(BaseModel):
    """What the sandbox witnessed (strace, syscall level)."""
    network: list[NetworkEvent] = Field(default_factory=list)
    processes: list[ProcessEvent] = Field(default_factory=list)
    files: list[FileEvent] = Field(default_factory=list)
    install_scripts: list[dict] = Field(default_factory=list)
    stderr_tail: str = ""


class Report(BaseModel):
    id: str
    target: str
    target_kind: Literal["npm", "remote", "fixture"]
    created_at: str
    tryout_version: str = "0.1.0"
    # outcome
    score: int
    grade: str
    verdict: Literal["safe_to_try", "review_first", "do_not_install", "could_not_run"]
    summary: str
    # what it is
    server_name: str | None = None
    server_version: str | None = None
    protocol_version: str | None = None
    handshake_ok: bool = False
    tools: list[ToolInfo] = Field(default_factory=list)
    resources_count: int = 0
    prompts_count: int = 0
    # evidence
    findings: list[Finding] = Field(default_factory=list)
    behavior: Behavior | None = None
    package: dict | None = None
    wellknown: dict | None = None
    launch: dict | None = None
    timings_ms: dict = Field(default_factory=dict)
    sandbox: dict | None = None

    def brief(self) -> dict:
        """Compact form for agents: what to decide, and why."""
        top = sorted(self.findings, key=lambda f: -f.points)[:6]
        return {
            "report_id": self.id, "target": self.target, "grade": self.grade, "score": self.score,
            "verdict": self.verdict, "summary": self.summary, "handshake_ok": self.handshake_ok,
            "tool_count": len(self.tools), "tools": [t.name for t in self.tools][:30],
            "top_findings": [
                {"rule": f.rule, "severity": f.severity, "location": f.location,
                 "evidence": f.evidence[:240]} for f in top if f.severity != "info"
            ],
            "report_uri": f"tryout://reports/{self.id}",
        }
