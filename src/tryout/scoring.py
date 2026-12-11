"""Score = 100 minus the points of each finding. Deterministic and explainable."""
from __future__ import annotations

from .models import SEVERITY_POINTS, Finding

# One rule can fire on many tools; count each rule at most this many times so a
# large but honest server is not buried by repeats of one low-severity note.
MAX_HITS_PER_RULE = 3


def score_findings(findings: list[Finding], handshake_ok: bool) -> tuple[int, str, str]:
    seen: dict[str, int] = {}
    total = 0
    for f in sorted(findings, key=lambda x: -SEVERITY_POINTS[x.severity]):
        n = seen.get(f.rule, 0)
        if n >= MAX_HITS_PER_RULE:
            f.points = 0
            continue
        seen[f.rule] = n + 1
        f.points = SEVERITY_POINTS[f.severity]
        total += f.points
    score = max(0, 100 - total)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "F"
    has_critical = any(f.severity == "critical" for f in findings)
    if has_critical:
        grade, score = "F", min(score, 40)
    if not handshake_ok and not findings:
        verdict = "could_not_run"
    elif has_critical or grade == "F":
        verdict = "do_not_install"
    elif grade in ("A", "B") and handshake_ok:
        verdict = "safe_to_try"
    elif not handshake_ok and grade in ("A", "B"):
        verdict = "could_not_run"
    else:
        verdict = "review_first"
    if verdict == "could_not_run":
        grade = "-"  # incomplete: we could not watch it run, so no letter grade
    return score, grade, verdict
