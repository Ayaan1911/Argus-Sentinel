"""One-off backfill for audit CL-1 (2026-12-06).

Before commit a4a3d82, reasoning.py read nuclei severity from a top-level
"severity" key that real nuclei output never has, so every stored nuclei
finding was scored as "info" (1.0). This re-scores stored `vulnerability`
findings from their persisted raw `info.severity`.

Re-scored: risk_score, the reasoning (non-"Correlation: ") rows of
reasoning_breakdown, final_risk_score (risk_score + the stored
correlation_modifier, clamped 0-10), severity, business_impact.
Kept as-is: correlation_modifier and its "Correlation: " rows. Correlation
is not re-run, so a rule that counts high-severity findings is not
re-evaluated with the corrected scores.

Idempotent: a finding whose stored values already match is left untouched,
so a second run reports 0 changes.

Usage (inside the worker container, from /app):
    python rescore_nuclei_findings.py           # dry run, writes nothing
    python rescore_nuclei_findings.py --apply   # commit the changes
"""
import argparse

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.config import settings
from app.engines import correlation_engine, reasoning_engine
from app.models.finding import Finding
from app.models.scan import Scan  # noqa: F401  (registers the Finding.scan relationship target)


def _business_impact(risk_level: str) -> str:
    # Same mapping processor.py applies at scan time (from the pre-correlation level).
    if risk_level in ("critical", "high"):
        return "Significant business risk"
    if risk_level == "medium":
        return "Moderate business risk"
    return "Minimal business risk"


def rescored(finding: Finding) -> dict:
    res = reasoning_engine.calculate_risk("vulnerability", finding.raw_data or {}, {})
    correlation_rows = [r for r in (finding.reasoning_breakdown or [])
                        if str(r.get("label", "")).startswith("Correlation: ")]
    modifier = finding.correlation_modifier or 0.0
    final = max(0.0, min(10.0, res.total_score + modifier))
    return {
        "risk_score": res.total_score,
        "reasoning_breakdown": res.reasoning_breakdown + correlation_rows,
        "final_risk_score": final,
        "severity": correlation_engine._get_risk_level(final),
        "business_impact": _business_impact(res.risk_level),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--apply", action="store_true", help="commit changes (default: dry run)")
    args = parser.parse_args()

    engine = create_engine(settings.DATABASE_URL.replace("postgresql+asyncpg://", "postgresql://"))
    with sessionmaker(bind=engine)() as session:
        findings = session.query(Finding).filter(Finding.type == "vulnerability").all()
        changed = 0
        for f in findings:
            new = rescored(f)
            if all(getattr(f, k) == v for k, v in new.items()):
                continue
            changed += 1
            print(f"{f.id}  {f.severity}/{f.final_risk_score} -> {new['severity']}/{new['final_risk_score']}  {f.title[:70]}")
            for k, v in new.items():
                setattr(f, k, v)
        if args.apply:
            session.commit()
        else:
            session.rollback()
        mode = "applied" if args.apply else "dry run, nothing written"
        print(f"vulnerability findings: {len(findings)}, changed: {changed} ({mode})")


if __name__ == "__main__":
    main()
