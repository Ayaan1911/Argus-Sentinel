"""Strip content taken from targets out of findings already stored (audit DH-1,
2026-12-06).

Scans saved before this fix kept Nuclei's full output (request, response,
extracted results, curl command) and nmap's script output in raw_data, and
the API returned it. This rewrites every finding's raw_data to what
app.scanners.processor.stored_raw_data keeps today, the same function new
scans go through.

Idempotent: a finding already stripped is left untouched, so a second run
reports 0 changes.

An UPDATE in Postgres leaves the old row version in the table file until it is
vacuumed, so the stripped content is still on disk after --apply. --vacuum (with
--apply) runs VACUUM FULL on the findings table, which rewrites it without the old
versions. That takes an exclusive lock on the table while it runs (scans and
reads of findings wait), and it is housekeeping, not forensic erasure: copies in
Postgres's write-ahead log (old segments are recycled on their own as new ones are
written), in backups or snapshots and on the storage layer are not touched.

Usage (inside the api or worker container, from /app):
    PYTHONPATH=/app python /scripts/strip_scanner_content.py                    # dry run
    PYTHONPATH=/app python /scripts/strip_scanner_content.py --apply            # commit
    PYTHONPATH=/app python /scripts/strip_scanner_content.py --apply --vacuum   # commit, then VACUUM FULL
"""
import argparse

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.config import settings
from app.models.finding import Finding
from app.models.scan import Scan  # noqa: F401  (registers the Finding.scan relationship target)
from app.scanners.processor import stored_raw_data


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--apply", action="store_true", help="commit changes (default: dry run)")
    parser.add_argument("--vacuum", action="store_true",
                        help="after --apply, VACUUM FULL the findings table so the old row versions are gone from the table file")
    args = parser.parse_args()
    if args.vacuum and not args.apply:
        parser.error("--vacuum needs --apply (a dry run changes nothing to vacuum)")

    engine = create_engine(settings.DATABASE_URL.replace("postgresql+asyncpg://", "postgresql://"))
    with sessionmaker(bind=engine)() as session:
        findings = session.query(Finding).filter(Finding.raw_data.isnot(None)).all()
        changed = 0
        for f in findings:
            if not isinstance(f.raw_data, dict):
                continue
            stripped = stored_raw_data(f.type, f.raw_data)
            if stripped == f.raw_data:
                continue
            changed += 1
            # A new dict, so SQLAlchemy sees the JSONB column change.
            f.raw_data = stripped
        if args.apply:
            session.commit()
        else:
            session.rollback()
        mode = "applied" if args.apply else "dry run, nothing written"
        print(f"findings: {len(findings)}, stripped: {changed} ({mode})")
    if args.vacuum:
        vacuum_findings(engine)


def vacuum_findings(engine) -> None:
    """VACUUM cannot run inside a transaction, so it gets its own autocommit connection."""
    table = engine.dialect.identifier_preparer.format_table(Finding.__table__)
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        conn.exec_driver_sql(f"VACUUM FULL {table}")
    print(f"vacuumed: {table} rewritten (VACUUM FULL)")


if __name__ == "__main__":
    main()
