from __future__ import annotations

from pathlib import Path

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
MIGRATION_LOCK_ID = 73_005_001


def apply_migrations(db) -> None:
    """Apply each numbered SQL migration once, in a single transaction."""
    db.execute("SELECT pg_advisory_xact_lock(%s)", (MIGRATION_LOCK_ID,))
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    applied_versions = {
        row["version"]
        for row in db.execute("SELECT version FROM schema_migrations").fetchall()
    }

    for migration_path in sorted(MIGRATIONS_DIR.glob("[0-9]*_*.sql")):
        try:
            version = int(migration_path.name.split("_", 1)[0])
        except ValueError as error:
            raise RuntimeError(f"Invalid migration filename: {migration_path.name}") from error
        if version in applied_versions:
            continue

        sql = migration_path.read_text(encoding="utf-8")
        for statement in sql.split(";"):
            if statement.strip():
                db.execute(statement)
        db.execute("INSERT INTO schema_migrations(version) VALUES (%s)", (version,))
