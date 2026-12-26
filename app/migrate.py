"""Bring the database to the latest schema.

    python -m app.migrate
"""
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import text

LOCK_ID = 727001  # app and ui start together; only one may migrate at a time


def upgrade(engine) -> None:
    config = Config()
    config.set_main_option("script_location", str(Path(__file__).parent / "migrations"))
    with engine.begin() as connection:
        if connection.dialect.name == "postgresql":
            connection.execute(text(f"SELECT pg_advisory_xact_lock({LOCK_ID})"))
        config.attributes["connection"] = connection
        command.upgrade(config, "head")


if __name__ == "__main__":
    from app.bloodhound.client import load_env
    from app.findings.store import open_database

    load_env()
    open_database()  # migrates on open
    print("Database is up to date.")
