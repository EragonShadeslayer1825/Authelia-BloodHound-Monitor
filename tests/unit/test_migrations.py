from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from app.findings.store import Base, Finding, open_database


def url(tmp_path):
    return f"sqlite:///{(tmp_path / 'm.db').as_posix()}"


def test_migrations_match_the_models(tmp_path):
    with open_database(url(tmp_path)).connect() as c:
        assert compare_metadata(MigrationContext.configure(c), Base.metadata) == []


def test_database_from_before_alembic_keeps_its_data(tmp_path):
    old = create_engine(url(tmp_path))
    Base.metadata.create_all(old, tables=[Finding.__table__])
    with Session(old) as s:
        s.add(Finding(query_id="q", query_name="Q", severity="low", dedupe_key="k",
                      summary="kept", row={}))
        s.commit()
    with Session(open_database(url(tmp_path))) as s:
        assert s.query(Finding).one().summary == "kept"
        assert s.execute(text("SELECT version_num FROM alembic_version")).scalar() == "0002"
