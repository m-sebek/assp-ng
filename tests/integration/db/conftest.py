# SPDX-License-Identifier: GPL-3.0-or-later
"""A clean database per test, on SQLite and (when ASSPNG_TEST_DB_URL is set) on MySQL."""

import os
from collections.abc import Iterator
from pathlib import Path

import pytest
import sqlalchemy as sa

from asspng.db.migrate import upgrade

MYSQL_URL = os.environ.get("ASSPNG_TEST_DB_URL", "")


@pytest.fixture(
    params=[
        "sqlite",
        pytest.param(
            "mysql",
            marks=pytest.mark.skipif(not MYSQL_URL, reason="set ASSPNG_TEST_DB_URL"),
        ),
    ]
)
def db_url(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[str]:
    """A clean database per test: every table, alembic_version included, is dropped."""
    url = f"sqlite:///{tmp_path / 'test.db'}" if request.param == "sqlite" else MYSQL_URL
    engine = sa.create_engine(url)
    try:
        meta = sa.MetaData()
        meta.reflect(engine)
        meta.drop_all(engine)
    finally:
        engine.dispose()
    yield url


@pytest.fixture
def migrated_url(db_url: str) -> str:
    upgrade(db_url)
    return db_url
