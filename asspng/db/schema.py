# SPDX-License-Identifier: GPL-3.0-or-later
"""Table definitions (spec 5.9) and the engine factory shared by repository and migrations."""

from datetime import datetime
from typing import Any

import sqlalchemy as sa
from sqlalchemy.dialects import sqlite
from sqlalchemy.engine import Engine
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.sql.functions import FunctionElement

metadata = sa.MetaData()
MAX_NAME = 64  # characters of an instance or actor; strict MySQL refuses a longer one

# UTC in whole seconds. SQLite compares times as text, so they are stored in the form its
# CURRENT_TIMESTAMP has.
_UTC = sa.DateTime().with_variant(
    sqlite.DATETIME(truncate_microseconds=True),  # type: ignore[no-untyped-call]
    "sqlite")


class utc_now(FunctionElement[datetime]):
    """The database's clock in UTC, whatever the time zone of the server or the session is."""

    type = _UTC
    inherit_cache = True


@compiles(utc_now)
def _utc_now(element: utc_now, compiler: Any, **kw: Any) -> str:
    return "UTC_TIMESTAMP()"


@compiles(utc_now, "sqlite")
def _utc_now_sqlite(element: utc_now, compiler: Any, **kw: Any) -> str:
    return "CURRENT_TIMESTAMP"


local_domain = sa.Table(
    "local_domain",
    metadata,
    sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
    sa.Column("domain", sa.String(253), nullable=False, unique=True),
    sa.Column("include_subdomains", sa.Boolean, nullable=False, server_default=sa.text("0")),
    sa.Column("enabled", sa.Boolean, nullable=False, server_default=sa.text("1")),
    sa.Column("note", sa.String(255), nullable=True),
    sa.Column("created_at", sa.DateTime, nullable=False, server_default=sa.func.now()),
    sa.Column(
        "updated_at",
        sa.DateTime,
        nullable=False,
        server_default=sa.func.now(),
        onupdate=sa.func.now(),
    ),
    mysql_charset="utf8mb4",
    mysql_collate="utf8mb4_unicode_ci",
)

audit_log = sa.Table(
    "audit_log",
    metadata,
    sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
    sa.Column("ts", sa.DateTime, nullable=False, server_default=sa.func.now()),
    sa.Column("instance", sa.String(MAX_NAME), nullable=False),
    sa.Column("actor", sa.String(MAX_NAME), nullable=False),
    sa.Column("action", sa.String(64), nullable=False),
    sa.Column("target", sa.String(255), nullable=False),
    sa.Column("details", sa.JSON, nullable=True),
    mysql_charset="utf8mb4",
    mysql_collate="utf8mb4_unicode_ci",
)

# The address and IP lists (lists design 3.4). Every time is set by the statements of
# asspng/db/lists.py, in UTC from the database's clock; deleted rows stay for a week.
list_entry = sa.Table(
    "list_entry",
    metadata,
    sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
    sa.Column("list", sa.String(16), nullable=False),
    sa.Column("pattern", sa.String(320), nullable=False),
    sa.Column("scope", sa.String(330), nullable=False),
    sa.Column("source", sa.String(8), nullable=False),
    sa.Column("note", sa.String(255), nullable=True),
    sa.Column("expires_at", _UTC, nullable=True),
    sa.Column("created_by", sa.String(MAX_NAME), nullable=False),
    sa.Column("hits", sa.Integer, nullable=False, server_default=sa.text("0")),
    sa.Column("last_hit", _UTC, nullable=True),
    sa.Column("created_at", _UTC, nullable=False),
    sa.Column("updated_at", _UTC, nullable=False),
    sa.Column("deleted_at", _UTC, nullable=True),
    sa.UniqueConstraint("list", "pattern", "scope", name="uq_list_entry"),
    sa.Index("ix_list_entry_updated_at", "updated_at"),
    mysql_charset="utf8mb4",
    mysql_collate="utf8mb4_bin",  # an accent or another case is another address
)


# How long one read or write may wait for a server that does not answer. A stop of the service waits
# for it, so it is part of TimeoutStopSec in packaging/systemd/assp-ng-proxy.service.
IO_TIMEOUT_S = 10


def make_engine(url: str) -> Engine:
    """Create an engine that survives stale connections and never hangs on a dead server."""
    if sa.engine.make_url(url).drivername.endswith("+pymysql"):
        return sa.create_engine(
            url,
            pool_pre_ping=True,
            pool_recycle=3600,
            connect_args={"connect_timeout": 5, "read_timeout": IO_TIMEOUT_S,
                          "write_timeout": IO_TIMEOUT_S},
        )
    return sa.create_engine(url, pool_pre_ping=True, pool_recycle=3600)
