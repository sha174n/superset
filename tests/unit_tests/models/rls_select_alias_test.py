# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

"""
On DuckDB and SQLite a word in WHERE is matched against the SELECT aliases of the
query before it gets its built-in meaning. A row-level filter must therefore not
share a name scope with any alias of a chart query: a column label should only
name an output column, never redefine a word the filter reads.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, cast, TYPE_CHECKING

import pytest
from pytest_mock import MockerFixture
from sqlalchemy import text
from sqlalchemy.orm.session import Session

if TYPE_CHECKING:
    from superset.connectors.sqla.models import SqlaTable
    from superset.superset_typing import QueryObjectDict

# A filter whose right-hand side is a word a SELECT alias can shadow on each
# engine (a keyword on DuckDB, a double-quoted string on SQLite).
RULES = {
    "duckdb": "published_on <= current_date",
    "sqlite": 'department = "finance"',
}


def _dataset(
    session: Session,
    mocker: MockerFixture,
    path: Path,
    engine: str,
    sql: str | None = None,
) -> SqlaTable:
    from superset.connectors.sqla.models import SqlaTable, TableColumn
    from superset.models.core import Database

    SqlaTable.metadata.create_all(session.get_bind())
    database = Database(database_name="db", sqlalchemy_uri=f"{engine}:///{path}/db")
    with database.get_sqla_engine() as sqla_engine, sqla_engine.begin() as con:
        con.execute(
            text(
                "CREATE TABLE reports (published_on DATE, department TEXT, title TEXT)"
            )
        )
        con.execute(
            text(
                "INSERT INTO reports VALUES ('2000-01-01', 'finance', 'allowed'), "
                "('2999-01-01', 'hr', 'hidden')"
            )
        )
    mocker.patch.object(
        SqlaTable,
        "get_sqla_row_level_filters",
        return_value=[text(f"({RULES[engine]})")],
    )
    return SqlaTable(
        database=database,
        schema="main",
        table_name="reports",
        sql=sql,
        columns=[
            TableColumn(column_name="published_on", type="DATE"),
            TableColumn(column_name="department", type="TEXT"),
            TableColumn(column_name="title", type="TEXT"),
        ],
    )


def _adhoc(expression: str, label: str) -> dict[str, Any]:
    return {"expressionType": "SQL", "sqlExpression": expression, "label": label}


@pytest.mark.parametrize("sql", [None, "SELECT * FROM reports"])
@pytest.mark.parametrize(
    "engine,expression,label",
    [
        # A plain column reference relabelled to the word the rule reads.
        ("duckdb", "published_on", "current_date"),
        # An alias declared inside a custom SQL expression (extra projection).
        ("duckdb", 'published_on AS "current_date", department', "x"),
        ("sqlite", "department", "finance"),
        ("sqlite", "department AS finance, published_on", "x"),
    ],
)
def test_select_alias_does_not_redefine_rls_clause(
    session: Session,
    mocker: MockerFixture,
    tmp_path: Path,
    engine: str,
    expression: str,
    label: str,
    sql: str | None,
) -> None:
    table = _dataset(session, mocker, tmp_path, engine, sql)
    query_obj = {
        "columns": ["title", _adhoc(expression, label)],
        "is_timeseries": False,
    }
    result = table.query(cast("QueryObjectDict", query_obj))
    assert result.error_message is None
    assert list(result.df.columns) == ["title", label]
    assert list(result.df["title"]) == ["allowed"]


@pytest.mark.parametrize("group_others", [False, True])
@pytest.mark.parametrize(
    "engine,expression,label",
    [("duckdb", "published_on", "current_date"), ("sqlite", "department", "finance")],
)
def test_series_limit_query_reads_filtered_rows(
    session: Session,
    mocker: MockerFixture,
    tmp_path: Path,
    engine: str,
    expression: str,
    label: str,
    group_others: bool,
) -> None:
    table = _dataset(session, mocker, tmp_path, engine)
    query_obj = {
        "columns": ["title", _adhoc(expression, label)],
        "metrics": [_adhoc("COUNT(reports.title)", "n")],
        "series_columns": ["title"],
        "series_limit": 5,
        "group_others_when_limit_reached": group_others,
        "is_timeseries": False,
    }
    result = table.query(cast("QueryObjectDict", query_obj))
    assert result.error_message is None
    assert list(result.df["title"]) == ["allowed"]


def test_values_for_column_reads_filtered_rows(
    session: Session, mocker: MockerFixture, tmp_path: Path
) -> None:
    from superset.connectors.sqla.models import TableColumn

    table = _dataset(session, mocker, tmp_path, "sqlite")
    # A calculated column that smuggles its own alias into the SELECT scope.
    table.columns.append(
        TableColumn(column_name="calc", expression="department) AS finance, (title")
    )
    assert table.values_for_column("calc") == ["allowed"]


def test_rls_stays_in_where_on_other_engines(
    session: Session, mocker: MockerFixture, tmp_path: Path
) -> None:
    table = _dataset(session, mocker, tmp_path, "sqlite")
    mocker.patch.object(table.db_engine_spec, "apply_rls_in_derived_table", False)
    sql = table.get_query_str(
        cast("QueryObjectDict", {"columns": ["title"], "is_timeseries": False})
    )
    assert "SELECT *" not in sql
    assert RULES["sqlite"] in sql
