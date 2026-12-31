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
"""A filter value must stay inside its quotes, whatever characters it has."""

import pytest
from sqlalchemy import column, select, String, text, Unicode
from sqlalchemy.engine import Dialect
from sqlalchemy.engine.url import make_url
from sqlalchemy.types import TypeEngine
from sqlglot import exp

from superset.db_engine_specs import load_engine_specs
from superset.jinja_context import ExtraCache, WhereInMacro
from superset.sql.parse import SQLScript, SQLStatement

ROW_RULE = "customer = 'ann'"

VALUES = [
    "O'Brien",
    r"C:\temp",
    r"C:\Users\John",
    "100%",
    r"x\'",
    r"x\') y",
    r"x\\'",
    "x\\",
]


@pytest.fixture(params=["hive", "impala", "clickhouse", "odelasticsearch", "taosws"])
def engine_and_url(request: pytest.FixtureRequest) -> tuple[str, str]:
    package, url = {
        "hive": ("pyhive.sqlalchemy_hive", "hive://host/default"),
        "impala": ("impala.sqlalchemy", "impala://host:21050/default"),
        "clickhouse": ("clickhouse_sqlalchemy", "clickhouse+http://host/default"),
        "odelasticsearch": ("es.opendistro.sqlalchemy", "odelasticsearch+http://host/"),
        "taosws": ("taosws.sqlalchemy", "taosws://host:6041/db"),
    }[request.param]
    pytest.importorskip(package)
    return request.param, url


def assert_value_stays_inside(
    sql: str, engine: str, dialect: Dialect, value: str
) -> None:
    """
    Parse a query the way it is parsed before it runs: one statement, the value as
    given, and the row rule still in force.
    """
    if dialect.identifier_preparer._double_percents:
        sql = sql.replace("%%", "%")

    statements = SQLScript(sql, engine).statements
    assert len(statements) == 1

    # parse what is sent to the database, not what was compiled
    (sent,) = SQLScript(statements[0].format(), engine).statements
    assert isinstance(sent, SQLStatement)
    where = sent._parsed.find(exp.Where)
    assert where
    # sqlglot has no TDengine dialect and shows the text as it is escaped there
    expected = value.replace("\\", "\\\\") if engine == "taosws" else value
    assert [node.this for node in where.find_all(exp.Literal)] == [expected, "ann"]
    assert isinstance(where.this, exp.And)
    assert where.this.expression.sql() == f"({ROW_RULE})"


@pytest.mark.parametrize("value", VALUES)
@pytest.mark.parametrize("type_", [String(), Unicode(), None])
def test_filter_value_stays_inside_its_quotes(
    app_context: None,
    engine_and_url: tuple[str, str],
    type_: TypeEngine | None,
    value: str,
) -> None:
    """
    Write a chart query the way ``Database.compile_sqla_query`` does.
    """
    engine, url = engine_and_url
    load_engine_specs()
    dialect = make_url(url).get_dialect()()

    note = column("note", type_) if type_ else column("note")
    query = (
        select(column("customer"))
        .select_from(text("orders"))
        .where(note.in_([value]))
        .where(text(f"({ROW_RULE})"))
    )
    sql = str(query.compile(dialect=dialect, compile_kwargs={"literal_binds": True}))
    assert_value_stays_inside(sql, engine, dialect, value)


@pytest.mark.parametrize("value", VALUES)
def test_template_macros_keep_the_value_inside_its_quotes(
    app_context: None,
    engine_and_url: tuple[str, str],
    value: str,
) -> None:
    """
    ``where_in`` and the macros that escape, like ``url_param``, write their strings
    with the same type.
    """
    engine, url = engine_and_url
    load_engine_specs()
    dialect = make_url(url).get_dialect()()

    for values in (
        WhereInMacro(dialect)([value]),
        f"('{ExtraCache(dialect=dialect)._escape_value(value)}')",
    ):
        sql = (
            f"SELECT customer FROM orders WHERE note IN {values} "  # noqa: S608
            f"AND ({ROW_RULE})"
        )
        assert_value_stays_inside(sql, engine, dialect, value)
