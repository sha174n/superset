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
# pylint: disable=import-outside-toplevel
"""A database renamed through the API keeps no permission under its previous name.

These exercise the real rename against a session, which the mock-based tests in
``update_test.py`` cannot: a dataset and chart carry the new name, the grants
keyed to the old name are renamed with them, and nothing is left under the old
name whether or not the server lists the catalog/schema, and even when a missing
OAuth2 token skips the sync.
"""

from typing import Any

import pytest
from pytest_mock import MockerFixture
from sqlalchemy.orm.session import Session

from superset.commands.database.exceptions import MissingOAuth2TokenError


def rename(mocker: MockerFixture, database: Any, name: str) -> None:
    from superset.commands.database.update import UpdateDatabaseCommand

    mocker.patch(
        "superset.commands.database.update.DatabaseDAO.find_by_id",
        return_value=database,
    )
    mocker.patch("superset.commands.database.update.get_username")
    UpdateDatabaseCommand(database.id, {"database_name": name}).run()


@pytest.mark.parametrize("sync_skipped", [False, True])
@pytest.mark.parametrize(
    "catalog,schema,catalog_perm,schema_perm",
    [
        # a dataset with a catalog
        ("dwh", "public", "[new].[dwh]", "[new].[dwh].[public]"),
        # a catalog-less dataset: its two-part permission is renamed too
        (None, "public", None, "[new].[public]"),
        # a schema the live server does not list
        ("dwh", "unlisted", "[new].[dwh]", "[new].[dwh].[unlisted]"),
        # a catalog the live server does not list
        ("other", "public", "[new].[other]", "[new].[other].[public]"),
        # a catalog grant with no schema
        ("dwh", None, "[new].[dwh]", None),
    ],
)
def test_rename_covers_every_dataset(
    mocker: MockerFixture,
    session: Session,
    catalog: str | None,
    schema: str | None,
    catalog_perm: str | None,
    schema_perm: str | None,
    sync_skipped: bool,
) -> None:
    """
    The rename reaches a dataset, its chart and the grants that matched it whether
    or not the catalog and schema are listed by the server, and also when a missing
    OAuth2 token skips the sync. The sync is stubbed out: it only ever rewrites what
    the live server lists, so the rename cannot depend on it.
    """
    from superset import security_manager
    from superset.connectors.sqla.models import SqlaTable
    from superset.models.core import Database
    from superset.models.slice import Slice

    Slice.metadata.create_all(session.get_bind())  # pylint: disable=no-member
    # The default catalog is read from the connection; keep it constant so the
    # update does not try to reach the server or move datasets between catalogs.
    mocker.patch.object(Database, "get_default_catalog", return_value=catalog)
    sync = mocker.patch("superset.commands.database.update.SyncPermissionsCommand")
    sync.return_value.run.side_effect = (
        MissingOAuth2TokenError() if sync_skipped else None
    )

    database = Database(database_name="old", sqlalchemy_uri="postgresql://host/dwh")
    dataset = SqlaTable(
        table_name="t", catalog=catalog, schema=schema, database=database
    )
    session.add(dataset)
    session.flush()
    chart = Slice(
        slice_name="c",
        datasource_id=dataset.id,
        datasource_type="table",
        viz_type="table",
    )
    grants = [
        security_manager.find_permission_view_menu(permission, name)
        for permission, name in (
            ("catalog_access", dataset.catalog_perm),
            ("schema_access", dataset.schema_perm),
        )
        if name
    ]
    role = security_manager.role_model(name="analyst", permissions=grants)
    session.add_all([chart, role])
    session.commit()

    rename(mocker, database, "new")
    session.expire_all()

    for target in (dataset, chart):
        assert (target.catalog_perm, target.schema_perm) == (catalog_perm, schema_perm)
    # the grants moved with the data and nothing still names the old database
    assert {pvm.view_menu.name for pvm in role.permissions} == {
        name for name in (catalog_perm, schema_perm) if name
    }
    assert not [
        view_menu.name
        for view_menu in session.query(security_manager.viewmenu_model)
        if view_menu.name.startswith("[old]")
    ]


def test_rename_leaves_grants_of_database_differing_in_case(
    mocker: MockerFixture, session: Session
) -> None:
    """A rename must not touch another database whose name differs only in case.

    Both names can coexist on SQLite, where ``LIKE`` does not tell them apart.
    """
    from superset import security_manager
    from superset.commands.database.utils import add_pvm
    from superset.models.core import Database

    Database.metadata.create_all(session.get_bind())  # pylint: disable=no-member
    mocker.patch("superset.commands.database.update.SyncPermissionsCommand")

    database = Database(database_name="old", sqlalchemy_uri="sqlite://")
    session.add_all(
        [database, Database(database_name="OLD", sqlalchemy_uri="sqlite://")]
    )
    own = add_pvm(session, security_manager, "schema_access", "[old].[main]")
    foreign = add_pvm(session, security_manager, "schema_access", "[OLD].[main]")
    assert own
    assert foreign
    session.commit()

    rename(mocker, database, "new")
    session.expire_all()

    assert own.view_menu.name == "[new].[main]"
    assert foreign.view_menu.name == "[OLD].[main]"
