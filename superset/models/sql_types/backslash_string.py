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
String literals for databases that read a backslash as an escape character.

Superset renders values into SQL as literals (``literal_binds``). SQLAlchemy's
default string type doubles single quotes but leaves backslashes unchanged. On an
engine that treats a backslash as an escape character, the literal must double
backslashes too so the rendered string reproduces the original value exactly.
"""

from __future__ import annotations

from collections.abc import Callable
from importlib import import_module

from sqlalchemy.engine.interfaces import Dialect
from sqlalchemy.types import Enum, String, TypeDecorator


class BackslashEscapedString(TypeDecorator):
    """A string whose literal doubles backslashes as well as single quotes."""

    impl = String
    cache_ok = True

    escaped_quote = "''"

    def literal_processor(self, dialect: Dialect) -> Callable[[str], str]:
        # pylint: disable=protected-access
        double_percents = dialect.identifier_preparer._double_percents

        def process(value: str) -> str:
            value = value.replace("\\", "\\\\").replace("'", self.escaped_quote)
            if double_percents:
                value = value.replace("%", "%%")
            return f"'{value}'"

        return process


class HiveEscapedString(BackslashEscapedString):
    """
    The same for databases with Hive's rules, where a quote is written ``\\'``.

    There ``'O''Brien'`` is two strings next to each other, which read ``OBrien``.
    """

    cache_ok = True

    escaped_quote = "\\'"


def use_string_type(
    dialect_path: str,
    string_type: type[BackslashEscapedString],
) -> None:
    """
    Have a driver's dialect write its string literals with ``string_type``.

    :param dialect_path: Dotted path of the dialect class. Nothing happens when its
        package isn't installed.
    :param string_type: The type that replaces SQLAlchemy's ``String``
    """
    module_name, class_name = dialect_path.rsplit(".", 1)
    try:
        dialect_class = getattr(import_module(module_name), class_name)
    except ImportError:
        return

    # Copy, never write to the parent dict: dialects without ``colspecs`` of their
    # own share SQLAlchemy's. Enum is a String subclass that can't be adapted to a
    # decorator, so it is mapped to itself.
    dialect_class.colspecs = {
        **dialect_class.colspecs,
        String: string_type,
        Enum: Enum,
    }
