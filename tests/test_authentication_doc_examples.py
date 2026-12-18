# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

"""Validate Scanner SDK call signatures in docs/authentication.md."""

import ast
import inspect
import re
from pathlib import Path

import mcpscanner
from mcpscanner import AnalyzerEnum, Scanner

AUTH_DOC = Path(__file__).parent.parent / "docs" / "authentication.md"


def _python_code_blocks(markdown_text: str) -> list[str]:
    pattern = r"^```python\n(.*?)^```"
    return re.findall(pattern, markdown_text, re.MULTILINE | re.DOTALL)


def test_authentication_doc_scanner_calls_match_signature() -> None:
    """All scan_remote_server_tools examples bind to the live signature."""
    blocks = _python_code_blocks(AUTH_DOC.read_text(encoding="utf-8"))
    signature = inspect.signature(Scanner.scan_remote_server_tools)
    calls = 0

    for block in blocks:
        tree = ast.parse(block)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if not isinstance(node.func, ast.Attribute):
                continue
            if node.func.attr != "scan_remote_server_tools":
                continue
            calls += 1
            kw_names = [kw.arg for kw in node.keywords if kw.arg is not None]
            signature.bind(
                None,
                *(None for _ in node.args),
                **{name: None for name in kw_names},
            )

    assert calls == 6


def test_authentication_doc_top_imports_and_enums_exist() -> None:
    """Top-level imports and AnalyzerEnum members in the first snippet work."""
    blocks = _python_code_blocks(AUTH_DOC.read_text(encoding="utf-8"))
    assert blocks, "expected python code blocks in docs/authentication.md"
    first_tree = ast.parse(blocks[0])

    imported_names: list[str] = []
    enum_members: set[str] = set()
    for node in ast.walk(first_tree):
        if isinstance(node, ast.ImportFrom) and node.module == "mcpscanner":
            imported_names.extend(alias.name for alias in node.names)
        elif (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "AnalyzerEnum"
        ):
            enum_members.add(node.attr)

    assert "AnalyzerEnum" in imported_names
    for name in imported_names:
        assert hasattr(mcpscanner, name), f"mcpscanner missing {name}"
    assert enum_members == {"API", "YARA", "LLM"}
    for member in enum_members:
        assert hasattr(AnalyzerEnum, member)
