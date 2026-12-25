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

"""Splitting a stdio command string into command and arguments."""

import os
import stat
import sys
from unittest.mock import patch

import pytest

from mcpscanner import Config
from mcpscanner.core.exceptions import MCPConnectionError
from mcpscanner.core.mcp_models import StdioServer
from mcpscanner.core.scanner import Scanner
from mcpscanner.utils.command_utils import split_embedded_args

posix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="uses a POSIX executable script"
)


@pytest.fixture
def server_with_space(tmp_path):
    """An executable whose path contains a space, like Application Support."""
    folder = tmp_path / "Application Support"
    folder.mkdir()
    exe = folder / "mcp-server"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    return str(exe)


@posix_only
def test_executable_path_with_space_is_not_split(server_with_space):
    assert split_embedded_args(server_with_space, [], False) == (
        server_with_space,
        [],
    )


@posix_only
def test_quoted_executable_with_space_and_args_is_split(server_with_space):
    command = f'"{server_with_space}" --port 8080'

    assert split_embedded_args(command, [], False) == (
        server_with_space,
        ["--port", "8080"],
    )


def test_command_with_embedded_args_is_still_split():
    assert split_embedded_args("npx -y @scope/server", [], False) == (
        "npx",
        ["-y", "@scope/server"],
    )


def test_missing_path_with_space_is_still_split(tmp_path):
    command = f"{tmp_path}/no-such-dir/server --flag"

    assert split_embedded_args(command, [], False) == (
        f"{tmp_path}/no-such-dir/server",
        ["--flag"],
    )


def test_explicit_args_leave_command_untouched():
    assert split_embedded_args("npx -y", ["server"], False) == ("npx -y", ["server"])


@posix_only
@pytest.mark.asyncio
@pytest.mark.parametrize("expand_vars", [None, "linux"])
async def test_stdio_session_launches_executable_path_with_space(
    server_with_space, expand_vars
):
    """The scanner must launch the file, not report 'No such file or command'."""
    launched = []

    def fake_stdio_client(params, errlog=None):
        launched.append(params)
        raise RuntimeError("stop after recording the launch")

    scanner = Scanner(Config())
    server = StdioServer(command=server_with_space, expand_vars=expand_vars)
    with patch("mcpscanner.core.scanner.stdio_client", fake_stdio_client):
        with pytest.raises(MCPConnectionError):
            await scanner._get_stdio_session(server, timeout=5)

    assert len(launched) == 1
    assert launched[0].command == server_with_space
    assert launched[0].args == []
    assert os.path.isfile(launched[0].command)


@pytest.mark.parametrize("quote", ['"', "'"])
def test_windows_semantics_removes_quotes_and_keeps_backslashes(quote):
    command = (
        rf"{quote}C:\no such dir\node.exe{quote} "
        rf"{quote}C:\my files\server.js{quote} --port 8080"
    )

    assert split_embedded_args(command, [], True) == (
        r"C:\no such dir\node.exe",
        [r"C:\my files\server.js", "--port", "8080"],
    )


def test_windows_semantics_keeps_quotes_inside_an_argument():
    command = r"""node C:\O'Brien\server.js {"a":1}"""

    assert split_embedded_args(command, [], True) == (
        "node",
        [r"C:\O'Brien\server.js", '{"a":1}'],
    )


@pytest.mark.asyncio
async def test_stdio_session_passes_windows_quoted_args_without_quotes():
    launched = []

    def fake_stdio_client(params, errlog=None):
        launched.append(params)
        raise RuntimeError("stop after recording the launch")

    scanner = Scanner(Config())
    server = StdioServer(
        command=f'"{sys.executable}" "my server.py"', expand_vars="windows"
    )
    with patch("mcpscanner.core.scanner.stdio_client", fake_stdio_client):
        with pytest.raises(MCPConnectionError):
            await scanner._get_stdio_session(server, timeout=5)

    assert launched[0].command == sys.executable
    assert launched[0].args == ["my server.py"]
