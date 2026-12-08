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

"""--bearer-token and --header must reach every remote-server subcommand."""

from unittest.mock import AsyncMock, patch

import pytest

from mcpscanner.cli import main
from mcpscanner.core.result import InstructionsScanResult

SERVER_URL = "https://mcp.example.test/mcp"

INSTRUCTIONS_RESULT = InstructionsScanResult(
    instructions="Use the search tool for lookups.",
    server_name="example",
    protocol_version="2025-06-18",
    status="completed",
    analyzers=[],
    findings=[],
)

SUBCOMMANDS = [
    ("remote", "scan_remote_server_tools", []),
    ("prompts", "scan_remote_server_prompts", []),
    ("resources", "scan_remote_server_resources", []),
    ("instructions", "scan_remote_server_instructions", INSTRUCTIONS_RESULT),
]


async def _auth_passed_to_scanner(cmd, method_name, return_value, extra_args):
    with patch("mcpscanner.cli.Scanner") as mock_scanner_class:
        mock_scanner = AsyncMock()
        method = AsyncMock(return_value=return_value)
        setattr(mock_scanner, method_name, method)
        mock_scanner_class.return_value = mock_scanner
        argv = ["mcp-scanner", "--analyzers", "yara", "--raw", cmd]
        argv += ["--server-url", SERVER_URL, *extra_args]
        with patch("sys.argv", argv):
            await main()

    method.assert_awaited_once()
    return method.await_args.kwargs["auth"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "cmd, method_name, return_value", SUBCOMMANDS, ids=[c[0] for c in SUBCOMMANDS]
)
async def test_custom_headers_reach_the_scan(cmd, method_name, return_value):
    auth = await _auth_passed_to_scanner(
        cmd,
        method_name,
        return_value,
        ["--header", "X-API-Key: k-123", "--header", "X-Tenant: acme"],
    )

    assert auth is not None
    assert auth.custom_headers == {"X-API-Key": "k-123", "X-Tenant": "acme"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "cmd, method_name, return_value", SUBCOMMANDS, ids=[c[0] for c in SUBCOMMANDS]
)
async def test_bearer_token_and_header_are_both_sent(cmd, method_name, return_value):
    auth = await _auth_passed_to_scanner(
        cmd,
        method_name,
        return_value,
        ["--bearer-token", "tok", "--header", "X-Egress-Auth: Bearer egress"],
    )

    assert auth.is_bearer()
    assert auth.bearer_token == "tok"
    assert auth.custom_headers == {"X-Egress-Auth": "Bearer egress"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "cmd, method_name, return_value", SUBCOMMANDS, ids=[c[0] for c in SUBCOMMANDS]
)
async def test_no_auth_flags_send_no_auth(cmd, method_name, return_value):
    assert await _auth_passed_to_scanner(cmd, method_name, return_value, []) is None
