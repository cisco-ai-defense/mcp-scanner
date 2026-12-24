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

"""A config server that cannot be scanned must show up as a failed result."""

import asyncio
import json
from unittest.mock import AsyncMock, patch

import pytest

from mcpscanner import Config
from mcpscanner.config.config_parser import MCPConfigScanner
from mcpscanner.core.exceptions import MCPConnectionError
from mcpscanner.core.models import AnalyzerEnum
from mcpscanner.core.result import ToolScanResult
from mcpscanner.core.scanner import Scanner

CONFIG = {
    "mcpServers": {
        "local": {"command": "my-server", "args": ["--token", "s3cret"]},
        "hosted": {"url": "https://mcp.example.test/mcp"},
    }
}

SECRET_ERROR = "connect failed for https://user:s3cret@mcp.example.test/mcp"


@pytest.fixture
def config_path(tmp_path):
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps(CONFIG), encoding="utf-8")
    return str(path)


def _ok_result(name):
    return ToolScanResult(
        tool_name=name,
        tool_description="",
        status="completed",
        analyzers=[AnalyzerEnum.YARA],
        findings=[],
    )


def _assert_failed(result, server_name, config_path):
    assert result.server_name == server_name
    assert result.server_source == config_path
    assert result.status == "failed"
    assert result.is_safe is None
    assert result.findings == []
    assert [e["content_type"] for e in result.analyzer_errors] == ["server connection"]
    # Exception text can carry credentials; only the type is reported.
    assert "s3cret" not in json.dumps(result.analyzer_errors)


async def _scan_config_file(config_path, stdio_error, remote_error):
    scanner = Scanner(Config())
    with (
        patch.object(
            Scanner, "scan_stdio_server_tools", new=AsyncMock(side_effect=stdio_error)
        ),
        patch.object(
            Scanner, "scan_remote_server_tools", new=AsyncMock(side_effect=remote_error)
        ),
    ):
        return await scanner.scan_mcp_config_file(
            config_path, analyzers=[AnalyzerEnum.YARA]
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error",
    [
        MCPConnectionError(SECRET_ERROR),
        ConnectionError(SECRET_ERROR),
        asyncio.TimeoutError(SECRET_ERROR),
        RuntimeError(SECRET_ERROR),
    ],
    ids=["mcp-connection-error", "connection-error", "timeout", "other-error"],
)
async def test_config_file_scan_reports_every_unreachable_server(config_path, error):
    results = await _scan_config_file(config_path, error, error)

    assert len(results) == 2
    _assert_failed(results[0], "local", config_path)
    _assert_failed(results[1], "hosted", config_path)
    assert results[0].analyzer_errors[0]["message"] == (
        f"{type(error).__name__} while connecting to the server"
    )


@pytest.mark.asyncio
async def test_config_file_scan_keeps_reachable_server_results(config_path):
    results = await _scan_config_file(
        config_path,
        MCPConnectionError(SECRET_ERROR),
        lambda *a, **kw: [_ok_result("search")],
    )

    assert [r.tool_name for r in results] == ["(tools/list)", "search"]
    _assert_failed(results[0], "local", config_path)
    assert results[1].server_name == "hosted"
    assert results[1].is_safe is True


@pytest.mark.asyncio
async def test_well_known_configs_scan_reports_unreachable_servers(config_path):
    scanner = Scanner(Config())
    config = await MCPConfigScanner().scan_specific_path(config_path)
    with (
        patch.object(
            MCPConfigScanner,
            "scan_well_known_paths",
            new=AsyncMock(return_value={config_path: config}),
        ),
        patch.object(
            Scanner,
            "scan_stdio_server_tools",
            new=AsyncMock(side_effect=ConnectionError(SECRET_ERROR)),
        ),
        patch.object(
            Scanner,
            "scan_remote_server_tools",
            new=AsyncMock(side_effect=MCPConnectionError(SECRET_ERROR)),
        ),
    ):
        results = await scanner.scan_well_known_mcp_configs(
            analyzers=[AnalyzerEnum.YARA]
        )

    assert list(results) == [config_path]
    assert len(results[config_path]) == 2
    _assert_failed(results[config_path][0], "local", config_path)
    _assert_failed(results[config_path][1], "hosted", config_path)


@pytest.mark.asyncio
async def test_cli_config_scan_does_not_report_unreachable_servers_as_clean(
    config_path, capsys
):
    from mcpscanner.cli import main

    with (
        patch.object(
            Scanner,
            "scan_stdio_server_tools",
            new=AsyncMock(side_effect=MCPConnectionError(SECRET_ERROR)),
        ),
        patch.object(
            Scanner,
            "scan_remote_server_tools",
            new=AsyncMock(side_effect=MCPConnectionError(SECRET_ERROR)),
        ),
        patch(
            "sys.argv",
            [
                "mcp-scanner",
                "--analyzers",
                "yara",
                "--raw",
                "config",
                "--config-path",
                config_path,
            ],
        ),
    ):
        await main()

    rows = json.loads(capsys.readouterr().out)
    assert [(r["server_name"], r["status"], r["is_safe"]) for r in rows] == [
        ("local", "failed", None),
        ("hosted", "failed", None),
    ]


INVALID_ENTRIES = {
    "mcpServers": {
        "numeric-env": {"command": "my-server", "env": {"PORT": 3000, "KEY": "s3cret"}},
        "numeric-header": {
            "url": "https://mcp.example.test/mcp",
            "headers": {"X-Retries": 3, "Authorization": "Bearer s3cret"},
        },
        "numeric-header-and-command": {
            "command": "my-server",
            "url": "https://mcp.example.test/mcp",
            "headers": {"X-Retries": 3},
        },
        "no-command": {"args": ["--token", "s3cret"]},
        "not-an-object": "my-server --token s3cret",
        "hosted": {"url": "https://mcp.example.test/mcp"},
    }
}

SKIP_REASONS = {
    "numeric-env": "Not scanned: invalid value for env.PORT",
    "numeric-header": "Not scanned: invalid value for headers.X-Retries",
    "numeric-header-and-command": "Not scanned: invalid value for headers.X-Retries",
    "no-command": "Not scanned: the entry has neither a command nor a url",
    "not-an-object": "Not scanned: the entry is not an object",
}


def _assert_skipped(results, config_path):
    skipped = [r for r in results if r.tool_name == "(config entry)"]
    assert {r.server_name: r.analyzer_errors[0]["message"] for r in skipped} == (
        SKIP_REASONS
    )
    for result in skipped:
        assert result.server_source == config_path
        assert result.status == "failed"
        assert result.is_safe is None
        assert result.findings == []
        assert result.analyzer_errors[0]["content_type"] == "server config"
    # The reason names the field, never its value.
    assert "s3cret" not in json.dumps([r.analyzer_errors for r in results])


@pytest.fixture
def invalid_entries_path(tmp_path):
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps(INVALID_ENTRIES), encoding="utf-8")
    return str(path)


@pytest.mark.asyncio
async def test_config_file_scan_reports_entries_that_are_not_valid_servers(
    invalid_entries_path,
):
    results = await _scan_config_file(
        invalid_entries_path,
        AssertionError("no stdio entry here is valid"),
        lambda *a, **kw: [_ok_result("search")],
    )

    assert len(results) == 6
    assert results[0].tool_name == "search"
    assert results[0].server_name == "hosted"
    assert results[0].is_safe is True
    _assert_skipped(results, invalid_entries_path)


each_vscode_layout = pytest.mark.parametrize(
    "wrap",
    [
        lambda servers: {"servers": servers},
        lambda servers: {"mcp": {"servers": servers}},
        lambda servers: {"mcp.servers": servers},
    ],
    ids=["vscode-mcp-json", "vscode-settings-nested", "vscode-settings-dotted"],
)


@pytest.mark.asyncio
@each_vscode_layout
async def test_config_file_scan_reports_invalid_vscode_entries(tmp_path, wrap):
    servers = {
        "no-command": {"args": ["--token", "s3cret"]},
        "hosted": {"url": "https://mcp.example.test/mcp"},
    }
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps(wrap(servers)), encoding="utf-8")

    results = await _scan_config_file(
        str(path),
        AssertionError("no stdio entry here is valid"),
        lambda *a, **kw: [_ok_result("search")],
    )

    assert [(r.server_name, r.tool_name) for r in results] == [
        ("hosted", "search"),
        ("no-command", "(config entry)"),
    ]
    assert results[1].analyzer_errors[0]["message"] == SKIP_REASONS["no-command"]
    assert results[1].is_safe is None


@pytest.mark.asyncio
async def test_well_known_configs_scan_reports_entries_that_are_not_valid_servers(
    invalid_entries_path,
):
    scanner = Scanner(Config())
    config = await MCPConfigScanner().scan_specific_path(invalid_entries_path)
    with (
        patch.object(
            MCPConfigScanner,
            "scan_well_known_paths",
            new=AsyncMock(return_value={invalid_entries_path: config}),
        ),
        patch.object(
            Scanner,
            "scan_remote_server_tools",
            new=AsyncMock(return_value=[_ok_result("search")]),
        ),
    ):
        results = await scanner.scan_well_known_mcp_configs(
            analyzers=[AnalyzerEnum.YARA]
        )

    assert list(results) == [invalid_entries_path]
    assert len(results[invalid_entries_path]) == 6
    _assert_skipped(results[invalid_entries_path], invalid_entries_path)


@pytest.mark.asyncio
async def test_config_file_scan_reports_invalid_nested_mcp_servers_entries(tmp_path):
    servers = {
        "no-command": {"args": []},
        "hosted": {"url": "https://mcp.example.test/mcp"},
    }
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"mcp": {"mcpServers": servers}}), encoding="utf-8")

    results = await _scan_config_file(
        str(path),
        AssertionError("no stdio entry here is valid"),
        lambda *a, **kw: [_ok_result("search")],
    )

    assert [(r.server_name, r.tool_name) for r in results] == [
        ("hosted", "search"),
        ("no-command", "(config entry)"),
    ]
    assert results[1].analyzer_errors[0]["message"] == SKIP_REASONS["no-command"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "content",
    [
        {"skipped_servers": {"phantom": "s3cret"}},
        {"mcpServers": {}, "skipped_servers": {"phantom": "s3cret"}},
        {"mcp": {"skipped_servers": {"phantom": "s3cret"}}},
    ],
    ids=["top-level", "next-to-mcp-servers", "nested"],
)
async def test_config_file_cannot_declare_skipped_servers(tmp_path, content):
    path = tmp_path / "settings.json"
    path.write_text(json.dumps(content), encoding="utf-8")

    config = await MCPConfigScanner().scan_specific_path(str(path))

    assert MCPConfigScanner().extract_skipped_servers(config) == {}


@pytest.mark.asyncio
async def test_nested_skipped_servers_key_does_not_hide_the_servers(tmp_path):
    content = {
        "mcp": {"mcpServers": {"good": {"command": "node"}}, "skipped_servers": None}
    }
    path = tmp_path / "settings.json"
    path.write_text(json.dumps(content), encoding="utf-8")

    config = await MCPConfigScanner().scan_specific_path(str(path))

    assert list(MCPConfigScanner().extract_servers(config)) == ["good"]


@pytest.mark.asyncio
async def test_config_file_entry_with_null_url_and_command_is_stdio(tmp_path):
    servers = {
        "local": {"command": "node", "url": None},
        "neither": {"command": None, "url": None},
    }
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"mcp": {"mcpServers": servers}}), encoding="utf-8")
    scanner = MCPConfigScanner()

    config = await scanner.scan_specific_path(str(path))

    assert {n: s.type for n, s in scanner.extract_servers(config).items()} == {
        "local": "stdio"
    }
    assert scanner.extract_skipped_servers(config) == {
        "neither": "invalid value for command"
    }


@pytest.mark.asyncio
@each_vscode_layout
async def test_vscode_null_url_entry_starts_in_the_workspace_folder(tmp_path, wrap):
    servers = {
        "local": {"command": "python", "args": ["server.py"], "url": None},
        "pinned": {"command": "python", "cwd": "/opt/server", "url": None},
        "hosted": {"url": "https://mcp.example.test/mcp"},
    }
    workspace = tmp_path / "proj"
    path = workspace / ".vscode" / "mcp.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(wrap(servers)), encoding="utf-8")
    scanner = MCPConfigScanner()

    config = await scanner.scan_specific_path(str(path))

    found = scanner.extract_servers(config)
    assert found["local"].cwd == str(workspace)
    assert found["pinned"].cwd == "/opt/server"
    assert not hasattr(found["hosted"], "cwd")
