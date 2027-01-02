# Copyright 2025 Cisco Systems, Inc. and its affiliates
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

"""Top-level output flags passed before subcommands must not be overwritten."""

import json
import os
from contextlib import ExitStack
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from mcpscanner.cli import main

SUBCOMMANDS = [
    "virustotal",
    "behavioral",
    "pypi-scan",
    "npm-scan",
    "vulnerable-package",
]


def _make_subcommand_context(subcommand: str, tmp_path):
    """Build offline mocks and positional args for one of the subcommands."""
    stack = ExitStack()
    sample_file = tmp_path / "sample.txt"
    sample_file.write_text("requests==2.32.3\n", encoding="utf-8")

    safe_tool_row = [
        {
            "tool_name": "sample_tool",
            "tool_description": "Sample safe tool",
            "status": "completed",
            "is_safe": True,
            "findings": {},
        }
    ]

    captured = {}

    if subcommand == "virustotal":
        vt_mock = MagicMock()
        vt_mock.analyze_file.return_value = None
        vt_mock.last_scan_summary = None
        stack.enter_context(
            patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "test-vt-key"})
        )
        stack.enter_context(
            patch("mcpscanner.cli.VirusTotalAnalyzer", return_value=vt_mock)
        )
        pos_args = [str(sample_file)]
    elif subcommand == "behavioral":
        beh_mock = MagicMock()
        beh_mock.analyze = AsyncMock(return_value=[])
        stack.enter_context(
            patch(
                "mcpscanner.core.analyzers.behavioral.BehavioralCodeAnalyzer",
                return_value=beh_mock,
            )
        )
        stack.enter_context(
            patch(
                "mcpscanner.core.pypi_scanner.analysis_scan_status",
                return_value="ok",
            )
        )
        stack.enter_context(
            patch(
                "mcpscanner.cli._build_behavioral_results",
                return_value=safe_tool_row,
            )
        )
        pos_args = [str(sample_file)]
    elif subcommand == "pypi-scan":
        pypi_mock = MagicMock()
        pypi_mock.scan_package.return_value = {
            "status": "completed",
            "findings": [],
        }
        captured["scanner"] = pypi_mock
        stack.enter_context(
            patch(
                "mcpscanner.core.pypi_scanner.PyPIPackageScanner",
                return_value=pypi_mock,
            )
        )
        stack.enter_context(
            patch(
                "mcpscanner.cli._package_scan_to_tool_results",
                return_value=safe_tool_row,
            )
        )
        pos_args = ["flask"]
    elif subcommand == "npm-scan":
        npm_mock = MagicMock()
        npm_mock.scan_package.return_value = {
            "status": "completed",
            "findings": [],
        }
        captured["scanner"] = npm_mock
        stack.enter_context(
            patch(
                "mcpscanner.core.npm_scanner.NPMPackageScanner",
                return_value=npm_mock,
            )
        )
        stack.enter_context(
            patch(
                "mcpscanner.cli._package_scan_to_tool_results",
                return_value=safe_tool_row,
            )
        )
        pos_args = ["example-pkg"]
    elif subcommand == "vulnerable-package":
        vp_mock = MagicMock()
        vp_mock.analyze_path.return_value = []
        vp_mock.last_skip_reason = None
        vp_mock.last_scan_summary = None
        stack.enter_context(
            patch(
                "mcpscanner.core.analyzers.vulnerable_package_analyzer."
                "VulnerablePackageAnalyzer",
                return_value=vp_mock,
            )
        )
        pos_args = [str(sample_file)]
    else:
        raise AssertionError(f"Unexpected subcommand: {subcommand}")

    return stack, pos_args, captured


async def _run_subcommand(
    subcommand, tmp_path, capsys, before_flags=(), after_flags=()
):
    stack, pos_args, captured = _make_subcommand_context(subcommand, tmp_path)
    argv = ["mcp-scanner", *before_flags, subcommand, *pos_args, *after_flags]
    with stack, patch("sys.argv", argv):
        await main()
    out, err = capsys.readouterr()
    return out, err, captured


@pytest.mark.asyncio
@pytest.mark.parametrize("subcommand", SUBCOMMANDS)
@pytest.mark.parametrize("flag", ["--raw", "-r"])
async def test_top_level_raw_preserved_before_subcommand(
    subcommand, flag, tmp_path, capsys
):
    out_before, _, _ = await _run_subcommand(
        subcommand, tmp_path, capsys, before_flags=[flag]
    )
    out_after, _, _ = await _run_subcommand(
        subcommand, tmp_path, capsys, after_flags=[flag]
    )

    parsed_before = json.loads(out_before)
    assert isinstance(parsed_before, list)
    assert parsed_before == json.loads(out_after)


@pytest.mark.asyncio
@pytest.mark.parametrize("subcommand", SUBCOMMANDS)
async def test_top_level_format_table_preserved_before_subcommand(
    subcommand, tmp_path, capsys
):
    out_before, _, _ = await _run_subcommand(
        subcommand, tmp_path, capsys, before_flags=["--format", "table"]
    )
    out_after, _, _ = await _run_subcommand(
        subcommand, tmp_path, capsys, after_flags=["--format", "table"]
    )

    assert "=== MCP Scanner Results Table ===" in out_before
    assert out_before == out_after


@pytest.mark.asyncio
@pytest.mark.parametrize("subcommand", SUBCOMMANDS)
async def test_top_level_format_raw_preserved_before_subcommand(
    subcommand, tmp_path, capsys
):
    out_before, _, _ = await _run_subcommand(
        subcommand, tmp_path, capsys, before_flags=["--format", "raw"]
    )
    out_after, _, _ = await _run_subcommand(
        subcommand, tmp_path, capsys, after_flags=["--format", "raw"]
    )

    parsed_before = json.loads(out_before)
    assert isinstance(parsed_before, dict)
    assert parsed_before == json.loads(out_after)


@pytest.mark.asyncio
@pytest.mark.parametrize("subcommand", SUBCOMMANDS)
@pytest.mark.parametrize("flag", ["--detailed", "-d"])
async def test_top_level_detailed_preserved_before_subcommand(
    subcommand, flag, tmp_path, capsys
):
    out_before, _, _ = await _run_subcommand(
        subcommand, tmp_path, capsys, before_flags=[flag]
    )
    out_after, _, _ = await _run_subcommand(
        subcommand, tmp_path, capsys, after_flags=[flag]
    )

    expected_target = {
        "virustotal": f"virustotal:{tmp_path / 'sample.txt'}",
        "behavioral": f"behavioral:{tmp_path / 'sample.txt'}",
        "pypi-scan": "pypi:flask",
        "npm-scan": "npm:example-pkg",
        "vulnerable-package": f"vulnerable-package:{tmp_path / 'sample.txt'}",
    }[subcommand]

    assert "=== MCP Scanner Results Summary ===" not in out_before
    assert "https://mcp.deepwiki.com/mcp" not in out_before
    assert expected_target in out_before.replace("\n", "")
    assert out_before == out_after


@pytest.mark.asyncio
@pytest.mark.parametrize("subcommand", SUBCOMMANDS)
@pytest.mark.parametrize("flag", ["--verbose", "-v"])
async def test_top_level_verbose_preserved_before_subcommand(
    subcommand, flag, tmp_path, capsys
):
    out_file = tmp_path / f"{subcommand}.json"
    _, err, captured = await _run_subcommand(
        subcommand,
        tmp_path,
        capsys,
        before_flags=[flag, "-o", str(out_file)],
    )

    assert f"Results saved to {out_file}" in err
    if "scanner" in captured:
        call_kwargs = captured["scanner"].scan_package.call_args.kwargs
        assert call_kwargs["verbose"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("subcommand", SUBCOMMANDS)
async def test_subcommand_defaults_preserved_without_flags(
    subcommand, tmp_path, capsys
):
    out, _, captured = await _run_subcommand(subcommand, tmp_path, capsys)

    assert "=== MCP Scanner Results Summary ===" in out
    if "scanner" in captured:
        call_kwargs = captured["scanner"].scan_package.call_args.kwargs
        assert call_kwargs["verbose"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("subcommand", SUBCOMMANDS)
async def test_subcommand_format_overrides_top_level_format(
    subcommand, tmp_path, capsys
):
    out_raw, _, _ = await _run_subcommand(
        subcommand,
        tmp_path,
        capsys,
        before_flags=["--format", "table"],
        after_flags=["--format", "raw"],
    )
    assert isinstance(json.loads(out_raw), dict)

    out_table, _, _ = await _run_subcommand(
        subcommand,
        tmp_path,
        capsys,
        before_flags=["--format", "raw"],
        after_flags=["--format", "table"],
    )
    assert "=== MCP Scanner Results Table ===" in out_table

    out_summary, _, _ = await _run_subcommand(
        subcommand,
        tmp_path,
        capsys,
        before_flags=["--format", "table"],
        after_flags=["--format", "summary"],
    )
    assert "=== MCP Scanner Results Summary ===" in out_summary


@pytest.mark.asyncio
@pytest.mark.parametrize("subcommand", SUBCOMMANDS)
async def test_subcommand_help_renders_summary_default(subcommand, capsys):
    with patch("sys.argv", ["mcp-scanner", subcommand, "--help"]):
        with pytest.raises(SystemExit) as excinfo:
            await main()

    assert excinfo.value.code == 0
    help_text = capsys.readouterr().out
    assert "Output format (default: summary)" in help_text
