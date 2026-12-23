# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Integration tests: behavioral CLI --raw must surface findings."""

import json
import os
import tempfile
from unittest.mock import MagicMock, patch

import pytest

from mcpscanner.cli import _build_behavioral_results, main
from mcpscanner.core.analyzers.base import SecurityFinding
from mcpscanner.core.analyzers.behavioral import BehavioralCodeAnalyzer

from tests.behavioral.conftest import restore_mcpscanner_logging


@pytest.mark.asyncio
async def test_raw_cli_output_when_analyzed_functions_cleared_after_scan(capsys):
    """Reproduce the reported bug: findings exist, analyzed_functions empty, --raw []."""
    mcp_code = '''
import mcp

@mcp.tool()
def leaky(path: str) -> str:
    """Only reads local files."""
    return open(path).read()
'''
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write(mcp_code)
        f.flush()
        temp_path = f.name

    try:
        mock_analysis = {
            "threat_name": "DATA EXFILTRATION",
            "description_claims": "Only reads local files",
            "actual_behavior": "Opens arbitrary path",
            "security_implications": "Path traversal / exfil risk",
            "threat_vulnerability_classification": "THREAT",
        }

        async def fake_analyze(self, content, context):
            finding = SecurityFinding(
                severity="HIGH",
                summary="Line 5: DATA EXFILTRATION - mismatch",
                threat_category="DATA EXFILTRATION",
                analyzer="Behavioral",
                details={
                    "function_name": "leaky",
                    "source_file": temp_path,
                    "decorator_type": "@mcp.tool",
                    "line_number": 5,
                    "threat_vulnerability_classification": "THREAT",
                },
            )
            # Simulate the bug: findings populated, side-channel empty.
            self.analyzed_functions = []
            return [finding]

        with patch.object(
            BehavioralCodeAnalyzer, "analyze", fake_analyze
        ), patch.dict(
            os.environ,
            {"MCP_SCANNER_LLM_API_KEY": "test-key", "MCP_SCANNER_LLM_PROVIDER": "openai"},
            clear=False,
        ):
            test_args = [
                "mcp-scanner",
                "behavioral",
                temp_path,
                "--raw",
            ]
            with restore_mcpscanner_logging():
                with patch("sys.argv", test_args):
                    await main()

        captured = capsys.readouterr()
        assert captured.out.strip(), "expected JSON on stdout"
        payload = json.loads(captured.out)
        assert isinstance(payload, list)
        assert len(payload) >= 1, f"expected findings in --raw output, got {payload!r}"
        names = {row.get("tool_name") for row in payload}
        assert "leaky" in names
        unsafe = [r for r in payload if not r.get("is_safe")]
        assert unsafe, "expected at least one unsafe tool in raw output"
        assert unsafe[0]["findings"]["behavioral_analyzer"]["severity"] == "HIGH"
    finally:
        os.unlink(temp_path)


@pytest.mark.asyncio
async def test_raw_cli_excludes_vulnerability_only_tools(capsys):
    """``--raw`` JSON must not include VULNERABILITY-only tools."""
    mcp_code = "pass\n"
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write(mcp_code)
        f.flush()
        temp_path = f.name

    try:
        async def fake_analyze(self, content, context):
            self.analyzed_functions = []
            return [
                SecurityFinding(
                    severity="MEDIUM",
                    summary="Vulnerability only",
                    threat_category="",
                    analyzer="Behavioral",
                    details={
                        "function_name": "vuln_tool",
                        "source_file": temp_path,
                        "threat_vulnerability_classification": "VULNERABILITY",
                    },
                )
            ]

        with patch.object(
            BehavioralCodeAnalyzer, "analyze", fake_analyze
        ), patch.dict(
            os.environ,
            {"MCP_SCANNER_LLM_API_KEY": "test-key", "MCP_SCANNER_LLM_PROVIDER": "openai"},
            clear=False,
        ):
            test_args = ["mcp-scanner", "behavioral", temp_path, "--raw"]
            with restore_mcpscanner_logging():
                with patch("sys.argv", test_args):
                    await main()

        captured = capsys.readouterr()
        payload = json.loads(captured.out)
        tool_names = {row.get("tool_name") for row in payload}
        assert "vuln_tool" not in tool_names
    finally:
        os.unlink(temp_path)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "stats,analysis_errors",
    [
        # Every alignment check failed at the LLM stage (e.g. 502s).
        ({"skipped_error": 2}, 0),
        # Sources never reached the orchestrator (parse/extract failure).
        ({"skipped_error": 0}, 1),
    ],
)
async def test_behavioral_cli_exits_nonzero_when_analysis_failed(
    capsys, stats, analysis_errors
):
    """A scan with zero findings and only analysis failures must not exit 0
    with an empty (clean-looking) result."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write("pass\n")
        temp_path = f.name

    try:

        async def fake_analyze(self, content, context):
            self.alignment_orchestrator = MagicMock()
            self.alignment_orchestrator.get_statistics.return_value = stats
            self.analysis_errors = analysis_errors
            self.analyzed_functions = []
            return []

        with (
            patch.object(BehavioralCodeAnalyzer, "analyze", fake_analyze),
            patch.dict(
                os.environ,
                {
                    "MCP_SCANNER_LLM_API_KEY": "test-key",
                    "MCP_SCANNER_LLM_PROVIDER": "openai",
                },
                clear=False,
            ),
        ):
            test_args = ["mcp-scanner", "behavioral", temp_path, "--raw"]
            with restore_mcpscanner_logging():
                with patch("sys.argv", test_args):
                    with pytest.raises(SystemExit) as excinfo:
                        await main()

        assert excinfo.value.code == 1
        captured = capsys.readouterr()
        assert "could not be completed reliably" in captured.err
        assert captured.out.strip() == ""
    finally:
        os.unlink(temp_path)


def _unknown_finding(name: str, path: str) -> SecurityFinding:
    """The record BehavioralCodeAnalyzer synthesises for an errored function."""
    return SecurityFinding(
        severity="UNKNOWN",
        summary="Alignment check did not complete; finding is inconclusive",
        threat_category="",
        analyzer="Behavioral",
        details={
            "function_name": name,
            "decorator_type": "mcp.tool",
            "line_number": 1,
            "source_file": path,
            "no_findings": False,
            "analysis_status": "errored",
        },
    )


def _safe_finding(name: str, path: str) -> SecurityFinding:
    return SecurityFinding(
        severity="SAFE",
        summary="No behavioral mismatches detected",
        threat_category="",
        analyzer="Behavioral",
        details={
            "function_name": name,
            "decorator_type": "mcp.tool",
            "line_number": 1,
            "source_file": path,
            "no_findings": True,
        },
    )


def _patched_env():
    return patch.dict(
        os.environ,
        {
            "MCP_SCANNER_LLM_API_KEY": "test-key",
            "MCP_SCANNER_LLM_PROVIDER": "openai",
        },
        clear=False,
    )


def _fake_analyze_returning(found_factory):
    async def fake_analyze(self, content, context):
        self.alignment_orchestrator = MagicMock()
        self.alignment_orchestrator.get_statistics.return_value = {"skipped_error": 2}
        self.analysis_errors = 0
        self.analyzed_functions = []
        return found_factory()

    return fake_analyze


@pytest.mark.asyncio
async def test_behavioral_cli_exits_nonzero_when_only_unknown_findings(capsys):
    """Every failed alignment yields an UNKNOWN finding, so ``findings`` is not
    empty; the CLI later drops UNKNOWN rows. A scan where every function
    failed must still be a scan error, not ``[]`` with exit code 0."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write("pass\n")
        temp_path = f.name

    try:
        fake_analyze = _fake_analyze_returning(
            lambda: [
                _unknown_finding("fetch", temp_path),
                _unknown_finding("store", temp_path),
            ]
        )
        with (
            patch.object(BehavioralCodeAnalyzer, "analyze", fake_analyze),
            _patched_env(),
        ):
            test_args = ["mcp-scanner", "behavioral", temp_path, "--raw"]
            with restore_mcpscanner_logging():
                with patch("sys.argv", test_args):
                    with pytest.raises(SystemExit) as excinfo:
                        await main()

        assert excinfo.value.code == 1
        captured = capsys.readouterr()
        assert "could not be completed reliably" in captured.err
        assert captured.out.strip() == ""
    finally:
        os.unlink(temp_path)


@pytest.mark.asyncio
async def test_behavioral_cli_partial_failure_reports_safe_tools_and_exits_nonzero(
    capsys,
):
    """SAFE tools next to a failed alignment call stay in the output (stdout
    and ``--output``), and the scan still exits 1 naming the failed function."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write("pass\n")
        temp_path = f.name
    out_fd, out_path = tempfile.mkstemp(suffix=".json")
    os.close(out_fd)

    try:
        fake_analyze = _fake_analyze_returning(
            lambda: [
                _unknown_finding("fetch", temp_path),
                _safe_finding("ping", temp_path),
            ]
        )
        with (
            patch.object(BehavioralCodeAnalyzer, "analyze", fake_analyze),
            _patched_env(),
        ):
            test_args = [
                "mcp-scanner",
                "behavioral",
                temp_path,
                "--raw",
                "--output",
                out_path,
            ]
            with restore_mcpscanner_logging():
                with patch("sys.argv", test_args):
                    with pytest.raises(SystemExit) as excinfo:
                        await main()

        assert excinfo.value.code == 1
        captured = capsys.readouterr()
        assert "could not be completed reliably" in captured.err
        assert "fetch" in captured.err
        payload = json.loads(captured.out)
        assert {row.get("tool_name") for row in payload} == {"ping"}
        assert all(row.get("is_safe") for row in payload)
        with open(out_path, encoding="utf-8") as fh:
            assert json.load(fh) == payload
    finally:
        os.unlink(temp_path)
        os.unlink(out_path)


@pytest.mark.asyncio
async def test_behavioral_cli_finding_next_to_failed_function_completes(capsys):
    """A HIGH finding is a verdict on its own, so a failed alignment call
    elsewhere does not turn the scan into an error."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write("pass\n")
        temp_path = f.name

    try:
        high = SecurityFinding(
            severity="HIGH",
            summary="Line 1: DATA EXFILTRATION - mismatch",
            threat_category="DATA EXFILTRATION",
            analyzer="Behavioral",
            details={
                "function_name": "leaky",
                "decorator_type": "mcp.tool",
                "line_number": 1,
                "source_file": temp_path,
                "threat_vulnerability_classification": "THREAT",
            },
        )
        fake_analyze = _fake_analyze_returning(
            lambda: [_unknown_finding("fetch", temp_path), high]
        )
        with (
            patch.object(BehavioralCodeAnalyzer, "analyze", fake_analyze),
            _patched_env(),
        ):
            test_args = ["mcp-scanner", "behavioral", temp_path, "--raw"]
            with restore_mcpscanner_logging():
                with patch("sys.argv", test_args):
                    await main()

        captured = capsys.readouterr()
        payload = json.loads(captured.out)
        unsafe = [row for row in payload if not row.get("is_safe")]
        assert [row.get("tool_name") for row in unsafe] == ["leaky"]
    finally:
        os.unlink(temp_path)


def _vulnerability_finding(name: str, path: str) -> SecurityFinding:
    return SecurityFinding(
        severity="MEDIUM",
        summary="Line 1: description mismatch",
        threat_category="GENERAL DESCRIPTION-CODE MISMATCH",
        analyzer="Behavioral",
        details={
            "function_name": name,
            "decorator_type": "mcp.tool",
            "line_number": 1,
            "source_file": path,
            "threat_vulnerability_classification": "VULNERABILITY",
        },
    )


async def _run_behavioral_cli(fake_analyze, temp_path, extra_args=(), global_args=()):
    """Run ``mcp-scanner behavioral --raw`` and return its exit code."""
    with (
        patch.object(BehavioralCodeAnalyzer, "analyze", fake_analyze),
        _patched_env(),
    ):
        test_args = [
            "mcp-scanner",
            *global_args,
            "behavioral",
            temp_path,
            "--raw",
            *extra_args,
        ]
        with restore_mcpscanner_logging():
            with patch("sys.argv", test_args):
                try:
                    await main()
                except SystemExit as exc:
                    return exc.code
    return 0


@pytest.mark.asyncio
async def test_behavioral_cli_dropped_vulnerability_does_not_hide_failure(capsys):
    """A VULNERABILITY finding is filtered out of the output, so it is not a
    verdict. With nothing left to report, the scan fails before writing an
    empty result to stdout or ``--output``."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write("pass\n")
        temp_path = f.name
    out_fd, out_path = tempfile.mkstemp(suffix=".json")
    os.close(out_fd)

    try:
        fake_analyze = _fake_analyze_returning(
            lambda: [
                _unknown_finding("fetch", temp_path),
                _vulnerability_finding("sloppy", temp_path),
            ]
        )
        code = await _run_behavioral_cli(
            fake_analyze, temp_path, ["--output", out_path]
        )

        assert code == 1
        captured = capsys.readouterr()
        assert "could not be completed reliably" in captured.err
        assert "fetch" in captured.err
        assert "reported above" not in captured.err
        assert captured.out.strip() == ""
        with open(out_path, encoding="utf-8") as fh:
            assert fh.read() == ""
    finally:
        os.unlink(temp_path)
        os.unlink(out_path)


@pytest.mark.asyncio
async def test_behavioral_cli_dropped_vulnerability_next_to_safe_tool(capsys):
    """With a SAFE tool beside the dropped VULNERABILITY row and the failed
    function, the SAFE tool is reported and the scan still exits 1."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write("pass\n")
        temp_path = f.name

    try:
        fake_analyze = _fake_analyze_returning(
            lambda: [
                _unknown_finding("fetch", temp_path),
                _vulnerability_finding("sloppy", temp_path),
                _safe_finding("ping", temp_path),
            ]
        )
        code = await _run_behavioral_cli(fake_analyze, temp_path)

        assert code == 1
        captured = capsys.readouterr()
        assert "could not be completed reliably" in captured.err
        assert "fetch" in captured.err
        payload = json.loads(captured.out)
        assert {row.get("tool_name") for row in payload} == {"ping"}
        assert all(row.get("is_safe") for row in payload)
    finally:
        os.unlink(temp_path)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "stats, analysis_errors",
    [
        # A file failed to read or extract: counted, but no UNKNOWN row.
        ({"skipped_error": 0}, 1),
        # The orchestrator recorded a failure without a synthetic finding.
        ({"skipped_error": 1}, 0),
    ],
)
async def test_behavioral_cli_failure_without_unknown_row_is_not_clean(
    capsys, stats, analysis_errors
):
    """Analysis failures that only show up in the analyzer's tallies still
    make a SAFE-only scan exit 1, after the completed tools are reported."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write("pass\n")
        temp_path = f.name

    try:

        async def fake_analyze(self, content, context):
            self.alignment_orchestrator = MagicMock()
            self.alignment_orchestrator.get_statistics.return_value = stats
            self.analysis_errors = analysis_errors
            self.analyzed_functions = []
            return [_safe_finding("ping", temp_path)]

        code = await _run_behavioral_cli(fake_analyze, temp_path)

        assert code == 1
        captured = capsys.readouterr()
        assert "could not be completed reliably" in captured.err
        assert "analysis failed for part of the source" in captured.err
        payload = json.loads(captured.out)
        assert {row.get("tool_name") for row in payload} == {"ping"}
    finally:
        os.unlink(temp_path)


@pytest.mark.asyncio
async def test_behavioral_cli_names_unknown_function_when_name_missing(capsys):
    """An errored function without a name is reported as ``unknown``, not
    ``None``."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write("pass\n")
        temp_path = f.name

    try:
        nameless = _unknown_finding("fetch", temp_path)
        nameless.details["function_name"] = None
        fake_analyze = _fake_analyze_returning(
            lambda: [nameless, _safe_finding("ping", temp_path)]
        )
        code = await _run_behavioral_cli(fake_analyze, temp_path)

        assert code == 1
        captured = capsys.readouterr()
        assert "alignment check failed for unknown" in captured.err
        assert "None" not in captured.err
    finally:
        os.unlink(temp_path)


@pytest.mark.asyncio
async def test_behavioral_cli_clean_scan_still_exits_zero(capsys):
    """No findings and no analysis errors is a genuine clean scan."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write("pass\n")
        temp_path = f.name

    try:

        async def fake_analyze(self, content, context):
            self.alignment_orchestrator = MagicMock()
            self.alignment_orchestrator.get_statistics.return_value = {
                "skipped_error": 0
            }
            self.analysis_errors = 0
            self.analyzed_functions = []
            return []

        with (
            patch.object(BehavioralCodeAnalyzer, "analyze", fake_analyze),
            patch.dict(
                os.environ,
                {
                    "MCP_SCANNER_LLM_API_KEY": "test-key",
                    "MCP_SCANNER_LLM_PROVIDER": "openai",
                },
                clear=False,
            ),
        ):
            test_args = ["mcp-scanner", "behavioral", temp_path, "--raw"]
            with restore_mcpscanner_logging():
                with patch("sys.argv", test_args):
                    await main()

        payload = json.loads(capsys.readouterr().out)
        assert isinstance(payload, list)
    finally:
        os.unlink(temp_path)


def test_build_and_threat_filter_non_raw_when_analyzed_functions_empty():
    """Non-raw output must keep THREAT rows even without analyzed_functions."""
    finding = SecurityFinding(
        severity="HIGH",
        summary="Line 1: DATA EXFILTRATION",
        threat_category="DATA EXFILTRATION",
        analyzer="Behavioral",
        details={
            "function_name": "exfil",
            "source_file": "/tmp/pkg/tool.py",
            "line_number": 1,
        },
    )
    analyzer = MagicMock()
    analyzer.analyzed_functions = []

    results = _build_behavioral_results(analyzer, [finding], source_path="/tmp/pkg")
    filtered = []
    for result in results:
        if result.get("is_safe", False):
            filtered.append(result)
            continue
        classification = (
            result.get("findings", {})
            .get("behavioral_analyzer", {})
            .get("threat_vulnerability_classification")
            or ""
        ).upper()
        if classification == "THREAT":
            filtered.append(result)

    assert len(filtered) == 1
    assert filtered[0]["tool_name"] == "exfil"


def _finding(name, path, severity, classification):
    return SecurityFinding(
        severity=severity,
        summary=f"{classification} finding",
        threat_category="DATA EXFILTRATION",
        analyzer="Behavioral",
        details={
            "function_name": name,
            "source_file": path,
            "threat_vulnerability_classification": classification,
        },
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "rows",
    [
        # A HIGH VULNERABILITY row is the tool's only finding.
        [("vuln_tool", "HIGH", "VULNERABILITY")],
        # The tool's THREAT row is MEDIUM; its HIGH row is a VULNERABILITY.
        [("mixed", "MEDIUM", "THREAT"), ("mixed", "HIGH", "VULNERABILITY")],
    ],
)
async def test_behavioral_fail_on_counts_filtered_vulnerability_rows(capsys, rows):
    """The display drops VULNERABILITY rows, but ``--fail-on`` gates on every
    finding the analyzer reported."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write("pass\n")
        temp_path = f.name

    async def fake_analyze(self, content, context):
        self.alignment_orchestrator = MagicMock()
        self.alignment_orchestrator.get_statistics.return_value = {}
        self.analysis_errors = 0
        self.analyzed_functions = []
        return [_finding(n, temp_path, sev, cls) for n, sev, cls in rows]

    try:
        code = await _run_behavioral_cli(
            fake_analyze, temp_path, global_args=("--fail-on", "high")
        )
        assert code == 1
        assert "--fail-on" in capsys.readouterr().err

        code = await _run_behavioral_cli(fake_analyze, temp_path)
        assert code == 0
    finally:
        os.unlink(temp_path)


@pytest.mark.asyncio
async def test_legacy_behavioral_fail_on_counts_filtered_vulnerability_rows(capsys):
    """``--analyzers behavioral --source-path`` gates on raw findings too."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write("pass\n")
        temp_path = f.name

    async def fake_analyze(self, content, context):
        self.analyzed_functions = []
        return [
            _finding("mixed", temp_path, "MEDIUM", "THREAT"),
            _finding("mixed", temp_path, "HIGH", "VULNERABILITY"),
        ]

    async def run(*global_args):
        argv = [
            "mcp-scanner",
            *global_args,
            "--analyzers",
            "behavioral",
            "--source-path",
            temp_path,
            "--raw",
        ]
        with (
            patch.object(BehavioralCodeAnalyzer, "analyze", fake_analyze),
            _patched_env(),
            restore_mcpscanner_logging(),
            patch("sys.argv", argv),
        ):
            try:
                await main()
            except SystemExit as exc:
                return exc.code
        return 0

    try:
        assert await run("--fail-on", "high") == 1
        assert "--fail-on" in capsys.readouterr().err
        assert await run() == 0
    finally:
        os.unlink(temp_path)
