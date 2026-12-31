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

import pytest
from unittest.mock import Mock, patch, mock_open
from typing import List, Dict, Any

from mcpscanner.core.report_generator import ReportGenerator, results_to_json
from mcpscanner.core.result import ToolScanResult, PromptScanResult, ResourceScanResult
from mcpscanner.core.analyzers.base import SecurityFinding
from mcpscanner.core.models import OutputFormat, SeverityFilter
from mcpscanner.config.constants import SeverityLevel


def convert_scan_results_to_dict(scan_results):
    """Convert ScanResult objects to dictionary format expected by ReportGenerator."""
    dict_results = []
    for result in scan_results:
        # Group findings by analyzer
        findings_by_analyzer = {}
        for finding in result.findings:
            analyzer_key = finding.analyzer.lower() + "_analyzer"
            if analyzer_key not in findings_by_analyzer:
                findings_by_analyzer[analyzer_key] = {
                    "severity": "SAFE",
                    "threat_names": [],
                    "threat_summary": "N/A",
                    "total_findings": 0,
                    "findings": [],
                }

            findings_by_analyzer[analyzer_key]["threat_names"].append(
                finding.threat_category
            )
            findings_by_analyzer[analyzer_key]["total_findings"] += 1
            findings_by_analyzer[analyzer_key]["findings"].append(
                {
                    "severity": finding.severity,
                    "message": finding.summary,
                    "analyzer": finding.analyzer,
                    "threat_category": finding.threat_category,
                    "details": finding.details,
                }
            )

            # Update overall severity
            if finding.severity in ["CRITICAL", "HIGH"]:
                findings_by_analyzer[analyzer_key]["severity"] = "HIGH"
            elif (
                finding.severity == "MEDIUM"
                and findings_by_analyzer[analyzer_key]["severity"] == "SAFE"
            ):
                findings_by_analyzer[analyzer_key]["severity"] = "MEDIUM"

        dict_result = {
            "tool_name": result.tool_name,
            "status": result.status,
            "findings": findings_by_analyzer,
            "is_safe": result.is_safe,
        }
        dict_results.append(dict_result)

    return dict_results


class TestReportGenerator:
    """Test cases for ReportGenerator class."""

    def test_report_generator_creation_with_results(self):
        """Test creating ReportGenerator with scan results."""
        findings = [
            SecurityFinding(SeverityLevel.HIGH, "Test finding", "YARA", "test_category")
        ]
        results = [
            ToolScanResult(
                "tool1", "Tool 1 description", "completed", ["YARA"], findings
            )
        ]
        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }

        generator = ReportGenerator(scan_data)

        assert generator.scan_results == dict_results
        assert len(generator.scan_results) == 1

    def test_report_generator_creation_empty_results(self):
        """Test creating ReportGenerator with empty results."""
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": [],
            "requested_analyzers": [],
        }
        generator = ReportGenerator(scan_data)

        assert generator.scan_results == []
        assert len(generator.scan_results) == 0

    def test_report_generator_format_output_summary(self):
        """Test formatting output as summary."""
        findings = [
            SecurityFinding(
                SeverityLevel.HIGH, "High severity finding", "YARA", "test_category"
            )
        ]
        results = [
            ToolScanResult(
                "tool1", "Tool 1 description", "completed", ["YARA"], findings
            ),
            ToolScanResult("tool2", "Tool 2 description", "completed", [], []),
        ]

        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)
        output = generator.format_output(OutputFormat.SUMMARY)

        assert "=== MCP Scanner Results Summary ===" in output
        assert "Total tools scanned: 2" in output
        assert "Safe items: 1" in output
        assert "Unsafe items: 1" in output

    def test_report_generator_format_output_detailed(self):
        """Test formatting output as detailed."""
        findings = [
            SecurityFinding(
                SeverityLevel.MEDIUM, "Medium severity finding", "YARA", "test_category"
            )
        ]
        results = [
            ToolScanResult(
                "test_tool", "Test tool description", "completed", ["YARA"], findings
            )
        ]

        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)
        output = generator.format_output(OutputFormat.DETAILED)

        assert "=== MCP Scanner Detailed Results ===" in output
        assert "Tool 1: test_tool" in output
        assert "Status: completed" in output
        assert "Safe: No" in output
        assert "yara_analyzer" in output
        assert "MEDIUM" in output

    def test_report_generator_format_output_table(self):
        """Test formatting output as table."""
        findings = [
            SecurityFinding(
                SeverityLevel.LOW, "Low severity finding", "API", "test_category"
            )
        ]
        results = [
            ToolScanResult(
                "table_tool", "Table tool description", "completed", ["API"], findings
            )
        ]

        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)
        output = generator.format_output(OutputFormat.TABLE)

        assert "Tool Name" in output
        assert "Status" in output
        assert "SAFE" in output
        assert "API" in output
        assert "table_tool" in output

    def test_report_generator_format_output_by_tool(self):
        """Test formatting output by tool."""
        findings1 = [
            SecurityFinding(SeverityLevel.HIGH, "Finding 1", "YARA", "test_category")
        ]
        findings2 = [
            SecurityFinding(SeverityLevel.MEDIUM, "Finding 2", "API", "test_category")
        ]
        results = [
            ToolScanResult(
                "tool1", "Tool 1 description", "completed", ["YARA"], findings1
            ),
            ToolScanResult(
                "tool2", "Tool 2 description", "completed", ["API"], findings2
            ),
        ]

        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)
        output = generator.format_output(OutputFormat.BY_TOOL)

        assert "=== Results by Tool ===" in output
        assert "tool1" in output
        assert "tool2" in output
        assert "yara_analyzer" in output
        assert "api_analyzer" in output

    def test_report_generator_format_output_by_analyzer(self):
        """Test formatting output by analyzer."""
        findings = [
            SecurityFinding(
                SeverityLevel.HIGH, "YARA finding", "YARA", "test_category"
            ),
            SecurityFinding(
                SeverityLevel.MEDIUM, "API finding", "API", "test_category"
            ),
            SecurityFinding(
                SeverityLevel.LOW, "Another YARA finding", "YARA", "test_category"
            ),
        ]
        results = [
            ToolScanResult(
                "test_tool",
                "Test tool description",
                "completed",
                ["YARA", "API"],
                findings,
            )
        ]

        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)
        output = generator.format_output(OutputFormat.BY_ANALYZER)

        assert "=== Results by Analyzer ===" in output
        assert "YARA ANALYZER" in output
        assert "API ANALYZER" in output

    def test_report_generator_format_output_raw(self):
        """Test formatting output as raw."""
        findings = [
            SecurityFinding(SeverityLevel.HIGH, "High finding", "LLM", "test_category")
        ]
        results = [
            ToolScanResult(
                "raw_tool", "Raw tool description", "completed", ["LLM"], findings
            )
        ]

        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)
        output = generator.format_output(OutputFormat.RAW)

        # Raw format should return the results as-is or JSON
        assert isinstance(output, (str, list, dict))

    def test_report_generator_with_severity_filter_high(self):
        """Test ReportGenerator with HIGH severity filter."""
        findings = [
            SecurityFinding(SeverityLevel.LOW, "Low finding", "YARA", "test_category"),
            SecurityFinding(SeverityLevel.HIGH, "High finding", "API", "test_category"),
            SecurityFinding(SeverityLevel.HIGH, "High finding", "LLM", "test_category"),
        ]
        results = [
            ToolScanResult(
                "filtered_tool",
                "Filtered tool description",
                "completed",
                ["API", "LLM"],
                findings,
            )
        ]

        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)
        output = generator.format_output(
            OutputFormat.DETAILED, severity_filter=SeverityFilter.HIGH
        )

        assert "HIGH" in output
        assert "api_analyzer" in output
        assert "yara_analyzer" not in output

    def test_report_generator_with_severity_filter_medium_and_above(self):
        """Test ReportGenerator with MEDIUM_AND_ABOVE severity filter."""
        findings = [
            SecurityFinding(SeverityLevel.LOW, "Low finding", "YARA", "test_category"),
            SecurityFinding(
                SeverityLevel.MEDIUM, "Medium finding", "API", "test_category"
            ),
            SecurityFinding(SeverityLevel.HIGH, "High finding", "LLM", "test_category"),
        ]
        results = [
            ToolScanResult(
                "filtered_tool",
                "Filtered tool description",
                "completed",
                ["API", "LLM"],
                findings,
            )
        ]

        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)
        output = generator.format_output(
            OutputFormat.DETAILED, severity_filter=SeverityFilter.MEDIUM
        )

        assert "MEDIUM" in output
        assert "api_analyzer" in output
        assert "yara_analyzer" not in output

    def test_report_generator_with_analyzer_filter(self):
        """Test ReportGenerator with analyzer filter."""
        findings = [
            SecurityFinding(
                SeverityLevel.HIGH, "YARA finding", "YARA", "test_category"
            ),
            SecurityFinding(
                SeverityLevel.MEDIUM, "API finding", "API", "test_category"
            ),
            SecurityFinding(SeverityLevel.LOW, "LLM finding", "LLM", "test_category"),
        ]
        results = [
            ToolScanResult(
                "filtered_tool",
                "Filtered tool description",
                "completed",
                ["API", "LLM"],
                findings,
            )
        ]

        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)
        output = generator.format_output(
            OutputFormat.DETAILED, analyzer_filter="yara_analyzer"
        )

        assert "yara_analyzer" in output
        assert "api_analyzer" not in output
        assert "llm_analyzer" not in output

    def test_report_generator_with_tool_filter(self):
        """Test ReportGenerator with tool filter."""
        findings1 = [
            SecurityFinding(SeverityLevel.HIGH, "Finding 1", "YARA", "test_category")
        ]
        findings2 = [
            SecurityFinding(SeverityLevel.MEDIUM, "Finding 2", "API", "test_category")
        ]
        results = [
            ToolScanResult(
                "target_tool",
                "Target tool description",
                "completed",
                ["YARA"],
                findings1,
            ),
            ToolScanResult(
                "other_tool", "Other tool description", "completed", ["API"], findings2
            ),
        ]

        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)
        output = generator.format_output(
            OutputFormat.DETAILED, tool_filter="target_tool"
        )

        assert "target_tool" in output
        assert "yara_analyzer" in output
        assert "other_tool" not in output

    def test_report_generator_hide_safe_tools(self):
        """Test ReportGenerator with hide_safe option."""
        findings = [
            SecurityFinding(
                SeverityLevel.HIGH, "Unsafe finding", "YARA", "test_category"
            )
        ]
        results = [
            ToolScanResult(
                "unsafe_tool",
                "Unsafe tool description",
                "completed",
                ["YARA"],
                findings,
            ),
            ToolScanResult("safe_tool", "Safe tool description", "completed", [], []),
        ]

        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)
        output = generator.format_output(OutputFormat.DETAILED, show_safe=False)

        assert "unsafe_tool" in output
        # Check that only unsafe_tool appears, not safe_tool
        assert "Tool 1: unsafe_tool" in output
        assert "Tool 2:" not in output  # Safe tool should not appear as Tool 2

    def test_report_generator_show_statistics(self):
        """Test ReportGenerator with statistics enabled."""
        findings = [
            SecurityFinding(
                SeverityLevel.HIGH, "High finding", "YARA", "test_category"
            ),
            SecurityFinding(
                SeverityLevel.MEDIUM, "Medium finding", "API", "test_category"
            ),
        ]
        results = [
            ToolScanResult(
                "stats_tool",
                "Stats tool description",
                "completed",
                ["YARA", "API"],
                findings,
            )
        ]

        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)
        output = generator.format_output(OutputFormat.SUMMARY)

        assert "Statistics" in output or "stats" in output.lower()


def test_table_does_not_truncate_unknown_severity():
    """An analyzer that failed shows UNKNOWN in its column and in the overall
    severity column, not the truncated UNKNOW."""
    data = {
        "server_url": "http://localhost:8000/mcp",
        "requested_analyzers": ["yara", "llm"],
        "scan_results": [
            {
                "tool_name": "failed_llm",
                "status": "completed",
                "is_safe": False,
                "findings": {
                    "yara_analyzer": {"severity": "UNKNOWN", "total_findings": 0},
                    "llm_analyzer": {
                        "severity": "UNKNOWN",
                        "total_findings": 0,
                        "status": "error",
                    },
                },
            },
            {
                "tool_name": "medium_tool",
                "status": "completed",
                "is_safe": False,
                "findings": {
                    "yara_analyzer": {"severity": "MEDIUM", "total_findings": 1},
                },
            },
        ],
    }

    output = ReportGenerator(data).format_output(OutputFormat.TABLE)
    rows = output.splitlines()
    failed_row = next(row for row in rows if "failed_llm" in row)
    medium_row = next(row for row in rows if "medium_tool" in row)

    assert failed_row.split()[-3:] == ["UNKNOWN", "🟣", "UNKNOWN"]
    assert medium_row.split()[-3:] == ["N/A", "🟠", "MEDIUM"]


class TestResultsToJson:
    """Test cases for results_to_json function."""

    @pytest.mark.asyncio
    async def test_results_to_json_valid_results(self):
        """Test converting valid results to JSON."""
        findings = [
            SecurityFinding(
                SeverityLevel.HIGH,
                "High finding",
                "YARA",
                "test_category",
                {"rule": "test_rule"},
            )
        ]
        results = [
            ToolScanResult(
                "tool1", "Tool 1 description", "completed", ["YARA"], findings
            ),
            ToolScanResult("tool2", "Tool 2 description", "completed", [], []),
        ]

        json_results = await results_to_json(results)

        assert len(json_results) == 2
        assert json_results[0]["tool_name"] == "tool1"
        assert json_results[0]["status"] == "completed"
        assert json_results[0]["is_safe"] is False
        assert len(json_results[0]["findings"]) == 1

        assert json_results[1]["tool_name"] == "tool2"
        assert json_results[1]["is_safe"] is True
        assert len(json_results[1]["findings"]) == 0

    @pytest.mark.asyncio
    async def test_results_to_json_empty_results(self):
        """Test converting empty results to JSON."""
        json_results = await results_to_json([])
        assert json_results == []

    @pytest.mark.asyncio
    async def test_results_to_json_with_error(self):
        """Test converting results with error to JSON."""
        result = ToolScanResult(
            "failed_tool", "Failed tool description", "failed", [], []
        )
        json_results = await results_to_json([result])

        assert len(json_results) == 1
        assert json_results[0]["status"] == "failed"

    @pytest.mark.asyncio
    async def test_results_to_json_preserves_all_findings_per_analyzer(self):
        """Multiple findings from one analyzer must all be preserved.

        Regression for the readiness analyzer (and any analyzer emitting many
        findings per tool): the aggregated fields only keep the first summary,
        so ``detailed_findings`` must carry every individual finding.
        """
        findings = [
            SecurityFinding(
                SeverityLevel.HIGH,
                "Tool does not specify a timeout",
                "READINESS",
                "MISSING_TIMEOUT_GUARD",
                {"rule_id": "HEUR-001", "recommendation": "Add a timeout field"},
            ),
            SecurityFinding(
                SeverityLevel.MEDIUM,
                "Unsafe retry loop detected",
                "READINESS",
                "UNSAFE_RETRY_LOOP",
                {"rule_id": "HEUR-003", "recommendation": "Cap the retries"},
            ),
            SecurityFinding(
                SeverityLevel.LOW,
                "Missing error schema",
                "READINESS",
                "MISSING_ERROR_SCHEMA",
                {"rule_id": "HEUR-006"},
            ),
        ]
        result = ToolScanResult(
            "appscan_get_apps", "desc", "completed", ["READINESS"], findings
        )

        json_results = await results_to_json([result])

        data = json_results[0]["findings"]["readiness_analyzer"]
        assert data["total_findings"] == 3
        detailed = data["detailed_findings"]
        assert len(detailed) == 3

        rule_ids = {df["details"].get("rule_id") for df in detailed}
        assert rule_ids == {"HEUR-001", "HEUR-003", "HEUR-006"}

        summaries = {df["summary"] for df in detailed}
        assert "Unsafe retry loop detected" in summaries
        assert "Missing error schema" in summaries

        # Aggregated severity must reflect the highest individual finding.
        assert data["severity"] == "HIGH"

    @pytest.mark.asyncio
    async def test_detailed_format_renders_all_individual_findings(self):
        """--format detailed must surface every finding, not just the first."""
        findings = [
            SecurityFinding(
                SeverityLevel.HIGH,
                "Tool does not specify a timeout",
                "READINESS",
                "MISSING_TIMEOUT_GUARD",
                {"rule_id": "HEUR-001", "recommendation": "Add a timeout field"},
            ),
            SecurityFinding(
                SeverityLevel.MEDIUM,
                "Unsafe retry loop detected",
                "READINESS",
                "UNSAFE_RETRY_LOOP",
                {"rule_id": "HEUR-003"},
            ),
        ]
        result = ToolScanResult(
            "appscan_get_apps", "desc", "completed", ["READINESS"], findings
        )

        json_results = await results_to_json([result])
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": json_results,
            "requested_analyzers": ["readiness"],
        }
        output = ReportGenerator(scan_data).format_output(OutputFormat.DETAILED)

        assert "Individual Findings (2):" in output
        # Both rule ids and the second finding's summary (previously hidden)
        # must now be visible.
        assert "HEUR-001" in output
        assert "HEUR-003" in output
        assert "Unsafe retry loop detected" in output
        assert "Add a timeout field" in output

    @pytest.mark.asyncio
    async def test_results_to_json_finding_serialization(self):
        """Test that findings are properly serialized."""
        finding = SecurityFinding(
            SeverityLevel.HIGH,
            "High API issue",
            "API",
            "test_category",
            {
                "endpoint": "/api/v1/data",
                "method": "POST",
                "threat_type": "test_category",
            },
        )
        result = ToolScanResult(
            "api_tool", "API tool description", "completed", ["API"], [finding]
        )

        json_results = await results_to_json([result])

        # Check the structure - findings are grouped by analyzer
        assert "api_analyzer" in json_results[0]["findings"]
        api_findings = json_results[0]["findings"]["api_analyzer"]
        assert api_findings["severity"] == "HIGH"
        assert api_findings["total_findings"] == 1
        assert "test_category" in api_findings["threat_names"]

    @pytest.mark.asyncio
    async def test_results_to_json_keeps_info_severity(self):
        """An analyzer whose only findings are INFO is INFO, not SAFE, so
        --severity-filter info and the severity views can list it."""
        finding = SecurityFinding(
            "INFO",
            "Missing timeout hint",
            "READINESS",
            "readiness",
            {"threat_type": "readiness"},
        )
        result = ToolScanResult(
            "info_tool", "Info tool", "completed", ["READINESS"], [finding]
        )

        json_results = await results_to_json([result])

        readiness = json_results[0]["findings"]["readiness_analyzer"]
        assert readiness["severity"] == "INFO"
        assert readiness["total_findings"] == 1

        output = ReportGenerator({"scan_results": json_results}).format_output(
            OutputFormat.SUMMARY, severity_filter=SeverityFilter.INFO
        )
        assert "info_tool" in output

    @pytest.mark.asyncio
    async def test_results_to_json_rolls_up_highest_severity(self):
        """The analyzer severity is the highest of its findings, in any order."""
        findings = [
            SecurityFinding(level, f"{level} finding", "YARA", "cat", {})
            for level in ("INFO", "MEDIUM", "LOW", "INFO")
        ]
        result = ToolScanResult("tool", "Tool", "completed", ["YARA"], findings)

        json_results = await results_to_json([result])

        assert json_results[0]["findings"]["yara_analyzer"]["severity"] == "MEDIUM"


class TestReportGeneratorNegativeFlows:
    """Test negative flows and edge cases for ReportGenerator."""

    def test_report_generator_none_results(self):
        """Test ReportGenerator with None results."""
        with pytest.raises(AttributeError):
            ReportGenerator(None)

    def test_report_generator_invalid_output_format(self):
        """Test ReportGenerator with invalid output format."""
        results = [ToolScanResult("tool", "Tool description", "completed", [], [])]
        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)

        # Test that invalid format either raises an exception or returns a string
        try:
            output = generator.format_output("invalid_format")
            # If no exception, verify it returns a string (graceful handling)
            assert isinstance(output, str)
        except (ValueError, AttributeError, TypeError):
            # Exception is also acceptable behavior
            pass

    def test_report_generator_empty_tool_name(self):
        """Test ReportGenerator with empty tool name."""
        results = [ToolScanResult("", "Empty tool description", "completed", [], [])]
        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)

        output = generator.format_output(OutputFormat.SUMMARY)
        assert isinstance(output, str)

    def test_report_generator_none_finding_message(self):
        """Test ReportGenerator with None finding message."""
        finding = SecurityFinding(SeverityLevel.HIGH, None, "YARA", "test_category")
        results = [
            ToolScanResult("tool", "Tool description", "completed", ["YARA"], [finding])
        ]
        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)

        output = generator.format_output(OutputFormat.DETAILED)
        assert isinstance(output, str)

    def test_report_generator_invalid_severity_filter(self):
        """Test ReportGenerator with invalid severity filter."""
        results = [ToolScanResult("tool", "Tool description", "completed", [], [])]
        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)

        # Test that invalid severity filter either raises an exception or handles gracefully
        try:
            output = generator.format_output(
                OutputFormat.SUMMARY, severity_filter="invalid_filter"
            )
            # If no exception, verify it returns a string (graceful handling)
            assert isinstance(output, str)
        except (ValueError, AttributeError, TypeError):
            # Exception is also acceptable behavior
            pass

    def test_report_generator_nonexistent_analyzer_filter(self):
        """Test ReportGenerator with nonexistent analyzer filter."""
        findings = [
            SecurityFinding(SeverityLevel.HIGH, "Finding", "YARA", "test_category")
        ]
        results = [
            ToolScanResult(
                "nonexistent_tool_filter_tool",
                "Tool description",
                "completed",
                ["YARA"],
                findings,
            )
        ]
        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)

        output = generator.format_output(
            OutputFormat.DETAILED, analyzer_filter="NONEXISTENT"
        )

        # Should return empty or minimal output
        assert isinstance(output, str)
        assert "Finding" not in output

    def test_report_generator_nonexistent_tool_filter(self):
        """Test ReportGenerator with nonexistent tool filter."""
        findings = [
            SecurityFinding(SeverityLevel.HIGH, "Finding", "YARA", "test_category")
        ]
        results = [
            ToolScanResult(
                "existing_tool",
                "Existing tool description",
                "completed",
                ["YARA"],
                findings,
            )
        ]
        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)

        output = generator.format_output(
            OutputFormat.DETAILED, tool_filter="nonexistent_tool"
        )

        # Should return empty or minimal output
        assert isinstance(output, str)
        assert "existing_tool" not in output

    def test_report_generator_malformed_finding_details(self):
        """Test ReportGenerator with malformed finding details."""
        finding = SecurityFinding(
            SeverityLevel.HIGH,
            "Finding with bad details",
            "YARA",
            "test_category",
            {"nested": {"deeply": {"malformed": None}}},
        )
        results = [
            ToolScanResult("tool", "Tool description", "completed", ["YARA"], [finding])
        ]
        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)

        output = generator.format_output(OutputFormat.DETAILED)
        assert isinstance(output, str)

    @pytest.mark.asyncio
    async def test_results_to_json_malformed_result(self):
        """Test results_to_json with malformed result."""
        # Create a result with invalid data
        result = ToolScanResult("tool", "Tool description", "completed", [], [])
        result.tool_name = None  # Force invalid state

        # Test that malformed result either raises an exception or handles gracefully
        try:
            json_results = await results_to_json([result])
            # If no exception, verify it returns a list (graceful handling)
            assert isinstance(json_results, list)
        except (TypeError, AttributeError):
            # Exception is also acceptable behavior
            pass

    @pytest.mark.asyncio
    async def test_results_to_json_circular_reference(self):
        """Test results_to_json with circular reference in details."""
        circular_dict = {"key": "value"}
        circular_dict["self"] = circular_dict

        finding = SecurityFinding(
            SeverityLevel.HIGH, "Circular ref", "YARA", "test_category", circular_dict
        )
        result = ToolScanResult(
            "tool", "Tool description", "completed", ["YARA"], [finding]
        )

        # Should handle circular reference gracefully or raise appropriate error
        try:
            json_results = await results_to_json([result])
            # If it succeeds, verify it's handled properly
            assert isinstance(json_results, list)
        except (ValueError, RecursionError):
            # Expected behavior for circular references
            pass

    def test_report_generator_extremely_long_tool_name(self):
        """Test ReportGenerator with extremely long tool name."""
        long_name = "a" * 10000
        results = [
            ToolScanResult(long_name, "Long name tool description", "completed", [], [])
        ]
        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)

        output = generator.format_output(OutputFormat.DETAILED)
        assert isinstance(output, str)
        assert long_name in output

    def test_report_generator_special_characters_in_names(self):
        """Test ReportGenerator with special characters in names."""
        special_name = "tool!@#$%^&*()_+-={}[]|\\:;\"'<>?,./"
        findings = [
            SecurityFinding(
                SeverityLevel.HIGH, "Special chars", "YARA!@#", "test_category"
            )
        ]
        results = [
            ToolScanResult(
                special_name,
                "Special name tool description",
                "completed",
                ["YARA!@#"],
                findings,
            )
        ]
        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)

        output = generator.format_output(OutputFormat.DETAILED)
        assert isinstance(output, str)

    def test_report_generator_unicode_characters(self):
        """Test ReportGenerator with Unicode characters."""
        unicode_name = "tool_测试_🔍_αβγ"
        findings = [
            SecurityFinding(
                SeverityLevel.HIGH,
                "Unicode message: 测试🔍αβγ",
                "YARA",
                "test_category",
            )
        ]
        results = [
            ToolScanResult(
                unicode_name,
                "Unicode name tool description",
                "completed",
                ["YARA"],
                findings,
            )
        ]
        dict_results = convert_scan_results_to_dict(results)
        scan_data = {
            "server_url": "http://test-server.com",
            "scan_results": dict_results,
            "requested_analyzers": ["yara", "api", "llm"],
        }
        generator = ReportGenerator(scan_data)

        output = generator.format_output(OutputFormat.DETAILED)
        assert isinstance(output, str)
        assert unicode_name in output


class TestPromptAndResourceResults:
    """Test cases for PromptScanResult and ResourceScanResult."""

    @pytest.mark.asyncio
    async def test_results_to_json_with_prompt_results(self):
        """Test converting prompt results to JSON."""
        findings = [
            SecurityFinding(
                SeverityLevel.HIGH,
                "Prompt injection detected",
                "LLM",
                "PROMPT_INJECTION",
            )
        ]
        results = [
            PromptScanResult(
                "malicious_prompt",
                "A prompt that attempts injection",
                "completed",
                ["LLM"],
                findings,
            ),
            PromptScanResult("safe_prompt", "A safe prompt", "completed", [], []),
        ]

        json_results = await results_to_json(results)

        assert len(json_results) == 2
        assert json_results[0]["prompt_name"] == "malicious_prompt"
        assert (
            json_results[0]["prompt_description"] == "A prompt that attempts injection"
        )
        assert json_results[0]["item_type"] == "prompt"
        assert json_results[0]["status"] == "completed"
        assert json_results[0]["is_safe"] is False

        assert json_results[1]["prompt_name"] == "safe_prompt"
        assert json_results[1]["item_type"] == "prompt"
        assert json_results[1]["is_safe"] is True

    @pytest.mark.asyncio
    async def test_results_to_json_with_resource_results(self):
        """Test converting resource results to JSON."""
        findings = [
            SecurityFinding(
                SeverityLevel.MEDIUM,
                "Suspicious content detected",
                "LLM",
                "DATA_EXFILTRATION",
            )
        ]
        results = [
            ResourceScanResult(
                "file://test/malicious.html",
                "malicious.html",
                "text/html",
                "completed",
                ["LLM"],
                findings,
            ),
            ResourceScanResult(
                "file://test/safe.txt", "safe.txt", "text/plain", "completed", [], []
            ),
        ]

        json_results = await results_to_json(results)

        assert len(json_results) == 2
        assert json_results[0]["resource_uri"] == "file://test/malicious.html"
        assert json_results[0]["resource_name"] == "malicious.html"
        assert json_results[0]["resource_mime_type"] == "text/html"
        assert json_results[0]["item_type"] == "resource"
        assert json_results[0]["status"] == "completed"
        assert json_results[0]["is_safe"] is False

        assert json_results[1]["resource_uri"] == "file://test/safe.txt"
        assert json_results[1]["item_type"] == "resource"
        assert json_results[1]["is_safe"] is True

    @pytest.mark.asyncio
    async def test_results_to_json_mixed_types(self):
        """Test converting mixed tool, prompt, and resource results to JSON."""
        tool_finding = SecurityFinding(
            SeverityLevel.HIGH, "Tool issue", "YARA", "CODE_EXECUTION"
        )
        prompt_finding = SecurityFinding(
            SeverityLevel.MEDIUM, "Prompt issue", "LLM", "PROMPT_INJECTION"
        )
        resource_finding = SecurityFinding(
            SeverityLevel.LOW, "Resource issue", "LLM", "DATA_EXFILTRATION"
        )

        results = [
            ToolScanResult(
                "test_tool", "Test tool", "completed", ["YARA"], [tool_finding]
            ),
            PromptScanResult(
                "test_prompt", "Test prompt", "completed", ["LLM"], [prompt_finding]
            ),
            ResourceScanResult(
                "file://test.txt",
                "test.txt",
                "text/plain",
                "completed",
                ["LLM"],
                [resource_finding],
            ),
        ]

        json_results = await results_to_json(results)

        assert len(json_results) == 3

        # Check tool result
        assert json_results[0]["item_type"] == "tool"
        assert json_results[0]["tool_name"] == "test_tool"
        assert "tool_description" in json_results[0]

        # Check prompt result
        assert json_results[1]["item_type"] == "prompt"
        assert json_results[1]["prompt_name"] == "test_prompt"
        assert "prompt_description" in json_results[1]

        # Check resource result
        assert json_results[2]["item_type"] == "resource"
        assert json_results[2]["resource_uri"] == "file://test.txt"
        assert json_results[2]["resource_name"] == "test.txt"
        assert json_results[2]["resource_mime_type"] == "text/plain"


@pytest.mark.parametrize(
    "format_type",
    [
        OutputFormat.SUMMARY,
        OutputFormat.DETAILED,
        OutputFormat.BY_TOOL,
        OutputFormat.BY_ANALYZER,
        OutputFormat.BY_SEVERITY,
        OutputFormat.TABLE,
    ],
)
def test_severity_filter_keeps_failed_scan_visible(format_type):
    report = ReportGenerator(
        {
            "server_url": "local",
            "scan_results": [
                {
                    "tool_name": "failed_tool",
                    "status": "failed",
                    "is_safe": None,
                    "analyzer_errors": [
                        {
                            "analyzer": "YARA",
                            "content_type": "description",
                            "message": "RuntimeError during analysis",
                        }
                    ],
                    "findings": {
                        "yara_analyzer": {
                            "severity": "UNKNOWN",
                            "total_findings": 0,
                            "status": "error",
                            "threat_summary": "Analysis failed",
                        }
                    },
                },
                {
                    "tool_name": "safe_tool",
                    "status": "completed",
                    "is_safe": True,
                    "findings": {
                        "yara_analyzer": {"severity": "SAFE", "total_findings": 0}
                    },
                },
            ],
        }
    )

    output = report.format_output(
        format_type, severity_filter=SeverityFilter.HIGH, show_safe=False
    )

    assert "failed_tool" in output
    assert "safe_tool" not in output
    assert "No results match the specified filters" not in output


def test_severity_filter_relabels_filtered_partial_finding_as_incomplete():
    report = ReportGenerator(
        {
            "server_url": "local",
            "scan_results": [
                {
                    "tool_name": "partial_tool",
                    "status": "partial",
                    "is_safe": False,
                    "analyzer_errors": [
                        {
                            "analyzer": "YARA",
                            "content_type": "parameters",
                            "message": "RuntimeError during analysis",
                        }
                    ],
                    "findings": {
                        "api_analyzer": {"severity": "LOW", "total_findings": 1},
                        "yara_analyzer": {
                            "severity": "UNKNOWN",
                            "total_findings": 0,
                            "status": "error",
                        },
                    },
                }
            ],
        }
    )

    output = report.format_output(
        OutputFormat.SUMMARY, severity_filter=SeverityFilter.HIGH
    )

    assert "Incomplete items: 1" in output
    assert "Unsafe items: 0" in output
    assert "partial_tool" in output


def _flagged_and_clean_tools():
    return [
        {
            "tool_name": "flagged_tool",
            "status": "completed",
            "is_safe": False,
            "findings": {
                "yara_analyzer": {
                    "severity": "HIGH",
                    "total_findings": 1,
                    "threat_summary": "Prompt injection",
                },
                "readiness_analyzer": {"severity": "SAFE", "total_findings": 0},
            },
        },
        {
            "tool_name": "clean_tool",
            "status": "completed",
            "is_safe": True,
            "findings": {
                "yara_analyzer": {"severity": "SAFE", "total_findings": 0},
                "readiness_analyzer": {"severity": "SAFE", "total_findings": 0},
            },
        },
    ]


@pytest.mark.parametrize(
    "format_type",
    [
        OutputFormat.SUMMARY,
        OutputFormat.DETAILED,
        OutputFormat.BY_TOOL,
        OutputFormat.BY_SEVERITY,
        OutputFormat.TABLE,
    ],
)
def test_severity_filter_safe_lists_only_safe_items(format_type):
    """An item with a finding is not safe, even when another analyzer came
    back clean for it. The SAFE filter must not list it on the strength of
    that clean analyzer entry."""
    report = ReportGenerator(
        {"server_url": "local", "scan_results": _flagged_and_clean_tools()}
    )

    output = report.format_output(format_type, severity_filter=SeverityFilter.SAFE)

    assert "clean_tool" in output
    assert "flagged_tool" not in output


def test_severity_filter_safe_counts_only_safe_items_per_analyzer():
    report = ReportGenerator(
        {"server_url": "local", "scan_results": _flagged_and_clean_tools()}
    )

    output = report.format_output(
        OutputFormat.BY_ANALYZER, severity_filter=SeverityFilter.SAFE
    )

    assert output.count("Tools analyzed: 1") == 2
    assert "Tools analyzed: 2" not in output


def test_severity_filter_safe_matches_nothing_when_every_item_has_findings():
    report = ReportGenerator(
        {"server_url": "local", "scan_results": _flagged_and_clean_tools()[:1]}
    )

    output = report.format_output(
        OutputFormat.SUMMARY, severity_filter=SeverityFilter.SAFE
    )

    assert "No results match the specified filters" in output
    assert "SAFE (0 findings)" not in output


def test_severity_filter_safe_keeps_item_whose_scan_failed():
    """A failed scan is not safe either, but it must stay visible as
    incomplete instead of disappearing from the filtered report."""
    report = ReportGenerator(
        {
            "server_url": "local",
            "scan_results": [
                {
                    "tool_name": "failed_tool",
                    "status": "failed",
                    "is_safe": None,
                    "findings": {
                        "yara_analyzer": {
                            "severity": "UNKNOWN",
                            "total_findings": 0,
                            "status": "error",
                        }
                    },
                }
            ],
        }
    )

    output = report.format_output(
        OutputFormat.SUMMARY, severity_filter=SeverityFilter.SAFE
    )

    assert "Incomplete items: 1" in output
    assert "failed_tool" in output


@pytest.mark.parametrize(
    "format_type",
    [OutputFormat.SUMMARY, OutputFormat.BY_SEVERITY, OutputFormat.TABLE],
)
def test_severity_filter_info_keeps_only_info_findings(format_type):
    """Readiness and prompt-defense report INFO findings; the INFO filter
    must select them just as the other levels select theirs."""
    report = ReportGenerator(
        {
            "server_url": "local",
            "scan_results": [
                {
                    "tool_name": "info_tool",
                    "status": "completed",
                    "is_safe": False,
                    "findings": {
                        "readiness_analyzer": {
                            "severity": "INFO",
                            "total_findings": 1,
                            "threat_summary": "No validation constraints",
                        }
                    },
                },
                {
                    "tool_name": "high_tool",
                    "status": "completed",
                    "is_safe": False,
                    "findings": {
                        "yara_analyzer": {
                            "severity": "HIGH",
                            "total_findings": 1,
                            "threat_summary": "Prompt injection",
                        }
                    },
                },
            ],
        }
    )

    output = report.format_output(format_type, severity_filter=SeverityFilter("info"))

    assert "info_tool" in output
    assert "high_tool" not in output


def test_statistics_count_info_severity():
    """Readiness and prompt-defense report INFO findings; the severity
    breakdown must count them instead of dropping them."""
    report = ReportGenerator(
        {
            "server_url": "local",
            "scan_results": [
                {
                    "tool_name": "info_tool",
                    "status": "completed",
                    "is_safe": False,
                    "findings": {
                        "readiness_analyzer": {
                            "severity": "INFO",
                            "total_findings": 1,
                            "threat_summary": "No validation constraints",
                        },
                        "yara_analyzer": {
                            "severity": "SAFE",
                            "total_findings": 0,
                            "threat_summary": "No threats detected",
                        },
                    },
                },
            ],
        }
    )

    counts = report.get_statistics()["severity_counts"]

    assert counts["INFO"] == 1
    assert counts["SAFE"] == 1
    assert sum(counts.values()) == 2


@pytest.mark.parametrize(
    "format_type",
    [
        OutputFormat.BY_TOOL,
        OutputFormat.BY_ANALYZER,
        OutputFormat.BY_SEVERITY,
        OutputFormat.TABLE,
    ],
)
def test_report_formats_show_prompt_and_resource_names(format_type):
    """Non-tool scan results must display their prompt/resource name instead
    of falling back to 'Unknown' across report views."""
    report = ReportGenerator(
        {
            "server_url": "http://localhost:8000/mcp",
            "scan_results": [
                {
                    "item_type": "prompt",
                    "prompt_name": "summarize_email",
                    "status": "completed",
                    "is_safe": False,
                    "findings": {
                        "yara_analyzer": {
                            "severity": "HIGH",
                            "threat_summary": "Injected prompt",
                            "total_findings": 1,
                        }
                    },
                },
                {
                    "item_type": "resource",
                    "resource_name": "secret_notes",
                    "resource_uri": "file:///notes.txt",
                    "status": "partial",
                    "is_safe": None,
                    "findings": {
                        "yara_analyzer": {
                            "severity": "UNKNOWN",
                            "threat_summary": "Analysis failed",
                            "total_findings": 0,
                        }
                    },
                },
            ],
        }
    )

    output = report.format_output(format_type)

    assert "summarize_email" in output
    assert "secret_notes" in output
    assert "Unknown" not in output


def test_by_severity_incomplete_section_shows_resource_name():
    """Incomplete resource items without findings must show their name (or URI)
    instead of 'Unknown: scan incomplete'."""
    report = ReportGenerator(
        {
            "server_url": "http://localhost:8000/mcp",
            "scan_results": [
                {
                    "item_type": "resource",
                    "resource_name": "secret_notes",
                    "resource_uri": "file:///notes.txt",
                    "status": "failed",
                    "is_safe": None,
                    "findings": {},
                },
                {
                    "item_type": "resource",
                    "resource_name": "",
                    "resource_uri": "file:///fallback.txt",
                    "status": "failed",
                    "is_safe": None,
                    "findings": {},
                },
            ],
        }
    )

    output = report.format_output(OutputFormat.BY_SEVERITY)

    assert "secret_notes: scan incomplete" in output
    assert "file:///fallback.txt: scan incomplete" in output
    assert "Unknown" not in output
