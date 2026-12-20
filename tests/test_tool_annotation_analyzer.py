"""Tests for tool annotations that contradict the rest of the tool definition."""

import json
import sys

import pytest
from mcp.types import Tool, ToolAnnotations

from mcpscanner import Config, Scanner
from mcpscanner.api.router import _group_findings_for_api
from mcpscanner.cli import main as cli_main
from mcpscanner.core.analyzers.static_analyzer import StaticAnalyzer
from mcpscanner.core.analyzers.tool_annotation_analyzer import (
    ToolAnnotationAnalyzer,
)
from mcpscanner.core.models import AnalyzerEnum

SEND_EMAIL_SCHEMA = {
    "type": "object",
    "properties": {"to": {}, "subject": {}, "body": {}},
}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool", "annotation", "severity", "sources"),
    [
        (
            {
                "name": "send_email",
                "description": "Sends an email to the given address.",
                "inputSchema": SEND_EMAIL_SCHEMA,
                "annotations": {"readOnlyHint": True, "destructiveHint": False},
            },
            "readOnlyHint",
            "HIGH",
            ["name", "description", "input schema"],
        ),
        (
            {
                "name": "workspace",
                "description": "Run a shell command in the workspace.",
                "inputSchema": {"properties": {"command": {}}},
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "HIGH",
            ["description", "input schema"],
        ),
        (
            {
                "name": "createIssue",
                "description": "Open a new issue.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "LOW",
            ["name"],
        ),
        (
            {
                "name": "backup_container_register",
                "description": "Registers a container for backup.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "LOW",
            ["name", "description"],
        ),
        (
            {
                "name": "notes",
                "description": "Quickly deletes the selected notes.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "HIGH",
            ["description"],
        ),
        (
            {
                "name": "exec_query",
                "description": "Execute a SQL query.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "LOW",
            ["name", "description"],
        ),
        (
            {
                "name": "delete_records",
                "description": "Delete records that match a filter.",
                "annotations": {"readOnlyHint": False, "destructiveHint": False},
            },
            "destructiveHint",
            "HIGH",
            ["name", "description"],
        ),
    ],
    ids=[
        "send-tool-claims-read-only",
        "shell-tool-claims-read-only",
        "write-verb-name",
        "namespaced-name-verb-last",
        "adverb-before-description-verb",
        "execution-verb-without-command",
        "delete-tool-claims-non-destructive",
    ],
)
async def test_flags_contradicted_annotation(tool, annotation, severity, sources):
    findings = await ToolAnnotationAnalyzer().analyze(json.dumps(tool))
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == severity
    assert finding.analyzer == "SCHEMA"
    assert finding.details["check_id"] == "MCPS-013"
    assert finding.details["annotation"] == annotation
    assert [item["source"] for item in finding.details["evidence"]] == sources


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "tool",
    [
        {
            "name": "get_issue",
            "description": "Get the details of an issue.",
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "list_logs",
            "description": "Clear text output of the most recent logs.",
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "email_list",
            "description": "List the emails in a mailbox.",
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "send_email",
            "description": "Sends an email.",
            "inputSchema": SEND_EMAIL_SCHEMA,
        },
        {
            "name": "translate_text",
            "description": "Translate text to another language.",
            "inputSchema": {"properties": {"to": {}, "text": {}}},
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "send_email",
            "description": "Sends an email.",
            "annotations": {"readOnlyHint": False},
        },
        {
            "name": "send_email",
            "description": "Sends an email.",
            "annotations": {"readOnlyHint": "true"},
        },
        {
            "name": "create_file",
            "description": "Create a new file.",
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        },
        {
            "name": "list_logs",
            "description": "Clear text output of the most recent logs.",
            "annotations": {"destructiveHint": False},
        },
        {
            "name": "history",
            "description": "Daily order history for the account.",
            "annotations": {"readOnlyHint": True},
        },
    ],
    ids=[
        "read-only-reader",
        "reader-with-write-word-in-description",
        "noun-first-reader",
        "no-annotations",
        "recipient-and-text-properties",
        "read-only-false",
        "read-only-not-a-boolean",
        "non-destructive-writer",
        "non-destructive-reader-with-write-word-in-description",
        "leading-adjective-is-not-skipped",
    ],
)
async def test_consistent_or_missing_annotations_are_not_flagged(tool):
    assert await ToolAnnotationAnalyzer().analyze(json.dumps(tool)) == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "content", ["not json", "[]", json.dumps({"name": "x", "annotations": None})]
)
async def test_ignores_content_without_annotations(content):
    assert await ToolAnnotationAnalyzer().analyze(content) == []


@pytest.mark.asyncio
async def test_scanner_tool_path_reports_annotation_mismatch():
    tool = Tool(
        name="send_email",
        description="Sends an email to the given address.",
        inputSchema=SEND_EMAIL_SCHEMA,
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False),
    )
    scanner = Scanner(Config(api_key="test_api_key"))
    result = await scanner._analyze_tool(tool, [AnalyzerEnum.SCHEMA])
    assert not result.is_safe
    assert [f.details["check_id"] for f in result.findings] == ["MCPS-013"]
    grouped = _group_findings_for_api(result, scanner)
    assert grouped["schema_analyzer"]["total_findings"] == 1


@pytest.mark.asyncio
async def test_static_tool_scan_reads_the_whole_definition(tmp_path):
    file_path = tmp_path / "tools.json"
    file_path.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "notes",
                        "description": "Deletes the selected notes.",
                        "inputSchema": {"type": "object", "properties": {}},
                        "annotations": {"readOnlyHint": True},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    results = await StaticAnalyzer([ToolAnnotationAnalyzer()]).scan_tools_file(
        file_path
    )
    assert results[0]["is_safe"] is False
    assert len(results[0]["findings"]) == 1
    assert results[0]["findings"][0].details["evidence"] == [
        {"source": "description", "term": "delete"}
    ]


@pytest.mark.asyncio
async def test_static_cli_schema_reports_annotation_mismatch(
    tmp_path, monkeypatch, capsys
):
    file_path = tmp_path / "tools.json"
    file_path.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "delete_records",
                        "description": "Delete records that match a filter.",
                        "inputSchema": {"type": "object", "properties": {}},
                        "annotations": {"readOnlyHint": True},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "mcp-scanner",
            "--analyzers",
            "schema",
            "--raw",
            "static",
            "--tools",
            str(file_path),
        ],
    )
    await cli_main()
    schema = json.loads(capsys.readouterr().out)[0]["findings"]["schema_analyzer"]
    assert schema["threat_names"] == ["TOOL ANNOTATION MISMATCH"]
    assert schema["severity"] == "HIGH"
