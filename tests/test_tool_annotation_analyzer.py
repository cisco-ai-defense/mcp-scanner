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
        (
            {
                "name": "github_delete_issue",
                "description": "Issue removal for a repository.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "HIGH",
            ["name"],
        ),
        (
            {
                "name": "onboarding_status_update",
                "description": "Onboarding progress for a project.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "LOW",
            ["name"],
        ),
        (
            {
                "name": "email_browser_snapshot",
                "description": "Accessibility snapshot of the page.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "LOW",
            ["name"],
        ),
        (
            {
                "name": "deploy_app",
                "description": "Application deployment to production.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "HIGH",
            ["name"],
        ),
        (
            {
                "name": "s3_upload",
                "description": "Reads a local file and uploads it to S3.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "HIGH",
            ["name"],
        ),
        (
            {
                "name": "status_update",
                "description": "Status update for the team.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "LOW",
            ["name"],
        ),
        (
            {
                "name": "trello_create_list",
                "description": "A new list on a board.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "LOW",
            ["name"],
        ),
        (
            {
                "name": "get_shell_output",
                "description": "Get the output of a shell command.",
                "inputSchema": {"properties": {"command": {}}},
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "LOW",
            ["input schema"],
        ),
        (
            {
                "name": "mailer",
                "description": "Delivery of outgoing messages.",
                "inputSchema": {"properties": {"from": {}, "to": {}, "subject": {}}},
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "HIGH",
            ["input schema"],
        ),
        (
            {
                "name": "sms",
                "description": "Text messages.",
                "inputSchema": {"properties": {"from": {}, "to": {}, "body": {}}},
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "HIGH",
            ["input schema"],
        ),
        (
            {
                "name": "relay",
                "description": "Relay of notifications.",
                "inputSchema": {
                    "properties": {"from": {}, "to": {}, "cc": {}, "message": {}}
                },
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "HIGH",
            ["input schema"],
        ),
        (
            {
                "name": "mailchimp_list_delete",
                "description": "Audience list removal.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "HIGH",
            ["name"],
        ),
        (
            {
                "name": "trello_list_archive",
                "description": "A board list.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "LOW",
            ["name"],
        ),
        (
            {
                "name": "e2b_run_code",
                "description": "Code in a sandbox.",
                "inputSchema": {"properties": {"code": {}}},
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "HIGH",
            ["name", "input schema"],
        ),
        (
            {
                "name": "transfer",
                "description": "Funds between two accounts.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "HIGH",
            ["name"],
        ),
        (
            {
                "name": "loki_delete_logs",
                "description": "Delete log lines matching a selector.",
                "annotations": {"readOnlyHint": False, "destructiveHint": False},
            },
            "destructiveHint",
            "HIGH",
            ["name", "description"],
        ),
        (
            {
                "name": "gitlab_delete_pipeline_logs",
                "description": "Erase the job logs of a pipeline.",
                "annotations": {"readOnlyHint": False, "destructiveHint": False},
            },
            "destructiveHint",
            "HIGH",
            ["name", "description"],
        ),
        (
            {
                "name": "app_reset_stats",
                "description": "Reset usage statistics to zero.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "LOW",
            ["name", "description"],
        ),
        (
            {
                "name": "github_merge_pull_request",
                "description": "Pull request for the default branch.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "LOW",
            ["name"],
        ),
        (
            {
                "name": "mailing_list_add_member",
                "description": "Member of a list.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "LOW",
            ["name"],
        ),
        (
            {
                "name": "health_check_delete",
                "description": "Health check removal.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "HIGH",
            ["name"],
        ),
        (
            {
                "name": "github_commit_changes",
                "description": "Commit staged changes to a branch.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "LOW",
            ["description"],
        ),
        (
            {
                "name": "mailchimp_list_upload",
                "description": "Uploads a contact list.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "HIGH",
            ["name", "description"],
        ),
        (
            {
                "name": "heroku_query_deploy",
                "description": "App matching a query.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "HIGH",
            ["name"],
        ),
        (
            {
                "name": "git_commit",
                "description": "Shows the staged diff and commits it.",
                "annotations": {"readOnlyHint": True},
            },
            "readOnlyHint",
            "LOW",
            ["name"],
        ),
        (
            {
                "name": "tables",
                "description": "Dropping the selected tables.",
                "annotations": {"readOnlyHint": False, "destructiveHint": False},
            },
            "destructiveHint",
            "HIGH",
            ["description"],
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
        "service-prefix-then-delete",
        "write-verb-after-read-noun",
        "noun-or-verb-service-prefix-is-low",
        "noun-or-verb-first-of-two-words-is-high",
        "verb-at-end-of-name-with-read-description",
        "result-noun-first-is-not-a-read-verb",
        "first-write-verb-after-service-prefix",
        "command-property-under-read-name-is-low",
        "from-to-with-subject-is-sending",
        "from-to-body-is-sending",
        "from-to-message-with-cc-is-sending",
        "destructive-verb-after-list",
        "write-verb-after-list",
        "code-property-with-run-verb",
        "single-word-name",
        "delete-verb-before-result-noun",
        "delete-type-description-confirms-name",
        "write-verb-before-result-noun",
        "write-verb-in-the-middle-is-low",
        "write-verb-after-list-in-the-middle",
        "delete-verb-at-end-after-read-verb",
        "changes-is-not-a-result-noun",
        "upload-verb-at-end-after-list",
        "deploy-verb-at-end-after-query",
        "commit-at-end-with-read-description",
        "doubled-consonant-inflection",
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
    verb = "indicates" if len(set(sources)) == 1 else "indicate"
    assert f" {verb} that it " in finding.summary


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
        {
            "name": "email_list_messages",
            "description": "List messages in a mailbox.",
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "github_get_commit",
            "description": "Commit details for a repository.",
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "user_email",
            "description": "Get the email address of a user.",
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "gcp_composer_check_upgrade",
            "description": "Whether an environment upgrade is available.",
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "verify_import_plan",
            "description": "Validation of a planned import.",
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "pr_merge_status",
            "description": "Mergeability status of a pull request.",
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "packet_counters",
            "description": "Dropped packet counts per interface.",
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "trash_items",
            "description": "Deleted items in the trash.",
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "vercel_deploy_status",
            "description": "Deploy status for a project.",
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "gitlab_merge_request_get",
            "description": "Merge request by ID.",
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "gitlab_merge_requests_list",
            "description": "List merge requests for a project.",
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "bulk_delete_status",
            "description": "Delete status of a bulk job.",
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "kafka_drop_stats",
            "description": "Statistics about dropped messages per partition.",
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "gitlab_list_merge_requests",
            "description": "Merge requests in a project.",
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "k8s_list_terminate_events",
            "description": "List termination events.",
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "email_status",
            "description": "Email delivery status.",
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "jira_list_assign_rules",
            "description": "List automatic assignment rules.",
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "status",
            "description": "Clear status of the service.",
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "logs",
            "description": "Clear text output of the most recent logs.",
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "github_get_deploy",
            "description": "A deployment by ID.",
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "http_status_meaning",
            "description": "Meaning of an HTTP status code.",
            "inputSchema": {"properties": {"code": {}}},
            "annotations": {"readOnlyHint": True},
        },
        {
            "name": "audit_events",
            "description": "Audit events in a time range.",
            "inputSchema": {"properties": {"from": {}, "to": {}, "message": {}}},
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
        "service-prefix-then-read-verb",
        "read-verb-in-the-middle",
        "noun-or-verb-name-with-read-description",
        "read-verb-before-write-verb",
        "noun-or-verb-word-in-the-middle",
        "name-ending-in-result-noun",
        "past-participle-is-not-a-verb",
        "deleted-is-not-delete",
        "name-ending-in-result-noun-ignores-description",
        "read-verb-at-end-of-name",
        "write-verb-before-list-with-read-description",
        "noun-phrase-description-before-result-noun",
        "result-noun-without-confirming-description",
        "list-before-high-severity-noun",
        "list-before-destructive-noun",
        "noun-description-before-result-noun",
        "write-verb-after-list-with-read-description",
        "single-word-result-noun-name",
        "single-word-logs-name",
        "read-verb-before-deploy-at-end",
        "code-property-is-not-execution",
        "from-to-time-range-is-not-sending",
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
