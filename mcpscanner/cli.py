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


#!/usr/bin/env python3
"""
MCP Security Scanner

A comprehensive security scanning tool for Model Context Protocol (MCP) servers.
This tool analyzes MCP tools for potential security findings using multiple
analysis engines including API-based classification, YARA pattern matching,
and LLM-powered threat detection.
"""

import argparse
import asyncio
import json
import logging
import os
import re
import sys
import time
import traceback
from typing import Any, Dict, List, Optional, Tuple

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from mcpscanner.utils.logging_config import get_logger

from mcpscanner import Config, Scanner
from mcpscanner.config.constants import MCPScannerConstants
from mcpscanner.core.models import AnalyzerEnum
from mcpscanner.core.report_generator import (
    OutputFormat,
    ReportGenerator,
    SeverityFilter,
    results_to_json,
)
from mcpscanner.utils.logging_config import set_verbose_logging, set_log_level
from mcpscanner.core.auth import Auth
from mcpscanner.core.mcp_models import StdioServer
from mcpscanner.core.analyzers.static_analyzer import StaticAnalyzer
from mcpscanner.core.analyzers.yara_analyzer import YaraAnalyzer
from mcpscanner.core.analyzers.llm_analyzer import LLMAnalyzer
from mcpscanner.core.analyzers.api_analyzer import ApiAnalyzer
from mcpscanner.core.analyzers.virustotal_analyzer import VirusTotalAnalyzer
from mcpscanner.core.analyzers.protocol_analyzer import ProtocolAnalyzer
from mcpscanner.core.analyzers.schema_reference_analyzer import SchemaReferenceAnalyzer
from mcpscanner.core.analyzers.readiness.readiness_analyzer import ReadinessAnalyzer

logger = get_logger(__name__)

from dotenv import load_dotenv

load_dotenv()

# Shared console for all CLI output. A single instance (rather than one per
# function) keeps terminal-width detection and color/markup behavior
# consistent across the whole run.
#
# soft_wrap=True: a scan result (tool names, URLs, threat descriptions) is
# security-relevant text a user may grep, copy, or pipe through `tee`/a log
# collector. Rich's default hard-wraps at the console width, which breaks a
# long indicator (e.g. a URL in a threat summary) across lines in piped/CI
# output and corrupts grepping and copy-paste.
#
# emoji=False: rich.markup.escape() only escapes `[...]` markup, not `:name:`
# emoji shortcodes, which Rich still converts by default. A scan-derived
# string containing something like `:warning:` or `:x:` would otherwise
# render as the actual emoji glyph instead of literal text -- on some
# terminals (observed: Windows' legacy console codepage) that glyph isn't
# encodable at all and crashes the write. Disabling emoji conversion keeps
# all scan-derived text literal.
console = Console(soft_wrap=True, emoji=False, highlight=False)
# Dedicated stderr console for main()'s top-level scan error handler, which
# wrote to stderr (not stdout) before this PR -- conventional for a CLI
# tool's own diagnostics, and relied on by callers that separate stdout
# (scan results) from stderr (errors), e.g. in a CI pipeline.
error_console = Console(stderr=True, soft_wrap=True, emoji=False, highlight=False)


def _ensure_encodable_stdio() -> None:
    """Keep report output from crashing on a narrow stdout/stderr encoding.

    When stdout is redirected to a file or pipe (``> report.txt``, ``| tee``,
    a CI log collector), Python encodes it with the locale code page instead
    of the console's UTF-8 -- e.g. cp1252 on English Windows or cp950 on
    Traditional Chinese Windows. The report formats use emoji severity
    markers that those code pages cannot represent, so ``print()`` raised
    ``UnicodeEncodeError`` after the scan had already finished.

    Only streams that are not UTF-8 and whose error handler raises on
    unencodable characters (``strict``, or ``surrogateescape`` which Python
    may pick for redirected stdio) are touched; their encoding is kept, and
    characters it cannot represent are written as ``?`` instead of aborting
    the run.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        encoding = (getattr(stream, "encoding", None) or "").lower()
        if encoding.replace("-", "").replace("_", "") in ("utf8", "utf8sig"):
            continue
        errors = getattr(stream, "errors", None) or "strict"
        if errors not in ("strict", "surrogateescape", "surrogatepass"):
            continue
        try:
            reconfigure(errors="replace")
        except (ValueError, OSError):
            # Stream already closed or not reconfigurable; leave it as is.
            pass


def _get_endpoint_from_env() -> str:
    return os.environ.get("MCP_SCANNER_ENDPOINT", "")


def _save_results(path: str, results: Any, verbose: bool = False) -> None:
    """Write scan results to ``path`` as JSON (the ``--output`` flag)."""
    with open(path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    if verbose:
        # stderr, so --raw output on stdout stays valid JSON.
        print(f"Results saved to {path}", file=sys.stderr)


def _status_marker(icon: str, text: str) -> str:
    """Return ``icon``, or the ASCII ``text`` when stdout cannot encode it.

    On a narrow stdout (cp1252, cp950, ...) _ensure_encodable_stdio() writes
    every unencodable icon as ``?``, so different statuses would look alike.
    """
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        icon.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        return text
    return icon


def _safety_status_icon(is_safe: Optional[bool]) -> str:
    """Render safe, unsafe, and unknown outcomes distinctly."""
    if is_safe is True:
        return _status_marker("✅", "[SAFE]")
    if is_safe is False:
        return _status_marker("⚠️", "[UNSAFE]")
    return _status_marker("❌", "[UNKNOWN]")


_TERMINAL_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _escape_control_chars(text: str) -> str:
    """Return ``text`` with terminal control characters written as ``\\xNN``."""
    if _TERMINAL_CONTROL_CHARS.search(text) is None:
        return text
    return _TERMINAL_CONTROL_CHARS.sub(lambda m: f"\\x{ord(m.group()):02x}", text)


def _terminal_safe(value: Any) -> Any:
    """Return scan data with terminal control characters written as ``\\xNN``.

    Tool names, descriptions and other result fields come from the scanned
    server. Printed as they are, an ANSI escape sequence in them can erase a
    line or move the cursor, so the report on screen differs from what the
    server sent. Every C0 control character except tab and newline, DEL, and
    every C1 control character is replaced with its ``\\xNN`` form, which
    keeps it visible without the terminal acting on it. Strings in dicts,
    lists and tuples are converted in a copy; strings without control
    characters and other values are returned unchanged. Nested data is walked
    with an explicit stack, so deeply nested results cannot exceed the
    recursion limit.
    """
    root = [value]
    pending: List[Tuple[Any, Any]] = [(root, 0)]
    tuples: List[Tuple[Any, Any]] = []
    while pending:
        parent, key = pending.pop()
        item = parent[key]
        if isinstance(item, str):
            parent[key] = _escape_control_chars(item)
        elif isinstance(item, dict):
            copy = {
                _escape_control_chars(k) if isinstance(k, str) else k: v
                for k, v in item.items()
            }
            parent[key] = copy
            pending.extend((copy, k) for k in copy)
        elif isinstance(item, (list, tuple)):
            copy = list(item)
            parent[key] = copy
            pending.extend((copy, index) for index in range(len(copy)))
            if isinstance(item, tuple):
                tuples.append((parent, key))
    for parent, key in reversed(tuples):
        parent[key] = tuple(parent[key])
    return root[0]


def _parse_custom_headers(header_list: Optional[List[str]]) -> Dict[str, str]:
    """Parse custom headers from CLI arguments.

    Args:
        header_list: List of header strings in 'Name: Value' format.

    Returns:
        Dictionary of header name to value mappings.

    Raises:
        ValueError: If a header string is not in valid format.
    """
    if not header_list:
        return {}

    headers = {}
    for header_str in header_list:
        if ":" not in header_str:
            raise ValueError(
                f"Invalid header format: '{header_str}'. Use 'Name: Value' format."
            )
        # Split on first colon only to handle values containing colons (e.g., URLs)
        name, value = header_str.split(":", 1)
        headers[name.strip()] = value.strip()
    return headers


def _create_auth_with_headers(
    bearer_token: Optional[str],
    custom_headers: Dict[str, str],
) -> Optional[Auth]:
    """Create Auth object with bearer token and/or custom headers.

    Args:
        bearer_token: Optional bearer token for authentication.
        custom_headers: Dictionary of custom headers.

    Returns:
        Auth object if any authentication is configured, None otherwise.
    """
    if not bearer_token and not custom_headers:
        return None

    if bearer_token and custom_headers:
        # Both bearer token and custom headers
        auth = Auth.bearer(bearer_token)
        auth.custom_headers = custom_headers
        return auth
    elif bearer_token:
        # Only bearer token
        return Auth.bearer(bearer_token)
    else:
        # Only custom headers
        return Auth.custom(custom_headers)


def _package_scan_to_tool_results(
    *,
    scan_results: dict,
    pkg_spec: str,
    ecosystem_label: str,
) -> list:
    """Render a package scanner JSON payload into the per-tool result shape
    the report generator consumes. Shared between the ``pypi-scan`` and
    ``npm-scan`` CLI handlers so the two flows stay aligned."""
    scan_status = scan_results.get("scan_status", "completed")
    is_safe = scan_results.get("is_safe")

    if scan_status == "error" or is_safe is None:
        message = scan_results.get("error") or (
            f"{ecosystem_label} package scan of {pkg_spec} could not be completed"
        )
        return [
            {
                "tool_name": pkg_spec,
                "tool_description": message,
                "status": "error",
                "is_safe": None,
                "findings": {},
            }
        ]

    out: list = []
    for finding in scan_results.get("findings", []):
        analyzer_name = (finding.get("analyzer", "unknown") or "unknown") + "_analyzer"
        out.append(
            {
                "tool_name": (
                    (finding.get("details") or {}).get("function_name", pkg_spec)
                ),
                "tool_description": finding.get("summary", ""),
                "status": "completed",
                "is_safe": False,
                "findings": {
                    analyzer_name: {
                        "severity": finding.get("severity", "UNKNOWN"),
                        "threat_summary": finding.get("summary", ""),
                        "threat_names": [finding.get("threat_category", "UNKNOWN")],
                        "total_findings": 1,
                        "mcp_taxonomies": [],
                    }
                },
            }
        )
    if not out:
        out.append(
            {
                "tool_name": pkg_spec,
                "tool_description": f"{ecosystem_label} package scan of {pkg_spec}",
                "status": "completed",
                "is_safe": True,
                "findings": {},
            }
        )
    return out


def _build_config(
    selected_analyzers: List[AnalyzerEnum], endpoint_url: Optional[str] = None
) -> Config:
    api_key = os.environ.get("MCP_SCANNER_API_KEY", "")
    llm_api_key = os.environ.get("MCP_SCANNER_LLM_API_KEY", "")
    llm_base_url = os.environ.get("MCP_SCANNER_LLM_BASE_URL")
    llm_api_version = os.environ.get("MCP_SCANNER_LLM_API_VERSION")
    llm_model = os.environ.get("MCP_SCANNER_LLM_MODEL")
    llm_timeout = os.environ.get("MCP_SCANNER_LLM_TIMEOUT")
    stdio_timeout = os.environ.get("MCP_SCANNER_STDIO_TIMEOUT")
    endpoint_url = endpoint_url or _get_endpoint_from_env()

    config_params = {
        "api_key": api_key if AnalyzerEnum.API in selected_analyzers else "",
        "endpoint_url": endpoint_url,
        "llm_provider_api_key": (
            llm_api_key
            if (
                AnalyzerEnum.LLM in selected_analyzers
                or AnalyzerEnum.BEHAVIORAL in selected_analyzers
                or AnalyzerEnum.META in selected_analyzers
            )
            else ""
        ),
        "llm_model": (
            llm_model
            if (
                AnalyzerEnum.LLM in selected_analyzers
                or AnalyzerEnum.BEHAVIORAL in selected_analyzers
                or AnalyzerEnum.META in selected_analyzers
            )
            else ""
        ),
    }

    if llm_base_url:
        config_params["llm_base_url"] = llm_base_url
    if llm_api_version:
        config_params["llm_api_version"] = llm_api_version
    if llm_timeout:
        config_params["llm_timeout"] = float(llm_timeout)
    if stdio_timeout:
        config_params["stdio_timeout"] = int(stdio_timeout)

    # VirusTotal configuration — pass API key so Config can wire it up;
    # remaining VT settings (max_files, extensions, etc.) fall back to
    # constants / env vars inside Config.__init__.
    if AnalyzerEnum.VIRUSTOTAL in selected_analyzers:
        vt_api_key = os.environ.get("VIRUSTOTAL_API_KEY", "")
        if vt_api_key:
            config_params["virustotal_api_key"] = vt_api_key
        vt_upload = os.environ.get("MCP_SCANNER_VIRUSTOTAL_UPLOAD_FILES", "").lower()
        if vt_upload == "true":
            config_params["virustotal_upload_files"] = True

    return Config(**config_params)


# Structured ``analysis_status`` values the behavioral analyzer records on
# findings whose scan did NOT complete for that tool: ``errored`` (a failed
# alignment check), ``pattern_scan_failed`` (the YARA rule evaluation raised),
# ``no_extractable_text`` (no scan text could be extracted, e.g. an
# unresolved/cross-file registration stub) and
# ``handler_source_unavailable`` (only a registration stub's metadata was
# scannable; the handler source itself lived in another file or could not
# be resolved). CLI filtering uses these to tell scan failures apart from
# genuine UNKNOWN-severity matches — a valid custom YARA rule whose
# ``threat_type`` is not in the mapping also comes back UNKNOWN, but it is a
# detection, not a failed scan.
_BEHAVIORAL_INCONCLUSIVE_STATUSES = frozenset(
    {
        "errored",
        "pattern_scan_failed",
        "no_extractable_text",
        "handler_source_unavailable",
    }
)


def _finding_threat_vuln_classification(finding: Any) -> Optional[str]:
    """Per-finding THREAT/VULNERABILITY label used for CLI output filtering."""
    details = finding.details or {}
    classification = details.get("threat_vulnerability_classification")
    if classification:
        return str(classification).upper()
    if getattr(finding, "severity", "") in {"HIGH", "MEDIUM", "LOW"} and getattr(
        finding, "threat_category", ""
    ):
        return "THREAT"
    return None


def _behavioral_findings_for_cli(func_findings: List[Any]) -> List[Any]:
    """When a tool has both THREAT and VULNERABILITY rows, keep THREAT rows only.

    The VULNERABILITY filter is an alignment-mode contract (static-analysis
    vulnerabilities must not hide prompt/behavior threats). YARA pattern-scan
    findings are never filtered: a custom rule whose ``threat_type`` is not
    mapped comes back UNKNOWN-severity with no classification, yet it is a
    real detection -- dropping it behind another rule's THREAT row would
    undercount the tool's matches (the shared YARA summary names every
    matching rule).
    """

    def is_yara(finding: Any) -> bool:
        return str(getattr(finding, "analyzer", "") or "").upper() == "YARA"

    yara_rows = [f for f in func_findings if is_yara(f)]
    alignment_rows = [f for f in func_findings if not is_yara(f)]
    threat_rows = [
        f for f in alignment_rows if _finding_threat_vuln_classification(f) == "THREAT"
    ]
    if threat_rows:
        return threat_rows + yara_rows
    return alignment_rows + yara_rows


def _infer_behavioral_threat_classification(
    func_findings: List[Any], max_severity: str
) -> Optional[str]:
    """Return THREAT/VULNERABILITY classification for CLI filtering.

    When a tool has multiple findings, prefer ``THREAT`` if any row is
    classified as a threat so VULNERABILITY rows do not hide real threats
    in the non-raw CLI filter.
    """
    cli_findings = _behavioral_findings_for_cli(func_findings)
    classifications: List[str] = []
    for finding in cli_findings:
        classification = _finding_threat_vuln_classification(finding)
        if classification:
            classifications.append(classification)

    if any(c == "THREAT" for c in classifications):
        return "THREAT"
    if classifications:
        return classifications[0]

    if max_severity in {"HIGH", "MEDIUM", "LOW"} and any(
        getattr(f, "threat_category", "") for f in cli_findings
    ):
        return "THREAT"
    return None


def _analyzer_result_key(finding: Any) -> str:
    """Map the analyzer that produced a finding to its result-section key.

    Behavioral alignment findings stay under ``behavioral_analyzer``.
    YARA pattern-scan findings produced by ``behavioral --no-alignment``
    are reported under ``yara_analyzer``, matching the section keys the
    remote/stdio scans use, so ``--analyzer-filter`` keeps working.
    """
    name = str(getattr(finding, "analyzer", "") or "behavioral").lower()
    if not name.endswith("_analyzer"):
        name = f"{name}_analyzer"
    return name


def _build_behavioral_results(
    analyzer: Any,
    findings: List[Any],
    source_path: str,
) -> List[Dict[str, Any]]:
    """Build tool-style result dicts for every function analyzed by the behavioral analyzer.

    ``analyze()`` returns one ``SecurityFinding`` per scanned MCP tool (including
    SAFE rows). Findings are the authoritative enumeration; ``analyzed_functions``
    is merged in when present so legacy side-channel data still surfaces tools
    that somehow lack a finding row.
    """
    findings_by_key: Dict[tuple, List[Any]] = {}
    for finding in findings:
        details = finding.details or {}
        func_name = details.get("function_name", "unknown")
        src_file = details.get("source_file", source_path)
        findings_by_key.setdefault((src_file, func_name), []).append(finding)

    severity_order = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "SAFE": 0, "UNKNOWN": 0}
    results: List[Dict[str, Any]] = []

    analyzed_functions = getattr(analyzer, "analyzed_functions", []) or []
    tool_keys: List[tuple] = []
    seen_keys: set = set()
    for key in findings_by_key:
        if key not in seen_keys:
            tool_keys.append(key)
            seen_keys.add(key)
    for analyzed in analyzed_functions:
        func_name = analyzed.get("name", "unknown")
        source_file = analyzed.get("source_file", source_path)
        key = (source_file, func_name)
        if key not in seen_keys:
            tool_keys.append(key)
            seen_keys.add(key)

    for source_file, func_name in tool_keys:
        display_name = (
            os.path.basename(source_file)
            if source_file and source_file != source_path
            else source_path
        )
        func_findings = findings_by_key.get((source_file, func_name), [])

        if func_findings:
            cli_findings = _behavioral_findings_for_cli(func_findings)
            max_severity = max(
                (f.severity for f in cli_findings),
                key=lambda s: severity_order.get(s, 0),
            )

            mcp_taxonomies: List[Dict[str, Any]] = []
            for finding in cli_findings:
                taxonomy = getattr(finding, "mcp_taxonomy", None)
                if not taxonomy:
                    continue
                taxonomy_key = (
                    taxonomy.get("aitech"),
                    taxonomy.get("aisubtech"),
                )
                existing_keys = [
                    (t.get("aitech"), t.get("aisubtech")) for t in mcp_taxonomies
                ]
                if taxonomy_key not in existing_keys:
                    mcp_taxonomies.append(taxonomy)

            threat_vuln_classification = _infer_behavioral_threat_classification(
                func_findings, max_severity
            )
            is_safe_row = max_severity == "SAFE"

            # Split into one section per producing analyzer: in
            # ``--no-alignment`` mode the findings come from the YARA
            # pattern scan (``analyzer == "YARA"``) and must be reported
            # under ``yara_analyzer`` so the output is honest about which
            # engine produced the row and ``--analyzer-filter`` can show
            # it. Normal scans produce a single ``behavioral_analyzer``
            # section, exactly as before.
            findings_by_analyzer: Dict[str, List[Any]] = {}
            for finding in cli_findings:
                findings_by_analyzer.setdefault(_analyzer_result_key(finding), []).append(
                    finding
                )

            analyzer_findings: Dict[str, Dict[str, Any]] = {}
            for analyzer_key, group in findings_by_analyzer.items():
                group_max_severity = max(
                    (f.severity for f in group),
                    key=lambda s: severity_order.get(s, 0),
                )
                analyzer_finding: Dict[str, Any] = {
                    "severity": group_max_severity,
                    "threat_summary": group[0].summary,
                    "threat_names": sorted(
                        {f.threat_category for f in group if f.threat_category}
                    ),
                    "total_findings": len(group),
                    "source_file": source_file,
                    "mcp_taxonomies": mcp_taxonomies,
                }
                if threat_vuln_classification:
                    analyzer_finding["threat_vulnerability_classification"] = (
                        threat_vuln_classification
                    )
                # Preserve the structured analysis status (e.g.
                # ``alignment_skipped`` for pattern-only scans, ``errored``
                # for inconclusive tools) so ``--raw`` and ``--output``
                # keep the field the analyzer recorded in finding details.
                for finding in group:
                    analysis_status = (finding.details or {}).get("analysis_status")
                    if analysis_status:
                        analyzer_finding["analysis_status"] = analysis_status
                        break
                analyzer_findings[analyzer_key] = analyzer_finding

            results.append(
                {
                    "tool_name": func_name,
                    "tool_description": f"MCP function from {display_name}",
                    "status": "completed",
                    "is_safe": is_safe_row,
                    "findings": analyzer_findings,
                }
            )
        else:
            results.append(
                {
                    "tool_name": func_name,
                    "tool_description": f"MCP function from {display_name}",
                    "status": "completed",
                    "is_safe": True,
                    "findings": {
                        "behavioral_analyzer": {
                            "severity": "SAFE",
                            "threat_summary": "No behavioral mismatches detected",
                            "threat_names": [],
                            "total_findings": 0,
                            "source_file": source_file,
                            "mcp_taxonomies": [],
                        }
                    },
                }
            )

    if not results:
        results.append(
            {
                "tool_name": "No MCP functions found",
                "tool_description": f"No @mcp.tool() decorators found in {source_path}",
                "status": "completed",
                "is_safe": True,
                "findings": {},
            }
        )

    return results


async def _run_behavioral_analyzer_on_source(source_path: str) -> List[Dict[str, Any]]:
    """Run behavioral analyzer on source code and format results.

    Args:
        source_path: Path to Python file or directory to analyze

    Returns:
        List of formatted result dictionaries containing every MCP tool the
        analyzer visited, regardless of whether it produced a finding. Tools
        with no behavioral mismatch are included with ``is_safe=True``.
    """
    from mcpscanner.core.analyzers.behavioral import BehavioralCodeAnalyzer

    cfg = _build_config([AnalyzerEnum.BEHAVIORAL])
    analyzer = BehavioralCodeAnalyzer(cfg)

    findings = await analyzer.analyze(source_path, context={"file_path": source_path})

    return _build_behavioral_results(analyzer, findings, source_path)


def _display_scan_error(
    exc: Exception,
    *,
    server_url: Optional[str] = None,
    verbose: bool = False,
    out: Optional[Console] = None,
) -> None:
    """Render a scan-time exception as a Rich panel.

    Shared by scan_mcp_server_direct and main()'s own top-level scan
    try/except -- the latter is the handler real `mcp-scanner scan ...`
    invocations actually hit on a connection failure, so it needs the
    same styling and escaping as scan_mcp_server_direct's, not a
    separate plain print().

    `out` lets each call site keep its own pre-existing output stream
    (scan_mcp_server_direct always printed to stdout; main()'s top-level
    handler always printed to stderr, the conventional stream for a CLI
    tool's own errors) -- defaults to the shared stdout `console`.
    """
    out = out or console
    if exc.__class__.__name__ in (
        "MCPConnectionError",
        "MCPAuthenticationError",
        "MCPServerNotFoundError",
    ):
        tips = ""
        if verbose and server_url:
            tips = (
                "\n\n[bold]Troubleshooting tips:[/bold]\n"
                f"  - Make sure an MCP server is running at {escape(server_url)}\n"
                "  - Verify the URL is correct (including protocol and port)\n"
                "  - Check if the server is accessible from your network"
            )
        # soft_wrap=False here, overriding the shared console's default:
        # a Panel can't let content overflow its border, so with soft
        # wrapping on, Rich crops the message after the first line
        # instead of wrapping it -- silently dropping the rest of the
        # error. Wrapping (not cropping) is what we actually want inside
        # a bordered box; soft_wrap=True on the console is there for
        # plain text and table cells, where the alternative is a forced
        # line break instead of narrower-than-necessary cropping.
        out.print(
            Panel(
                f"{escape(_terminal_safe(str(exc)))}{tips}",
                title="[bold red]Connection Error[/bold red]",
                border_style="red",
            ),
            soft_wrap=False,
        )
        return
    out.print(
        Panel(
            escape(_terminal_safe(str(exc))),
            title="[bold red]Error scanning server[/bold red]",
            border_style="red",
        ),
        soft_wrap=False,
    )


async def scan_mcp_server_direct(
    server_url: str,
    analyzers: List[AnalyzerEnum],
    output_file: Optional[str] = None,
    verbose: bool = False,
    rules_path: Optional[str] = None,
    endpoint_url: Optional[str] = None,
) -> List[Any]:
    """
    Perform comprehensive security scanning of an MCP server using Scanner directly.

    Args:
        server_url: URL of the MCP server to scan
        analyzers: List of analyzers to run
        output_file: Optional file to save the scan results
        verbose: Whether to print verbose output
        rules_path: Optional custom path to YARA rules directory

    Returns:
        List of scan results
    """
    if verbose:
        enabled_analyzers = [analyzer.value.upper() for analyzer in analyzers]
        print(f"🔍 Scanning MCP server: {server_url}")
        print(
            f"   Analyzers: {', '.join(enabled_analyzers) if enabled_analyzers else 'None'}"
        )
        if rules_path:
            print(f"   Custom YARA Rules: {rules_path}")

    try:
        config = _build_config(analyzers, endpoint_url)
        scanner = Scanner(config, rules_dir=rules_path)

        # Scan all tools on the server
        start_time = time.time()
        results = await scanner.scan_remote_server_tools(
            server_url, auth=None, analyzers=analyzers
        )
        elapsed_time = time.time() - start_time

        if verbose:
            print(
                f"✅ Scan completed in {elapsed_time:.2f}s - Found {len(results)} tools"
            )

        # Normalize ScanResult objects
        json_results = await results_to_json(results)

        if output_file:
            with open(output_file, "w", encoding="utf-8") as f:
                json.dump(json_results, f, indent=2)
            if verbose:
                print(f"Results saved to {output_file}")

        return json_results

    except Exception as e:
        _display_scan_error(e, server_url=server_url, verbose=verbose)
        if verbose and e.__class__.__name__ not in (
            "MCPConnectionError",
            "MCPAuthenticationError",
            "MCPServerNotFoundError",
        ):
            traceback.print_exc()
        return []


_SEVERITY_STYLES = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "bold yellow",
    "LOW": "bold cyan",
}


def _severity_style(severity: str) -> str:
    return _SEVERITY_STYLES.get(str(severity).upper(), "bold")


def display_results(results: Dict[str, Any], detailed: bool = False) -> None:
    """
    Display the scan results in a readable format.

    Args:
        results: Scan results from the MCP Scanner API
        detailed: Whether to show detailed results
    """
    results = _terminal_safe(results)
    console.print()
    console.rule("[bold]MCP Scanner Results[/bold]")
    console.print()

    console.print(f"Server URL: {escape(str(results.get('server_url', 'N/A')))}")

    # Display scan results
    scan_results = results.get("scan_results", [])
    console.print(f"Tools scanned: {len(scan_results)}")

    safe_tools = [tool for tool in scan_results if tool.get("is_safe") is True]
    unsafe_tools = [tool for tool in scan_results if tool.get("is_safe") is False]
    incomplete_tools = [tool for tool in scan_results if tool.get("is_safe") is None]

    console.print(f"[green]Safe tools: {len(safe_tools)}[/green]")
    console.print(
        f"[red]Unsafe tools: {len(unsafe_tools)}[/red]"
        if unsafe_tools
        else f"Unsafe tools: {len(unsafe_tools)}"
    )
    console.print(f"Incomplete tools: {len(incomplete_tools)}")

    if incomplete_tools:
        console.print()
        console.rule("[bold yellow]Incomplete Tools[/bold yellow]")
        console.print()
        for tool in incomplete_tools:
            console.print(
                f"{escape(str(tool.get('tool_name', 'Unknown')))}: "
                f"{escape(str(tool.get('status', 'unknown')))}"
            )
            for error in tool.get("analyzer_errors", []):
                console.print(
                    f"   {escape(str(error.get('analyzer', 'Unknown')))} analyzer failed"
                )

    # Display unsafe tools
    if unsafe_tools:
        console.print()
        console.rule("[bold red]Unsafe Tools[/bold red]")
        console.print()

        summary_table = Table(show_header=True, header_style="bold")
        summary_table.add_column("#", justify="right")
        summary_table.add_column("Tool")
        summary_table.add_column("Findings", justify="right")
        for i, tool in enumerate(unsafe_tools, 1):
            findings = tool.get("findings", {})
            total_findings = sum(
                analyzer_data.get("total_findings", 0)
                for analyzer_data in findings.values()
                if isinstance(analyzer_data, dict)
            )
            summary_table.add_row(
                str(i),
                escape(str(tool.get("tool_name", "Unknown"))),
                str(total_findings),
            )
        console.print(summary_table)
        console.print()

        for i, tool in enumerate(unsafe_tools, 1):
            console.print(f"{i}. {escape(str(tool.get('tool_name', 'Unknown')))}")
            findings = tool.get("findings", {})

            # Count total findings across all analyzers
            total_findings = sum(
                analyzer_data.get("total_findings", 0)
                for analyzer_data in findings.values()
                if isinstance(analyzer_data, dict)
            )
            console.print(f"   Findings: {total_findings}")

            if detailed and findings:
                finding_num = 1
                for analyzer_name, analyzer_data in findings.items():
                    if (
                        isinstance(analyzer_data, dict)
                        and analyzer_data.get("total_findings", 0) > 0
                    ):
                        # Clean up analyzer name for display
                        clean_analyzer_name = analyzer_name.replace(
                            "_analyzer", ""
                        ).upper()

                        threat_summary = escape(
                            str(analyzer_data.get("threat_summary", "No summary"))
                        )
                        console.print(f"   {finding_num}. {threat_summary}")
                        severity = analyzer_data.get("severity", "Unknown")
                        console.print(
                            f"      Severity: [{_severity_style(severity)}]"
                            f"{escape(str(severity))}[/]"
                        )
                        console.print(f"      Analyzer: {escape(clean_analyzer_name)}")

                        # Display threat types if available
                        threat_names = analyzer_data.get("threat_names", [])
                        if threat_names:
                            threat_display = escape(
                                ", ".join(
                                    t.replace("_", " ").title() for t in threat_names
                                )
                            )
                            console.print(f"      Threats: {threat_display}")

                        # Display MCP Taxonomy if available
                        mcp_taxonomy = analyzer_data.get("mcp_taxonomy")
                        if mcp_taxonomy:
                            aitech = mcp_taxonomy.get("aitech")
                            aitech_name = mcp_taxonomy.get("aitech_name")
                            aisubtech = mcp_taxonomy.get("aisubtech")
                            aisubtech_name = mcp_taxonomy.get("aisubtech_name")
                            description = mcp_taxonomy.get("description")

                            if aitech:
                                console.print(
                                    f"      Technique: {escape(str(aitech))} - "
                                    f"{escape(str(aitech_name))}"
                                )
                            if aisubtech:
                                console.print(
                                    f"      Sub-Technique: {escape(str(aisubtech))} - "
                                    f"{escape(str(aisubtech_name))}"
                                )
                            if description:
                                console.print(
                                    f"      Description: {escape(str(description))}"
                                )

                        console.print()
                        finding_num += 1
            console.print()


def display_prompt_results_table(
    results: List[Dict[str, Any]], server_url: str
) -> None:
    """Display prompt scan results in table format."""
    results = _terminal_safe(results)
    try:
        from tabulate import tabulate
    except ImportError:
        print("⚠️  tabulate package not installed. Install with: pip install tabulate")
        print("Falling back to summary format...\n")
        display_prompt_results(results, server_url, detailed=False)
        return

    print("\n=== MCP Prompt Scanner Results (Table) ===\n")
    print(f"Server URL: {server_url}\n")

    # Prepare table data
    table_data = []
    for result in results:
        status_icon = _safety_status_icon(result.get("is_safe"))
        prompt_name = result.get("prompt_name", "Unknown")
        desc = result.get("prompt_description", "")
        desc_short = desc[:40] + "..." if len(desc) > 40 else desc
        findings_count = len(result.get("findings", []))
        status = result.get("status", "unknown")

        table_data.append(
            [status_icon, prompt_name, desc_short, findings_count, status]
        )

    headers = ["Status", "Prompt Name", "Description", "Findings", "Scan Status"]
    print(tabulate(table_data, headers=headers, tablefmt="grid"))

    # Summary
    safe = sum(1 for r in results if r.get("is_safe") is True)
    unsafe = sum(1 for r in results if r.get("is_safe") is False)
    unknown = sum(1 for r in results if r.get("is_safe") is None)
    print(
        f"\n📊 Summary: {len(results)} total | {safe} safe | {unsafe} unsafe | {unknown} unknown"
    )


def display_resource_results_table(
    results: List[Dict[str, Any]], server_url: str
) -> None:
    """Display resource scan results in table format."""
    results = _terminal_safe(results)
    try:
        from tabulate import tabulate
    except ImportError:
        print("⚠️  tabulate package not installed. Install with: pip install tabulate")
        print("Falling back to summary format...\n")
        display_resource_results(results, server_url, detailed=False)
        return

    print("\n=== MCP Resource Scanner Results (Table) ===\n")
    print(f"Server URL: {server_url}\n")

    # Prepare table data
    table_data = []
    for result in results:
        status = result.get("status", "unknown")

        if status in {"completed", "partial"}:
            status_icon = _safety_status_icon(_cli_resource_is_safe(result))
        elif status == "skipped":
            status_icon = _status_marker("⏭️", "[SKIPPED]")
        else:
            status_icon = _status_marker("❌", "[FAILED]")

        resource_name = _resource_display_name(result)
        uri = result.get("resource_uri", "N/A")
        uri_short = uri[:40] + "..." if len(uri) > 40 else uri
        mime_type = result.get("resource_mime_type", "unknown")
        findings_count = _resource_table_findings(result)

        table_data.append(
            [status_icon, resource_name, uri_short, mime_type, findings_count, status]
        )

    headers = ["Status", "Resource Name", "URI", "MIME Type", "Findings", "Scan Status"]
    print(tabulate(table_data, headers=headers, tablefmt="grid"))

    # Summary
    completed = [r for r in results if r.get("status") == "completed"]
    partial = [r for r in results if r.get("status") == "partial"]
    skipped = [r for r in results if r.get("status") == "skipped"]
    failed = [r for r in results if r.get("status") == "failed"]
    safe = sum(1 for r in results if _cli_resource_is_safe(r) is True)
    unsafe = sum(1 for r in results if _cli_resource_is_safe(r) is False)
    unknown = sum(1 for r in results if _cli_resource_is_safe(r) is None)

    print(
        f"\n📊 Summary: {len(results)} total | {len(completed)} completed | {len(partial)} partial | {len(skipped)} skipped | {len(failed)} failed"
    )
    print(f"   Security: {safe} safe | {unsafe} unsafe | {unknown} unknown")


def display_prompt_results(
    results: List[Dict[str, Any]], server_url: str, detailed: bool = False
) -> None:
    """
    Display prompt scan results in a readable format.

    Args:
        results: List of prompt scan results
        server_url: The server URL that was scanned
        detailed: Whether to show detailed results
    """
    results = _terminal_safe(results)
    print("\n=== MCP Prompt Scanner Results ===\n")
    print(f"Server URL: {server_url}")
    print(f"Prompts scanned: {len(results)}")

    safe_prompts = [p for p in results if p.get("is_safe") is True]
    unsafe_prompts = [p for p in results if p.get("is_safe") is False]
    incomplete_prompts = [p for p in results if p.get("is_safe") is None]

    print(f"Safe prompts: {len(safe_prompts)}")
    print(f"Unsafe prompts: {len(unsafe_prompts)}")
    print(f"Incomplete prompts: {len(incomplete_prompts)}")

    if incomplete_prompts:
        print("\n=== Incomplete Prompts ===\n")
        for prompt in incomplete_prompts:
            print(
                f"{prompt.get('prompt_name', 'Unknown')}: {prompt.get('status', 'unknown')}"
            )
            for error in prompt.get("analyzer_errors", []):
                print(f"   {error.get('analyzer', 'Unknown')} analyzer failed")

    # Display unsafe prompts
    if unsafe_prompts:
        print("\n=== Unsafe Prompts ===\n")
        for i, prompt in enumerate(unsafe_prompts, 1):
            print(f"{i}. {prompt.get('prompt_name', 'Unknown')}")
            if prompt.get("prompt_description"):
                desc = prompt["prompt_description"]
                print(f"   Description: {desc[:80]}{'...' if len(desc) > 80 else ''}")

            findings = prompt.get("findings", [])
            print(f"   Findings: {len(findings)}")

            if detailed and findings:
                for j, finding in enumerate(findings, 1):
                    print(f"   {j}. {finding.get('summary', 'No summary')}")
                    print(f"      Severity: {finding.get('severity', 'Unknown')}")
                    print(f"      Analyzer: {finding.get('analyzer', 'Unknown')}")

                    details = finding.get("details", {})
                    if details.get("primary_threats"):
                        threats = ", ".join(
                            [
                                t.replace("_", " ").title()
                                for t in details["primary_threats"]
                            ]
                        )
                        print(f"      Threats: {threats}")

                    mcp_taxonomy = finding.get("mcp_taxonomy")
                    if mcp_taxonomy:
                        aitech = mcp_taxonomy.get("aitech")
                        aitech_name = mcp_taxonomy.get("aitech_name")
                        aisubtech = mcp_taxonomy.get("aisubtech")
                        aisubtech_name = mcp_taxonomy.get("aisubtech_name")
                        description = mcp_taxonomy.get("description")

                        if aitech:
                            print(f"      Technique: {aitech} - {aitech_name}")
                        if aisubtech:
                            print(
                                f"      Sub-Technique: {aisubtech} - {aisubtech_name}"
                            )
                        if description:
                            print(f"      Description: {description}")
                    print()
            print()

    # Display safe prompts if detailed
    if detailed and safe_prompts:
        print("\n=== Safe Prompts ===\n")
        for i, prompt in enumerate(safe_prompts, 1):
            print(f"{i}. {prompt.get('prompt_name', 'Unknown')}")
            if prompt.get("prompt_description"):
                desc = prompt["prompt_description"]
                print(f"   Description: {desc[:80]}{'...' if len(desc) > 80 else ''}")
            print()


def _is_template_discovery(result: Any) -> bool:
    """The synthetic row for a failed resources/templates/list call."""
    return Scanner.is_template_listing_failure(result)


def _cli_resource_is_safe(result: Any) -> Optional[bool]:
    """Public safety. A failed template listing is incomplete coverage."""
    if _is_template_discovery(result):
        return None
    if isinstance(result, dict):
        return result.get("is_safe")
    return getattr(result, "is_safe", None)


def _resource_table_findings(result: Dict[str, Any]) -> Any:
    """Finding cell. A failed infrastructure row shows the error type."""
    status = result.get("status", "unknown")
    if status in {"completed", "partial"}:
        return len(result.get("findings") or [])
    for finding in _infrastructure_findings(result):
        details = finding.get("details") or {}
        error_type = details.get("error_type") if isinstance(details, dict) else None
        if error_type:
            return str(error_type)
    return "-"


def _infrastructure_findings(result: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [
        finding
        for finding in (result.get("findings") or [])
        if finding.get("threat_category") == "ANALYZER INFRASTRUCTURE"
    ]


def _template_metadata_analyzed(result: Dict[str, Any]) -> bool:
    """True when analyzers ran on the template's advertised metadata.

    A failed status with analyzer errors means every invocation failed
    after the metadata was sent. A coverage limit has no analyzer errors
    because the analyzers were not called.
    """
    if result.get("status") in {"completed", "partial"}:
        return True
    return bool(result.get("analyzer_errors"))


def _resource_display_name(result: Dict[str, Any]) -> str:
    """Label a template so its description scan is not read as a body scan."""
    name = result.get("resource_name") or "Unknown"
    if result.get("is_template") and not _is_template_discovery(result):
        if _template_metadata_analyzed(result):
            return f"{name} (template description)"
        if result.get("status") == "skipped":
            return f"{name} (template skipped)"
        return f"{name} (template not scanned)"
    return name


def _print_resource_identity(resource: Dict[str, Any]) -> None:
    print(f"   URI: {resource.get('resource_uri', 'N/A')}")
    print(f"   MIME Type: {resource.get('resource_mime_type', 'unknown')}")
    if _is_template_discovery(resource):
        print("   Template listing did not finish.")
    elif resource.get("is_template") and _template_metadata_analyzed(resource):
        print("   Scanned template metadata; the resource body was not read.")
    elif resource.get("is_template"):
        print("   Template metadata was not scanned.")


def display_resource_results(
    results: List[Dict[str, Any]], server_url: str, detailed: bool = False
) -> None:
    """
    Display resource scan results in a readable format.

    Args:
        results: List of resource scan results
        server_url: The server URL that was scanned
        detailed: Whether to show detailed results
    """
    results = _terminal_safe(results)
    print("\n=== MCP Resource Scanner Results ===\n")
    print(f"Server URL: {server_url}")
    print(f"Resources found: {len(results)}")

    completed = [r for r in results if r.get("status") == "completed"]
    partial = [r for r in results if r.get("status") == "partial"]
    skipped = [r for r in results if r.get("status") == "skipped"]
    failed = [r for r in results if r.get("status") == "failed"]

    print(f"Scanned: {len(completed)}")
    print(f"Partial: {len(partial)}")
    print(f"Skipped: {len(skipped)}")
    print(f"Failed: {len(failed)}")

    safe_resources = [r for r in results if _cli_resource_is_safe(r) is True]
    unsafe_resources = [r for r in results if _cli_resource_is_safe(r) is False]
    incomplete_resources = [
        r for r in results if _cli_resource_is_safe(r) is None
    ]

    print(f"Safe resources: {len(safe_resources)}")
    print(f"Unsafe resources: {len(unsafe_resources)}")
    print(f"Incomplete resources: {len(incomplete_resources)}")
    template_count = sum(
        1
        for r in results
        if r.get("is_template")
        and not _is_template_discovery(r)
        and _template_metadata_analyzed(r)
    )
    if template_count:
        print(
            f"Template descriptions: {template_count} "
            "(resource bodies were not read)"
        )

    # Display unsafe resources
    if unsafe_resources:
        print("\n=== Unsafe Resources ===\n")
        for i, resource in enumerate(unsafe_resources, 1):
            print(f"{i}. {_resource_display_name(resource)}")
            _print_resource_identity(resource)

            findings = resource.get("findings", [])
            print(f"   Findings: {len(findings)}")
            if not detailed:
                for finding in _infrastructure_findings(resource):
                    summary = finding.get("summary") or ""
                    if summary:
                        print(f"   {summary}")

            if detailed and findings:
                for j, finding in enumerate(findings, 1):
                    print(f"   {j}. {finding.get('summary', 'No summary')}")
                    print(f"      Severity: {finding.get('severity', 'Unknown')}")
                    print(f"      Analyzer: {finding.get('analyzer', 'Unknown')}")

                    details = finding.get("details", {})
                    if details.get("primary_threats"):
                        threats = ", ".join(
                            [
                                t.replace("_", " ").title()
                                for t in details["primary_threats"]
                            ]
                        )
                        print(f"      Threats: {threats}")

                    # Display MCP Taxonomy if available
                    mcp_taxonomy = finding.get("mcp_taxonomy")
                    if mcp_taxonomy:
                        aitech = mcp_taxonomy.get("aitech")
                        aitech_name = mcp_taxonomy.get("aitech_name")
                        aisubtech = mcp_taxonomy.get("aisubtech")
                        aisubtech_name = mcp_taxonomy.get("aisubtech_name")
                        description = mcp_taxonomy.get("description")

                        if aitech:
                            print(f"      Technique: {aitech} - {aitech_name}")
                        if aisubtech:
                            print(
                                f"      Sub-Technique: {aisubtech} - {aisubtech_name}"
                            )
                        if description:
                            print(f"      Description: {description}")
                    print()
            print()

    if incomplete_resources:
        print("\n=== Incomplete Resources ===\n")
        for resource in incomplete_resources:
            print(
                f"{_resource_display_name(resource)}: "
                f"{resource.get('status', 'unknown')}"
            )
            if _is_template_discovery(resource):
                print("   Template listing did not finish.")
            for finding in _infrastructure_findings(resource):
                summary = finding.get("summary") or ""
                if summary:
                    print(f"   {summary}")
            for error in resource.get("analyzer_errors", []):
                print(f"   {error.get('analyzer', 'Unknown')} analyzer failed")

    # Display safe resources if detailed
    if detailed and safe_resources:
        print("\n=== Safe Resources ===\n")
        for i, resource in enumerate(safe_resources, 1):
            print(f"{i}. {_resource_display_name(resource)}")
            _print_resource_identity(resource)
            print()

    # Display skipped resources if any
    if skipped and detailed:
        print("\n=== Skipped Resources ===\n")
        for i, resource in enumerate(skipped, 1):
            print(f"{i}. {_resource_display_name(resource)}")
            _print_resource_identity(resource)
            print()


def display_instructions_results_table(
    results: List[Dict[str, Any]], server_url: str
) -> None:
    """Display instructions scan results in table format."""
    results = _terminal_safe(results)
    try:
        from tabulate import tabulate
    except ImportError:
        print("⚠️  tabulate package not installed. Install with: pip install tabulate")
        print("Falling back to summary format...\n")
        display_instructions_results(results, server_url, detailed=False)
        return

    print("\n=== MCP Instructions Scanner Results (Table) ===\n")
    print(f"Server URL: {server_url}\n")

    # Prepare table data
    table_data = []
    for result in results:
        status = result.get("status", "unknown")
        status_icon = _safety_status_icon(result.get("is_safe"))
        server_name = result.get("server_name", "Unknown")
        protocol_version = result.get("protocol_version", "N/A")
        findings_count = len(result.get("findings", []))
        instructions_preview = (
            result.get("instructions", "")[:50] + "..."
            if len(result.get("instructions", "")) > 50
            else result.get("instructions", "")
        )

        table_data.append(
            [
                status_icon,
                server_name,
                protocol_version,
                instructions_preview,
                findings_count,
                status,
            ]
        )

    headers = [
        "Status",
        "Server Name",
        "Protocol",
        "Instructions Preview",
        "Findings",
        "Scan Status",
    ]
    print(tabulate(table_data, headers=headers, tablefmt="grid"))

    # Summary
    safe = sum(1 for r in results if r.get("is_safe") is True)
    unsafe = sum(1 for r in results if r.get("is_safe") is False)
    unknown = sum(1 for r in results if r.get("is_safe") is None)
    print(
        f"\n📊 Summary: {len(results)} scanned | {safe} safe | {unsafe} unsafe | {unknown} unknown"
    )


def display_instructions_results(
    results: List[Dict[str, Any]], server_url: str, detailed: bool = False
) -> None:
    """Display instructions scan results in a readable format.

    Args:
        results: List of instructions scan results
        server_url: The server URL that was scanned
        detailed: Whether to show detailed results
    """
    results = _terminal_safe(results)
    print("\n=== MCP Instructions Scanner Results ===\n")
    print(f"Server URL: {server_url}")
    print(f"Instructions scanned: {len(results)}")

    safe_instructions = [i for i in results if i.get("is_safe") is True]
    unsafe_instructions = [i for i in results if i.get("is_safe") is False]
    incomplete_instructions = [i for i in results if i.get("is_safe") is None]

    print(f"Safe: {len(safe_instructions)}")
    print(f"Unsafe: {len(unsafe_instructions)}")
    print(f"Incomplete: {len(incomplete_instructions)}")

    if incomplete_instructions:
        print("\n=== Incomplete Instructions ===\n")
        for instr in incomplete_instructions:
            print(
                f"{instr.get('server_name', 'Unknown')}: {instr.get('status', 'unknown')}"
            )
            for error in instr.get("analyzer_errors", []):
                print(f"   {error.get('analyzer', 'Unknown')} analyzer failed")

    # Display unsafe instructions
    if unsafe_instructions:
        print("\n=== Unsafe Instructions ===\n")
        for i, instr in enumerate(unsafe_instructions, 1):
            print(f"{i}. Server: {instr.get('server_name', 'Unknown')}")
            print(f"   Protocol: {instr.get('protocol_version', 'N/A')}")
            instructions_text = instr.get("instructions", "")
            if instructions_text:
                preview = (
                    instructions_text[:100] + "..."
                    if len(instructions_text) > 100
                    else instructions_text
                )
                print(f"   Instructions: {preview}")

            findings = instr.get("findings", [])
            print(f"   Findings: {len(findings)}")

            if detailed and findings:
                for j, finding in enumerate(findings, 1):
                    print(f"   {j}. {finding.get('summary', 'No summary')}")
                    print(f"      Severity: {finding.get('severity', 'Unknown')}")
                    print(f"      Analyzer: {finding.get('analyzer', 'Unknown')}")

                    details = finding.get("details", {})
                    if details.get("primary_threats"):
                        threats = ", ".join(
                            [
                                t.replace("_", " ").title()
                                for t in details["primary_threats"]
                            ]
                        )
                        print(f"      Threats: {threats}")

                    mcp_taxonomy = finding.get("mcp_taxonomy")
                    if mcp_taxonomy:
                        aitech = mcp_taxonomy.get("aitech")
                        aitech_name = mcp_taxonomy.get("aitech_name")
                        aisubtech = mcp_taxonomy.get("aisubtech")
                        aisubtech_name = mcp_taxonomy.get("aisubtech_name")
                        description = mcp_taxonomy.get("description")

                        if aitech:
                            print(f"      Technique: {aitech} - {aitech_name}")
                        if aisubtech:
                            print(
                                f"      Sub-Technique: {aisubtech} - {aisubtech_name}"
                            )
                        if description:
                            print(f"      Description: {description}")
                    print()
            print()

    # Display safe instructions if detailed
    if detailed and safe_instructions:
        print("\n=== Safe Instructions ===\n")
        for i, instr in enumerate(safe_instructions, 1):
            print(f"{i}. Server: {instr.get('server_name', 'Unknown')}")
            print(f"   Protocol: {instr.get('protocol_version', 'N/A')}")
            instructions_text = instr.get("instructions", "")
            if instructions_text:
                preview = (
                    instructions_text[:100] + "..."
                    if len(instructions_text) > 100
                    else instructions_text
                )
                print(f"   Instructions: {preview}")
            print()


def _static_scan_label(args: argparse.Namespace) -> str:
    """Report label for ``static`` scans: the files that were scanned.

    ``static`` reads local JSON files and never contacts a server, so the
    global ``--server-url`` default must not be shown as the scan target.
    """
    files = [
        path
        for path in (
            getattr(args, "tools", None),
            getattr(args, "prompts", None),
            getattr(args, "resources", None),
        )
        if path
    ]
    return f"static:{','.join(files)}"


async def main():
    """Main entry point for the script."""
    behavioral_incomplete_reasons: List[str] = []
    parser = argparse.ArgumentParser(
        description="MCP Security Scanner - Comprehensive security analysis for MCP servers",
        epilog="""Examples:
  # Live server scanning:
  %(prog)s                                                    # Basic security scan with summary (all analyzers)
  %(prog)s --api-key YOUR_API_KEY --endpoint-url <your-endpoint> # Scan with an endpoint
  %(prog)s --format detailed --api-key YOUR_API_KEY         # Detailed security findings report with API
  %(prog)s --format by_analyzer --llm-api-key YOUR_LLM_KEY  # Group findings by analysis engine with LLM
  %(prog)s --format table --analyzers yara                  # YARA-only scanning with table format
  %(prog)s --analyzers api,yara --severity-filter high      # API and YARA analysis, high severity only
  %(prog)s --analyzer-filter llm_analyzer --stats           # Show only LLM analysis with statistics
  %(prog)s --tool-filter "database" --output results.json  # Filter and save results to file
  %(prog)s --analyzers llm --raw                            # LLM-only scan with raw JSON output
  %(prog)s --analyzers api,llm --hide-safe                  # API and LLM scan, hide safe results
  %(prog)s --scan-known-configs --expand-vars auto          # Scan configs with OS-appropriate expansion
  %(prog)s --scan-known-configs --expand-vars linux/mac         # Expand $VAR and ${VAR} only (POSIX)
  %(prog)s --scan-known-configs --expand-vars windows       # Expand %%VAR%% only (Windows style)

  # Static file scanning (CI/CD friendly):
  %(prog)s static --tools tools.json --analyzers yara                         # Scan static tools file
  %(prog)s static --prompts prompts.json --analyzers llm                     # Scan prompts file
  %(prog)s static --resources resources.json --analyzers yara                # Scan resources file
  %(prog)s static --tools t.json --prompts p.json --analyzers yara,llm,api   # Scan all three types
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    # Subcommands for scan modes (remote, stdio, config, known-configs, prompts, resources, instructions, static)
    subparsers = parser.add_subparsers(dest="cmd")

    # Static file scanning subcommand
    p_static = subparsers.add_parser(
        "static", help="Scan pre-generated MCP JSON files (offline/CI-CD mode)"
    )
    p_static.add_argument(
        "--tools",
        help="Path to tools JSON file (MCP tools/list output)",
    )
    p_static.add_argument(
        "--prompts",
        help="Path to prompts JSON file (MCP prompts/list output)",
    )
    p_static.add_argument(
        "--resources",
        help="Path to resources JSON file (MCP resources/list output)",
    )
    p_static.add_argument(
        "--mime-types",
        default=",".join(MCPScannerConstants.DEFAULT_RESOURCE_MIME_TYPES),
        help="Comma-separated MIME types for resource scanning (default: %(default)s)",
    )

    p_remote = subparsers.add_parser(
        "remote", help="Scan a remote MCP server (SSE or streamable HTTP)"
    )
    p_remote.add_argument(
        "--server-url",
        required=True,
        help="URL of the MCP server to scan",
    )
    p_remote.add_argument(
        "--bearer-token",
        help="Bearer token to use for remote MCP server authentication (Authorization: Bearer <token>)",
    )
    p_remote.add_argument(
        "--header",
        action="append",
        dest="custom_headers",
        metavar="NAME:VALUE",
        help="Custom HTTP header in format 'Name: Value'. Can be specified multiple times.",
    )

    # Prompts subcommand
    p_prompts = subparsers.add_parser("prompts", help="Scan prompts on an MCP server")
    p_prompts.add_argument(
        "--server-url",
        required=True,
        help="URL of the MCP server to scan",
    )
    p_prompts.add_argument(
        "--bearer-token",
        help="Bearer token for authentication",
    )
    p_prompts.add_argument(
        "--header",
        action="append",
        dest="custom_headers",
        metavar="NAME:VALUE",
        help="Custom HTTP header in format 'Name: Value'. Can be specified multiple times.",
    )
    p_prompts.add_argument(
        "--prompt-name",
        help="Scan a specific prompt by name (if not provided, scans all prompts)",
    )

    # Resources subcommand
    p_resources = subparsers.add_parser(
        "resources", help="Scan resources on an MCP server"
    )
    p_resources.add_argument(
        "--server-url",
        required=True,
        help="URL of the MCP server to scan",
    )
    p_resources.add_argument(
        "--bearer-token",
        help="Bearer token for authentication",
    )
    p_resources.add_argument(
        "--header",
        action="append",
        dest="custom_headers",
        metavar="NAME:VALUE",
        help="Custom HTTP header in format 'Name: Value'. Can be specified multiple times.",
    )
    p_resources.add_argument(
        "--resource-uri",
        help="Scan a specific resource by URI (if not provided, scans all resources)",
    )
    p_resources.add_argument(
        "--mime-types",
        default=",".join(MCPScannerConstants.DEFAULT_RESOURCE_MIME_TYPES),
        help="Comma-separated list of allowed MIME types (default: %(default)s)",
    )

    # Instructions subcommand
    p_instructions = subparsers.add_parser(
        "instructions", help="Scan server instructions on an MCP server"
    )
    p_instructions.add_argument(
        "--server-url",
        required=True,
        help="URL of the MCP server to scan",
    )
    p_instructions.add_argument(
        "--bearer-token",
        help="Bearer token for authentication",
    )
    p_instructions.add_argument(
        "--header",
        action="append",
        dest="custom_headers",
        metavar="NAME:VALUE",
        help="Custom HTTP header in format 'Name: Value'. Can be specified multiple times.",
    )

    p_protocol = subparsers.add_parser(
        "protocol", help="Run read-only HTTP protocol checks on an MCP server"
    )
    p_protocol.add_argument("--server-url", required=True, help="MCP HTTP endpoint URL")
    p_protocol.add_argument(
        "--timeout", type=float, default=10.0, help="HTTP timeout in seconds"
    )

    # VirusTotal subcommand - scan files/directories for malware
    p_virustotal = subparsers.add_parser(
        "virustotal",
        help="Scan files or directories for malware using VirusTotal",
    )
    p_virustotal.add_argument(
        "scan_path",
        help="Path to a file or directory to scan with VirusTotal",
    )
    p_virustotal.add_argument(
        "--output",
        "-o",
        # SUPPRESS keeps a top-level --output given before the subcommand
        default=argparse.SUPPRESS,
        help="Save scan results to a file",
    )
    p_virustotal.add_argument(
        "--verbose", "-v", action="store_true", help="Print verbose output"
    )
    p_virustotal.add_argument(
        "--raw", "-r", action="store_true", help="Print raw JSON output"
    )
    p_virustotal.add_argument(
        "--detailed", "-d", action="store_true", help="Show detailed results"
    )
    p_virustotal.add_argument(
        "--format",
        choices=[
            "raw", "summary", "detailed", "by_tool",
            "by_analyzer", "by_severity", "table",
        ],
        default="summary",
        help="Output format (default: %(default)s)",
    )

    # Behavioral subcommand - scan local source code
    p_behavioral = subparsers.add_parser(
        "behavioral",
        help="Scan MCP server source code for docstring/behavior mismatches",
    )
    p_behavioral.add_argument(
        "source_path",
        help="Path to MCP server source code file or directory",
    )
    p_behavioral.add_argument(
        "--no-alignment",
        action="store_true",
        help=(
            "Skip LLM alignment verification (no MCP_SCANNER_LLM_API_KEY "
            "needed) and run YARA pattern detection over the extracted MCP "
            "tool source instead"
        ),
    )
    p_behavioral.add_argument(
        "--output",
        "-o",
        # SUPPRESS keeps a top-level --output given before the subcommand
        default=argparse.SUPPRESS,
        help="Save scan results to a file",
    )
    p_behavioral.add_argument(
        "--verbose", "-v", action="store_true", help="Print verbose output"
    )
    p_behavioral.add_argument(
        "--raw", "-r", action="store_true", help="Print raw JSON output"
    )
    p_behavioral.add_argument(
        "--detailed", "-d", action="store_true", help="Show detailed results"
    )
    p_behavioral.add_argument(
        "--format",
        choices=[
            "raw",
            "summary",
            "detailed",
            "by_tool",
            "by_analyzer",
            "by_severity",
            "table",
        ],
        default="summary",
        help="Output format (default: %(default)s)",
    )

    # PyPI package scan subcommand (Docker-sandboxed by default)
    p_pypi = subparsers.add_parser(
        "pypi-scan",
        help="Download and scan a PyPI package in a Docker sandbox",
    )
    p_pypi.add_argument("package", help="PyPI package name (e.g., flask)")
    p_pypi.add_argument(
        "--version", help="Specific package version (default: latest)"
    )
    p_pypi.add_argument(
        "--output",
        "-o",
        # SUPPRESS keeps a top-level --output given before the subcommand
        default=argparse.SUPPRESS,
        help="Save scan results to a file",
    )
    p_pypi.add_argument(
        "--verbose", "-v", action="store_true", help="Print verbose output"
    )
    p_pypi.add_argument(
        "--raw", "-r", action="store_true", help="Print raw JSON output"
    )
    p_pypi.add_argument(
        "--detailed", "-d", action="store_true", help="Show detailed results"
    )
    p_pypi.add_argument(
        "--format",
        choices=[
            "raw", "summary", "detailed", "by_tool",
            "by_analyzer", "by_severity", "table",
        ],
        default="summary",
        help="Output format (default: %(default)s)",
    )
    p_pypi.add_argument(
        "--rebuild-image",
        action="store_true",
        help="Force rebuild of the Docker scanner image",
    )
    p_pypi.add_argument(
        "--no-docker",
        action="store_true",
        help=(
            "Run the PyPI scan locally without Docker. Intended for SDK / CI "
            "environments where Docker is unavailable; archives are size-capped "
            "and extracted via tarfile data filter. The package's own code is "
            "never executed, but local mode is a weaker sandbox than Docker."
        ),
    )

    # npm package scan subcommand (Docker-sandboxed by default; --no-docker
    # opt-in for SDK environments).
    p_npm = subparsers.add_parser(
        "npm-scan",
        help="Download and scan an npm package in a Docker sandbox",
    )
    p_npm.add_argument(
        "package",
        help="npm package name (supports @scope/name, e.g. @modelcontextprotocol/server-everything)",
    )
    p_npm.add_argument(
        "--version", help="Specific package version (default: latest)"
    )
    p_npm.add_argument(
        "--output",
        "-o",
        # SUPPRESS keeps a top-level --output given before the subcommand
        default=argparse.SUPPRESS,
        help="Save scan results to a file",
    )
    p_npm.add_argument(
        "--verbose", "-v", action="store_true", help="Print verbose output"
    )
    p_npm.add_argument(
        "--raw", "-r", action="store_true", help="Print raw JSON output"
    )
    p_npm.add_argument(
        "--detailed", "-d", action="store_true", help="Show detailed results"
    )
    p_npm.add_argument(
        "--format",
        choices=[
            "raw", "summary", "detailed", "by_tool",
            "by_analyzer", "by_severity", "table",
        ],
        default="summary",
        help="Output format (default: %(default)s)",
    )
    p_npm.add_argument(
        "--rebuild-image",
        action="store_true",
        help="Force rebuild of the npm Docker scanner image",
    )
    p_npm.add_argument(
        "--no-docker",
        action="store_true",
        help=(
            "Run the npm scan locally without Docker. Intended for SDK / CI "
            "environments where Docker is unavailable; tarballs are size-capped "
            "and extracted via tarfile data filter. The package's JS is never "
            "executed (only parsed), but local mode is a weaker sandbox than Docker."
        ),
    )

    # vulnerable-package subcommand - scan Python dependencies for known vulnerabilities
    p_vuln_pkgs = subparsers.add_parser(
        "vulnerable-package",
        help="Scan Python dependencies for known vulnerabilities using pip-audit",
    )
    p_vuln_pkgs.add_argument(
        "scan_path",
        help="Path to a project directory or requirements file to audit",
    )
    p_vuln_pkgs.add_argument(
        "--vulnerability-service",
        choices=["pypi", "osv"],
        default=None,
        help="Vulnerability service to query (default: pypi)",
    )
    p_vuln_pkgs.add_argument(
        "--fix", action="store_true", help="Automatically fix vulnerable dependencies"
    )
    p_vuln_pkgs.add_argument(
        "--no-deps",
        action="store_true",
        dest="no_deps",
        help="Skip transitive dependency resolution (only for fully-resolved/pinned inputs)",
    )
    p_vuln_pkgs.add_argument(
        "--disable-pip",
        action="store_true",
        dest="disable_pip",
        help="Disable pip for dependency resolution (use with --no-deps for pinned inputs)",
    )
    p_vuln_pkgs.add_argument(
        "--output",
        "-o",
        # SUPPRESS keeps a top-level --output given before the subcommand
        default=argparse.SUPPRESS,
        help="Save scan results to a file",
    )
    p_vuln_pkgs.add_argument(
        "--verbose", "-v", action="store_true", help="Print verbose output"
    )
    p_vuln_pkgs.add_argument(
        "--raw", "-r", action="store_true", help="Print raw JSON output"
    )
    p_vuln_pkgs.add_argument(
        "--detailed", "-d", action="store_true", help="Show detailed results"
    )
    p_vuln_pkgs.add_argument(
        "--format",
        choices=[
            "raw",
            "summary",
            "detailed",
            "by_tool",
            "by_analyzer",
            "by_severity",
            "table",
        ],
        default="summary",
        help="Output format (default: %(default)s)",
    )

    # Stdio subcommand
    p_stdio = subparsers.add_parser(
        "stdio", help="Scan an MCP server via stdio (local command execution)"
    )
    p_stdio.add_argument(
        "--stdio-command",
        required=True,
        help="Command to run the stdio-based MCP server (e.g., 'uvx')",
    )
    p_stdio.add_argument(
        "--stdio-args",
        type=str,
        default="",
        help="Arguments passed to the stdio command (comma-separated, e.g., '--from,mcp-server-fetch,mcp-server-fetch')",
    )
    p_stdio.add_argument(
        "--stdio-arg",
        action="append",
        help="Repeatable single argument (e.g., --stdio-arg=--from --stdio-arg=pkg). More reliable than --stdio-args for complex package names.",
    )
    p_stdio.add_argument(
        "--stderr-file",
        # SUPPRESS keeps a top-level --stderr-file given before the subcommand
        default=argparse.SUPPRESS,
        help="Redirect server stderr to this file (useful for debugging startup messages that may corrupt JSON output)",
    )
    p_stdio.add_argument(
        "--stdio-env",
        action="append",
        default=[],
        help="Environment variables for the stdio server in KEY=VALUE form; can be repeated",
    )
    p_stdio.add_argument(
        "--stdio-tool",
        help="If provided, only scan this specific tool name on the stdio server",
    )

    # Config subcommand
    p_config = subparsers.add_parser(
        "config", help="Scan all servers defined in a specific MCP config file"
    )
    p_config.add_argument(
        "--config-path",
        required=True,
        help="Path to MCP config file (e.g., ~/.codeium/windsurf/mcp_config.json)",
    )
    p_config.add_argument(
        "--bearer-token",
        help="Bearer token for authentication",
    )
    p_config.add_argument(
        "--stderr-file",
        # SUPPRESS keeps a top-level --stderr-file given before the subcommand
        default=argparse.SUPPRESS,
        help="Redirect stderr of stdio servers in the config to this file",
    )

    # Known-configs subcommand
    p_known_configs = subparsers.add_parser(
        "known-configs",
        help="Scan all well-known MCP client config files on this machine",
    )
    p_known_configs.add_argument(
        "--bearer-token",
        help="Bearer token for authentication",
    )
    p_known_configs.add_argument(
        "--stderr-file",
        # SUPPRESS keeps a top-level --stderr-file given before the subcommand
        default=argparse.SUPPRESS,
        help="Redirect stderr of stdio servers in the configs to this file",
    )

    # API key and endpoint configuration
    parser.add_argument(
        "--api-key",
        help="Cisco AI Defense API key (overrides MCP_SCANNER_API_KEY environment variable)",
    )
    parser.add_argument(
        "--endpoint-url",
        help="Cisco AI Defense endpoint URL (overrides MCP_SCANNER_ENDPOINT environment variable)",
    )
    parser.add_argument(
        "--llm-api-key",
        help="LLM provider API key for LLM analysis (overrides environment variable)",
    )
    parser.add_argument(
        "--llm-timeout",
        type=int,
        help="Timeout in seconds for LLM API calls (overrides MCP_SCANNER_LLM_TIMEOUT environment variable)",
    )
    parser.add_argument(
        "--stdio-timeout",
        type=int,
        help="Timeout in seconds for stdio server connections (overrides MCP_SCANNER_STDIO_TIMEOUT environment variable, default: 60)",
    )

    parser.add_argument(
        "--analyzers",
        default="api,yara,llm",
        help="Comma-separated list of analyzers to run. Options: api, yara, llm, behavioral, virustotal, readiness, vulnerable_package, meta, schema (default: %(default)s)",
    )

    parser.add_argument(
        "--enable-meta",
        action="store_true",
        help=(
            "Enable the LLM meta-analyzer for second-pass analysis. "
            "Reviews findings from all other analyzers to filter false positives, "
            "prioritize by actual risk, and correlate related findings. "
            "Requires MCP_SCANNER_LLM_API_KEY. Adds 'meta' to the analyzer list."
        ),
    )

    parser.add_argument("--output", "-o", help="Save scan results to a file")
    parser.add_argument(
        "--verbose", "-v", action="store_true", help="Print verbose output"
    )
    parser.add_argument(
        "--log-level",
        choices=["debug", "info", "warning", "error", "critical"],
        default=None,
        help="Set log level for the mcpscanner library (overrides --verbose). "
        "Useful for suppressing noisy output in CI/CD pipelines.",
    )
    parser.add_argument(
        "--detailed", "-d", action="store_true", help="Show detailed results"
    )
    parser.add_argument(
        "--raw", "-r", action="store_true", help="Print raw JSON output to terminal"
    )
    parser.add_argument(
        "--expand-vars",
        choices=["auto", "linux", "mac", "windows", "off"],
        default="off",
        help=(
            "Control env var expansion for stdio command/args. "
            "off: no env expansion (only ~). "
            "linux/mac: expand $VAR and ${VAR} (POSIX). "
            "windows: expand %%VAR%% (Windows style only). "
            "auto: linux/mac on POSIX, windows on Windows."
        ),
    )

    parser.add_argument(
        "--server-url",
        default="https://mcp.deepwiki.com/mcp",
        help="URL of the MCP server to scan (default: %(default)s)",
    )
    parser.add_argument(
        "--scan-known-configs",
        action="store_true",
        help="Scan all well-known MCP client config files on this machine (windsurf, cursor, claude, vscode)",
    )
    parser.add_argument(
        "--config-path",
        help="Scan all servers defined in a specific MCP config file (e.g., ~/.codeium/windsurf/mcp_config.json)",
    )
    parser.add_argument(
        "--stdio-command",
        help="Run a stdio-based MCP server using the given command (e.g., 'uvx')",
    )
    parser.add_argument(
        "--stdio-args",
        type=str,
        default="",
        help="Arguments passed to the stdio command (comma-separated, e.g., '--from,mcp-server-fetch,mcp-server-fetch')",
    )
    parser.add_argument(
        "--stdio-arg",
        action="append",
        help="Repeatable single argument (e.g., --stdio-arg=--from --stdio-arg=pkg). More reliable than --stdio-args for complex package names.",
    )
    parser.add_argument(
        "--stderr-file",
        help="Redirect server stderr to this file (useful for debugging startup messages that may corrupt JSON output)",
    )
    parser.add_argument(
        "--stdio-env",
        action="append",
        default=[],
        help="Environment variables for the stdio server in KEY=VALUE form; can be repeated",
    )
    parser.add_argument(
        "--stdio-tool",
        help="If provided, only scan this specific tool name on the stdio server",
    )

    # Back-compat bearer
    parser.add_argument(
        "--bearer-token",
        help="Bearer token to use for remote MCP server authentication (Authorization: Bearer <token>)",
    )

    parser.add_argument(
        "--format",
        choices=[
            "raw",
            "summary",
            "detailed",
            "by_tool",
            "by_analyzer",
            "by_severity",
            "table",
        ],
        default="summary",
        help="Output format (default: %(default)s)",
    )
    parser.add_argument(
        "--tool-filter", help="Filter results by tool name (partial match)"
    )
    parser.add_argument(
        "--analyzer-filter",
        choices=[
            "api_analyzer",
            "yara_analyzer",
            "llm_analyzer",
            "behavioral_analyzer",
            "virustotal_analyzer",
            "vulnerable_package_analyzer",
            "schema_analyzer",
        ],
        help="Filter results by specific analyzer",
    )
    parser.add_argument(
        "--severity-filter",
        choices=[s.value for s in SeverityFilter],
        default="all",
        help="Filter results by severity level (default: %(default)s)",
    )
    parser.add_argument(
        "--hide-safe", action="store_true", help="Hide safe tools from output"
    )
    parser.add_argument(
        "--stats", action="store_true", help="Show statistics about scan results"
    )
    parser.add_argument(
        "--rules-path",
        help="Path to directory containing custom YARA rules",
    )
    parser.add_argument(
        "--source-path",
        help="Path to MCP server source code file or directory (required for behavioral analyzer)",
    )

    args = parser.parse_args()

    # Parse analyzers argument into AnalyzerEnum list
    analyzer_names = [a.strip().lower() for a in args.analyzers.split(",")]
    valid_analyzer_names = {e.value for e in AnalyzerEnum}

    # Validate analyzer names
    invalid_analyzers = set(analyzer_names) - valid_analyzer_names
    if invalid_analyzers:
        parser.error(
            f"Invalid analyzers: {', '.join(invalid_analyzers)}. Valid options: {', '.join(valid_analyzer_names)}"
        )

    # Convert to AnalyzerEnum list
    selected_analyzers = [AnalyzerEnum(name) for name in analyzer_names]

    # Add META analyzer if --enable-meta flag is set
    if getattr(args, "enable_meta", False) and AnalyzerEnum.META not in selected_analyzers:
        selected_analyzers.append(AnalyzerEnum.META)

    # Validate behavioral analyzer requirements
    if AnalyzerEnum.BEHAVIORAL in selected_analyzers:
        if not args.source_path and not (
            hasattr(args, "cmd") and args.cmd == "behavioral"
        ):
            parser.error(
                "Behavioral analyzer requires --source-path argument. "
                "Usage: mcp-scanner --source-path FILE --analyzers behavioral"
            )

    if args.log_level:
        effective_level = getattr(logging, args.log_level.upper())
        logging.basicConfig(
            level=effective_level,
            format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
            stream=sys.stderr,
        )
        set_log_level(effective_level)
    elif args.verbose:
        logging.basicConfig(
            level=logging.DEBUG,
            format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
            stream=sys.stderr,
        )
        set_log_level(logging.DEBUG)
        logger.info("Verbose output enabled - detailed analyzer logs will be shown")
    else:
        logging.basicConfig(
            level=logging.WARNING,
            format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
            stream=sys.stderr,
        )
        set_log_level(logging.WARNING)

    if args.api_key:
        os.environ["MCP_SCANNER_API_KEY"] = args.api_key
    if args.endpoint_url:
        os.environ["MCP_SCANNER_ENDPOINT"] = args.endpoint_url
    if args.llm_api_key:
        os.environ["MCP_SCANNER_LLM_API_KEY"] = args.llm_api_key
    if args.llm_timeout:
        os.environ["MCP_SCANNER_LLM_TIMEOUT"] = str(args.llm_timeout)
    if args.stdio_timeout:
        os.environ["MCP_SCANNER_STDIO_TIMEOUT"] = str(args.stdio_timeout)

    try:
        if args.cmd == "protocol":
            if args.timeout <= 0:
                parser.error("--timeout must be positive")
            findings = await ProtocolAnalyzer(timeout=args.timeout).analyze(
                args.server_url
            )
            output = {
                "server_url": args.server_url,
                "findings": [
                    {
                        "severity": finding.severity,
                        "summary": finding.summary,
                        "threat_category": finding.threat_category,
                        "analyzer": finding.analyzer,
                        "details": finding.details,
                    }
                    for finding in findings
                ],
            }
            rendered = json.dumps(output, indent=2)
            if args.output:
                with open(args.output, "w", encoding="utf-8") as output_file:
                    output_file.write(rendered + "\n")
            print(rendered)
            return

        # Handle static file scanning subcommand (matches 'prompts' and 'resources' pattern)
        if args.cmd == "static":

            cfg = _build_config(selected_analyzers)

            # Build analyzer list
            analyzers = []
            if AnalyzerEnum.YARA in selected_analyzers:
                analyzers.append(YaraAnalyzer(rules_dir=args.rules_path))
            if AnalyzerEnum.LLM in selected_analyzers:
                if cfg.llm_provider_api_key:
                    analyzers.append(LLMAnalyzer(cfg))
                else:
                    print(
                        "Warning: LLM analyzer requested but MCP_SCANNER_LLM_API_KEY not set",
                        file=sys.stderr,
                    )
            if AnalyzerEnum.API in selected_analyzers:
                if cfg.api_key:
                    analyzers.append(ApiAnalyzer(cfg))
                else:
                    print(
                        "Warning: API analyzer requested but MCP_SCANNER_API_KEY not set",
                        file=sys.stderr,
                    )

            if AnalyzerEnum.SCHEMA in selected_analyzers:
                analyzers.append(SchemaReferenceAnalyzer())

            if AnalyzerEnum.READINESS in selected_analyzers:
                analyzers.append(ReadinessAnalyzer())

            # Say so instead of dropping a requested analyzer without a word:
            # the report would otherwise look like it had run and found
            # nothing. META runs after the scan, below.
            static_supported = {
                AnalyzerEnum.YARA,
                AnalyzerEnum.LLM,
                AnalyzerEnum.API,
                AnalyzerEnum.SCHEMA,
                AnalyzerEnum.READINESS,
                AnalyzerEnum.META,
            }
            for analyzer in selected_analyzers:
                if analyzer not in static_supported:
                    print(
                        f"Warning: {analyzer.value} analyzer is not supported by "
                        "the static subcommand and was not run",
                        file=sys.stderr,
                    )

            if not analyzers:
                print(
                    "Error: No analyzers available. Set appropriate API keys or use YARA.",
                    file=sys.stderr,
                )
                sys.exit(1)

            static = StaticAnalyzer(analyzers=analyzers, config=cfg)
            all_results = []

            # Get files to scan from subcommand args
            tools_file = getattr(args, "tools", None)
            prompts_file = getattr(args, "prompts", None)
            resources_file = getattr(args, "resources", None)

            if not (tools_file or prompts_file or resources_file):
                print("Error: No files specified for static scanning", file=sys.stderr)
                print(
                    "Usage: mcp-scanner static --tools FILE and/or --prompts FILE and/or --resources FILE",
                    file=sys.stderr,
                )
                sys.exit(1)

            # Scan tools
            if tools_file:
                tools_results = await static.scan_tools_file(tools_file)
                # Convert to ToolScanResult format
                from mcpscanner.core.result import ToolScanResult

                for r in tools_results:
                    tool_result = ToolScanResult(
                        tool_name=r["tool_name"],
                        tool_description=r.get("tool_description", ""),
                        status=r["status"],
                        analyzers=r.get("analyzers", []),
                        findings=r["findings"],
                        analyzer_errors=r.get("analyzer_errors", []),
                    )
                    all_results.append(tool_result)

            # Scan prompts
            if prompts_file:
                prompts_results = await static.scan_prompts_file(prompts_file)
                from mcpscanner.core.result import PromptScanResult

                for r in prompts_results:
                    prompt_result = PromptScanResult(
                        prompt_name=r["prompt_name"],
                        prompt_description=r.get("prompt_description", ""),
                        status=r["status"],
                        analyzers=r.get("analyzers", []),
                        findings=r["findings"],
                        analyzer_errors=r.get("analyzer_errors", []),
                    )
                    all_results.append(prompt_result)

            # Scan resources
            if resources_file:
                mime_types = getattr(args, "mime_types", None)
                mime_types_list = (
                    mime_types.split(",")
                    if mime_types
                    else list(MCPScannerConstants.DEFAULT_RESOURCE_MIME_TYPES)
                )
                resources_results = await static.scan_resources_file(
                    resources_file, allowed_mime_types=mime_types_list
                )
                from mcpscanner.core.result import ResourceScanResult

                for r in resources_results:
                    resource_result = ResourceScanResult(
                        resource_uri=r["resource_uri"],
                        resource_name=r["resource_name"],
                        resource_mime_type=r.get("resource_mime_type", "unknown"),
                        status=r["status"],
                        analyzers=r.get("analyzers", []),
                        findings=r["findings"],
                        analyzer_errors=r.get("analyzer_errors", []),
                        # Thread the description / text the static analyzer
                        # consumed so ``--enable-meta`` can second-guess
                        # findings against the same evidence the primary
                        # pass saw. Without these the meta-analyzer falls
                        # back to ``"N/A"`` for description and FP triage
                        # on file-based resources is unsupervised.
                        resource_description=r.get("resource_description", ""),
                        resource_text=r.get("resource_text", ""),
                    )
                    all_results.append(resource_result)

            # P0-5 fix: also accept Bedrock-via-AWS-credentials. Previously
            # this gate only honoured ``llm_provider_api_key`` and silently
            # no-op'd on the IAM-only Lambda flow this branch was built for.
            # Mirror Scanner.__init__'s ``(api_key or is_bedrock)`` rule so
            # ``--enable-meta`` with ``MCP_SCANNER_LLM_MODEL=bedrock/...`` and
            # an AWS profile works end-to-end.
            _meta_is_bedrock = bool(
                cfg.llm_model and "bedrock/" in cfg.llm_model
            )
            if AnalyzerEnum.META in selected_analyzers and (
                cfg.llm_provider_api_key or _meta_is_bedrock
            ):
                # P1-6 fix: route through Scanner.apply_meta_to_results
                # rather than reimplementing per-result meta-analysis here.
                # The previous inline loop had drifted from the Scanner
                # helpers and produced two real bugs (P0-4 silently dropped
                # resource/instructions enrichment, P0-5 silently no-op'd
                # on the IAM-only Bedrock flow). One source of truth.
                #
                # M2 fix: use ``for_meta_only`` so the static path doesn't
                # pay the cost of constructing every primary analyzer
                # (Yara compilation, ApiAnalyzer endpoint validation,
                # Behavioral / VT / Readiness / PromptDefense) just to
                # invoke a single LLM-backed entrypoint. ``rules_dir``
                # is intentionally dropped here — the meta-only path
                # never touches Yara.
                meta_scanner = Scanner.for_meta_only(cfg)
                all_results = await meta_scanner.apply_meta_to_results(
                    all_results, [AnalyzerEnum.META]
                )

            results = await results_to_json(all_results)

        elif args.cmd == "remote":
            cfg = _build_config(selected_analyzers)
            scanner = Scanner(cfg, rules_dir=args.rules_path)
            # Parse custom headers and create auth
            custom_headers = _parse_custom_headers(
                getattr(args, "custom_headers", None)
            )
            auth = _create_auth_with_headers(args.bearer_token, custom_headers)
            results_raw = await scanner.scan_remote_server_tools(
                args.server_url, auth=auth, analyzers=selected_analyzers
            )
            results = await results_to_json(results_raw)

        elif args.cmd == "stdio":
            cfg = _build_config(selected_analyzers)
            scanner = Scanner(cfg, rules_dir=args.rules_path)
            env_dict = {}
            for item in args.stdio_env or []:
                if "=" in item:
                    k, v = item.split("=", 1)
                    env_dict[k] = v
            # Parse comma-separated --stdio-args and/or repeated --stdio-arg
            stdio_args = []
            if args.stdio_args:
                stdio_args.extend([a for a in args.stdio_args.split(",") if a])
            if getattr(args, "stdio_arg", None):
                stdio_args.extend(args.stdio_arg)
            
            # Handle stderr redirection
            stderr_file = getattr(args, "stderr_file", None)
            errlog = None
            if stderr_file:
                errlog = open(stderr_file, "w")
            
            stdio = StdioServer(
                command=args.stdio_command,
                args=stdio_args,
                env=env_dict or None,
                expand_vars=args.expand_vars,
            )
            try:
                if args.stdio_tool:
                    scan_result = await scanner.scan_stdio_server_tool(
                        stdio, args.stdio_tool, analyzers=selected_analyzers, errlog=errlog
                    )
                    results = await results_to_json([scan_result])
                else:
                    scan_results = await scanner.scan_stdio_server_tools(
                        stdio, analyzers=selected_analyzers, errlog=errlog
                    )
                    results = await results_to_json(scan_results)
            finally:
                if errlog:
                    errlog.close()

        elif args.cmd == "config":
            cfg = _build_config(selected_analyzers)
            scanner = Scanner(cfg, rules_dir=args.rules_path)
            auth = Auth.bearer(args.bearer_token) if args.bearer_token else None
            stderr_file = getattr(args, "stderr_file", None)
            errlog = open(stderr_file, "w") if stderr_file else None
            try:
                scan_results = await scanner.scan_mcp_config_file(
                    args.config_path,
                    analyzers=selected_analyzers,
                    auth=auth,
                    expand_vars_default=args.expand_vars,
                    errlog=errlog,
                )
            finally:
                if errlog:
                    errlog.close()
            results = await results_to_json(scan_results)

        elif args.cmd == "known-configs":
            cfg = _build_config(selected_analyzers)
            scanner = Scanner(cfg, rules_dir=args.rules_path)
            auth = Auth.bearer(args.bearer_token) if args.bearer_token else None
            stderr_file = getattr(args, "stderr_file", None)
            errlog = open(stderr_file, "w") if stderr_file else None
            try:
                results_by_cfg = await scanner.scan_well_known_mcp_configs(
                    analyzers=selected_analyzers,
                    auth=auth,
                    expand_vars_default=args.expand_vars,
                    errlog=errlog,
                )
            finally:
                if errlog:
                    errlog.close()
            if args.raw:
                output = {}
                for cfg_path, scan_results in results_by_cfg.items():
                    output[cfg_path] = await results_to_json(scan_results)
                if args.output:
                    _save_results(args.output, output, args.verbose)
                print(json.dumps(output, indent=2))
                return
            flattened = []
            for scan_results in results_by_cfg.values():
                flattened.extend(scan_results)
            results = await results_to_json(flattened)

        elif args.cmd == "prompts":
            cfg = _build_config(selected_analyzers)
            scanner = Scanner(cfg, rules_dir=args.rules_path)
            # Parse custom headers and create auth
            custom_headers = _parse_custom_headers(
                getattr(args, "custom_headers", None)
            )
            auth = _create_auth_with_headers(args.bearer_token, custom_headers)

            if args.prompt_name:
                # Scan specific prompt
                result = await scanner.scan_remote_server_prompt(
                    server_url=args.server_url,
                    prompt_name=args.prompt_name,
                    auth=auth,
                    analyzers=selected_analyzers,
                )
                # Convert PromptScanResult to dict format
                results = [
                    {
                        "prompt_name": result.prompt_name,
                        "prompt_description": result.prompt_description,
                        "status": result.status,
                        "is_safe": result.is_safe,
                        "analyzer_errors": result.analyzer_errors,
                        "findings": [
                            {
                                "severity": f.severity,
                                "summary": f.summary,
                                "analyzer": f.analyzer,
                                "details": f.details,
                                "mcp_taxonomy": (
                                    f.mcp_taxonomy
                                    if hasattr(f, "mcp_taxonomy")
                                    else None
                                ),
                            }
                            for f in result.findings
                        ],
                    }
                ]
            else:
                # Scan all prompts
                prompt_results = await scanner.scan_remote_server_prompts(
                    server_url=args.server_url,
                    auth=auth,
                    analyzers=selected_analyzers,
                )
                results = [
                    {
                        "prompt_name": r.prompt_name,
                        "prompt_description": r.prompt_description,
                        "status": r.status,
                        "is_safe": r.is_safe,
                        "analyzer_errors": r.analyzer_errors,
                        "findings": [
                            {
                                "severity": f.severity,
                                "summary": f.summary,
                                "analyzer": f.analyzer,
                                "details": f.details,
                                "mcp_taxonomy": (
                                    f.mcp_taxonomy
                                    if hasattr(f, "mcp_taxonomy")
                                    else None
                                ),
                            }
                            for f in r.findings
                        ],
                    }
                    for r in prompt_results
                ]

        elif args.cmd == "resources":
            cfg = _build_config(selected_analyzers)
            scanner = Scanner(cfg, rules_dir=args.rules_path)
            # Parse custom headers and create auth
            custom_headers = _parse_custom_headers(
                getattr(args, "custom_headers", None)
            )
            auth = _create_auth_with_headers(args.bearer_token, custom_headers)

            # Parse MIME types
            allowed_mime_types = [m.strip() for m in args.mime_types.split(",")]

            if args.resource_uri:
                # Scan specific resource
                result = await scanner.scan_remote_server_resource(
                    server_url=args.server_url,
                    resource_uri=args.resource_uri,
                    auth=auth,
                    analyzers=selected_analyzers,
                    allowed_mime_types=allowed_mime_types,
                )
                # Convert ResourceScanResult to dict format
                results = [
                    {
                        "resource_uri": str(result.resource_uri),
                        "resource_name": result.resource_name,
                        "resource_mime_type": result.resource_mime_type,
                        "status": result.status,
                        "is_listing_failure": bool(
                            getattr(result, "is_listing_failure", False)
                        ),
                        "is_safe": _cli_resource_is_safe(result),
                        "analyzer_errors": result.analyzer_errors,
                        "findings": [
                            {
                                "severity": f.severity,
                                "summary": f.summary,
                                "analyzer": f.analyzer,
                                "threat_category": getattr(
                                    f, "threat_category", None
                                ),
                                "details": f.details,
                                "mcp_taxonomy": (
                                    f.mcp_taxonomy
                                    if hasattr(f, "mcp_taxonomy")
                                    else None
                                ),
                            }
                            for f in result.findings
                        ],
                    }
                ]
            else:
                # Scan all resources
                resource_results = await scanner.scan_remote_server_resources(
                    server_url=args.server_url,
                    auth=auth,
                    analyzers=selected_analyzers,
                    allowed_mime_types=allowed_mime_types,
                )
                results = [
                    {
                        "resource_uri": str(r.resource_uri),
                        "resource_name": r.resource_name,
                        "resource_mime_type": r.resource_mime_type,
                        "is_template": getattr(r, "is_template", False),
                        "is_listing_failure": bool(
                            getattr(r, "is_listing_failure", False)
                        ),
                        "status": r.status,
                        "is_safe": _cli_resource_is_safe(r),
                        "analyzer_errors": r.analyzer_errors,
                        "findings": [
                            {
                                "severity": f.severity,
                                "summary": f.summary,
                                "analyzer": f.analyzer,
                                "threat_category": getattr(
                                    f, "threat_category", None
                                ),
                                "details": f.details,
                                "mcp_taxonomy": (
                                    f.mcp_taxonomy
                                    if hasattr(f, "mcp_taxonomy")
                                    else None
                                ),
                            }
                            for f in r.findings
                        ],
                    }
                    for r in resource_results
                ]

        elif args.cmd == "instructions":
            cfg = _build_config(selected_analyzers)
            scanner = Scanner(cfg, rules_dir=args.rules_path)
            custom_headers = _parse_custom_headers(
                getattr(args, "custom_headers", None)
            )
            auth = _create_auth_with_headers(args.bearer_token, custom_headers)

            # Scan server instructions
            result = await scanner.scan_remote_server_instructions(
                server_url=args.server_url,
                auth=auth,
                analyzers=selected_analyzers,
            )
            # Convert InstructionsScanResult to dict format
            results = [
                {
                    "instructions": result.instructions,
                    "server_name": result.server_name,
                    "protocol_version": result.protocol_version,
                    "status": result.status,
                    "is_safe": result.is_safe,
                    "analyzer_errors": result.analyzer_errors,
                    "findings": [
                        {
                            "severity": f.severity,
                            "summary": f.summary,
                            "analyzer": f.analyzer,
                            "details": f.details,
                            "mcp_taxonomy": (
                                f.mcp_taxonomy if hasattr(f, "mcp_taxonomy") else None
                            ),
                        }
                        for f in result.findings
                    ],
                }
            ]

        elif args.cmd == "virustotal":
            # VirusTotal analyzer - scan files/directories for malware
            from mcpscanner.config.config import Config
            from mcpscanner.config.constants import MCPScannerConstants as CONSTANTS

            scan_path = args.scan_path

            vt_api_key = os.environ.get("VIRUSTOTAL_API_KEY", "")
            if not vt_api_key:
                print(
                    "Error: VIRUSTOTAL_API_KEY environment variable is not set.",
                    file=sys.stderr,
                )
                sys.exit(1)

            vt_enabled_env = os.environ.get("MCP_SCANNER_VIRUSTOTAL_ENABLED", "true").lower()
            vt_enabled = vt_enabled_env != "false"
            vt_upload = os.environ.get("MCP_SCANNER_VIRUSTOTAL_UPLOAD_FILES", "false").lower() == "true"

            analyzer = VirusTotalAnalyzer(
                api_key=vt_api_key,
                enabled=vt_enabled,
                upload_files=vt_upload,
                max_files=CONSTANTS.VIRUSTOTAL_MAX_FILES,
                inclusion_extensions=CONSTANTS.VIRUSTOTAL_INCLUSION_EXTENSIONS,
                exclusion_extensions=CONSTANTS.VIRUSTOTAL_EXCLUSION_EXTENSIONS,
            )

            if os.path.isfile(scan_path):
                finding = analyzer.analyze_file(scan_path)
                findings = [finding] if finding else []
            elif os.path.isdir(scan_path):
                findings = analyzer.analyze_directory(scan_path)
            else:
                print(f"Error: Path does not exist: {scan_path}", file=sys.stderr)
                sys.exit(1)

            # Format results to match Scanner output structure
            results = []
            if findings:
                for finding in findings:
                    file_path = finding.details.get("file_path", scan_path) if finding.details else scan_path
                    analyzer_finding = {
                        "severity": finding.severity,
                        "threat_summary": finding.summary,
                        "threat_names": [finding.threat_category],
                        "total_findings": 1,
                        "mcp_taxonomies": [],
                    }
                    # Add MCP taxonomy if available
                    if finding.details:
                        taxonomy = {}
                        for key in ("aitech", "aitech_name", "aisubtech", "aisubtech_name", "taxonomy_description"):
                            if key in finding.details:
                                taxonomy[key.replace("taxonomy_description", "description")] = finding.details[key]
                        if taxonomy:
                            analyzer_finding["mcp_taxonomies"].append(taxonomy)

                    results.append({
                        "tool_name": file_path,
                        "tool_description": f"VirusTotal scan of {os.path.basename(file_path)}",
                        "status": "completed",
                        "is_safe": False,
                        "findings": {"virustotal_analyzer": analyzer_finding},
                    })
            else:
                results.append({
                    "tool_name": scan_path,
                    "tool_description": f"VirusTotal scan of {os.path.basename(scan_path)}",
                    "status": "completed",
                    "is_safe": True,
                    "findings": {
                        "virustotal_analyzer": {
                            "severity": "SAFE",
                            "threat_summary": "No threats detected",
                            "threat_names": [],
                            "total_findings": 0,
                            "mcp_taxonomies": [],
                        }
                    },
                })

            # Add scan summary if directory scan
            if os.path.isdir(scan_path) and analyzer.last_scan_summary:
                summary = analyzer.last_scan_summary
                logger.info(
                    "VT scan summary: %d scanned, %d clean, %d malicious, %d not found",
                    summary.get("scanned", 0),
                    summary.get("clean", 0),
                    summary.get("malicious", 0),
                    summary.get("not_found", 0),
                )

        elif args.cmd == "behavioral":
            # Behavioral analyzer - scan local source code
            # This follows the same pattern as other analyzers but operates on source files
            cfg = _build_config([AnalyzerEnum.BEHAVIORAL])

            from mcpscanner.core.analyzers.behavioral import BehavioralCodeAnalyzer

            # --no-alignment: pattern-only source scan, no LLM provider key
            # needed (issue #170). The YARA ruleset still runs over the
            # extracted MCP tool source. Forward the top-level --rules-path
            # like every other subcommand does, so custom rulesets apply to
            # the pattern scan as well.
            no_alignment = getattr(args, "no_alignment", False)
            analyzer = BehavioralCodeAnalyzer(
                cfg,
                no_alignment=no_alignment,
                rules_dir=getattr(args, "rules_path", None),
            )
            if no_alignment:
                print(
                    "Note: --no-alignment skips LLM alignment verification; "
                    "running YARA pattern detection on extracted MCP tools.",
                    file=sys.stderr,
                )

            source_path = args.source_path

            # Analyze the source file
            findings = await analyzer.analyze(
                source_path, context={"file_path": source_path}
            )

            # Zero findings after every LLM call (or parse) failed is not a
            # clean result. Use the same guard as pypi-scan / npm-scan so CI
            # can't read a scan that analysed nothing as safe.
            from mcpscanner.core.pypi_scanner import analysis_scan_status

            # Functions whose alignment check errored come back as synthetic
            # UNKNOWN findings, which are not a verdict and are dropped from
            # the output below. Judge the scan on the remaining findings.
            # Failures are identified by the structured ``analysis_status``
            # recorded on the inconclusive rows, not by UNKNOWN severity
            # alone: a valid custom YARA rule whose ``threat_type`` is not in
            # the mapping also matches with UNKNOWN severity, but it is a
            # real detection and must stay conclusive.
            conclusive_findings: List[Any] = []
            errored_names = set()
            for f in findings:
                details = getattr(f, "details", None) or {}
                if details.get("analysis_status") in _BEHAVIORAL_INCONCLUSIVE_STATUSES:
                    errored_names.add(str(details.get("function_name") or "unknown"))
                else:
                    conclusive_findings.append(f)
            errored_functions = sorted(errored_names)
            if analysis_scan_status(analyzer, conclusive_findings) == "error":
                # Nothing conclusive was analysed at all. In pattern-only
                # mode the inconclusive rows are themselves reportable (the
                # filter below retains them with ``is_safe=None`` and
                # ``status="incomplete"``), so serialise them first and let
                # the final exit-1 check report the failure after the output
                # is written, per the retention contract in
                # docs/behavioral-scanning.md. Only fail before building any
                # output when there is nothing to report at all.
                if not (no_alignment and findings):
                    print(
                        "Scan Error: behavioral scan could not be completed "
                        "reliably: analysis failed and no conclusive finding remains "
                        "(see log); "
                        "zero findings is not a safe verdict",
                        file=sys.stderr,
                    )
                    sys.exit(1)
            # Build a result entry for every analyzed MCP tool — including
            # tools with no findings (is_safe=True). This ensures the scan
            # output enumerates ALL tools detected during the scan, not only
            # tools flagged as malicious.
            results = _build_behavioral_results(analyzer, findings, source_path)

            # Filter out VULNERABILITY findings — only surface THREATS — while
            # always keeping safe results so every analyzed tool remains visible.
            # Applies to both formatted and ``--raw`` JSON output.
            filtered_results = []
            for result in results:
                if result.get("is_safe", False):
                    filtered_results.append(result)
                    continue

                # Check every analyzer section: in ``--no-alignment`` mode
                # the row's classification sits under ``yara_analyzer``
                # (YARA pattern-scan findings), not ``behavioral_analyzer``.
                sections = [
                    section or {} for section in result.get("findings", {}).values()
                ]
                classifications = [
                    str(
                        section.get("threat_vulnerability_classification") or ""
                    ).upper()
                    for section in sections
                ]
                classification = (
                    "THREAT"
                    if "THREAT" in classifications
                    else (classifications[0] if classifications else "")
                )

                if classification == "THREAT":
                    filtered_results.append(result)
                    continue

                # Inconclusive rows: the scan did not complete for this tool
                # (``errored`` alignment failure, or the pattern-only
                # ``pattern_scan_failed`` / ``no_extractable_text`` /
                # ``handler_source_unavailable`` statuses).
                # Alignment mode keeps its existing contract and drops them;
                # pattern-only mode retains them with ``is_safe=None`` so
                # ``--raw``/``--output`` show the incomplete tool and its
                # structured status instead of hiding it behind another
                # tool's verdict.
                row_statuses = {
                    str(section.get("analysis_status") or "") for section in sections
                }
                if row_statuses & _BEHAVIORAL_INCONCLUSIVE_STATUSES:
                    if no_alignment:
                        retained = dict(result)
                        retained["is_safe"] = None
                        retained["status"] = "incomplete"
                        filtered_results.append(retained)
                    continue

                # A genuine match whose taxonomy is unknown (e.g. a custom
                # YARA rule without a mapped ``threat_type``) is still a
                # detection: keep it so the match is reported instead of
                # silently dropped.
                if any(
                    str(section.get("severity") or "").upper() == "UNKNOWN"
                    and not section.get("analysis_status")
                    for section in sections
                ):
                    filtered_results.append(result)

            results = filtered_results

            # A verdict is only a finding this command reports. The filter
            # above drops VULNERABILITY rows, so they must not hide a failed
            # alignment call. With no unsafe row left, report the completed
            # tools, then exit 1 after the output is written so CI does not
            # read the scan as clean. Retained ``is_safe=None`` inconclusive
            # rows are not verdicts and do not suppress that report.
            has_verdict = any(result.get("is_safe") is False for result in results)
            # Failures that never produced an UNKNOWN row (an unreadable file,
            # an extraction crash, a skipped_error without a synthetic finding)
            # are only visible in the analyzer's tallies, so check those too.
            had_analysis_failure = bool(errored_functions) or (
                analysis_scan_status(analyzer, []) == "error"
            )
            if had_analysis_failure and not has_verdict:
                if errored_functions:
                    # In ``--no-alignment`` mode the inconclusive rows come
                    # from the YARA pattern scan, so name the stage that
                    # failed.
                    check_label = "pattern scan" if no_alignment else "alignment check"
                    failed_scope = f"{check_label} failed for " + ", ".join(
                        errored_functions
                    )
                else:
                    failed_scope = "analysis failed for part of the source"
                if not results:
                    # Nothing left to report: fail before writing an empty,
                    # clean-looking result to stdout or --output.
                    print(
                        "Scan Error: behavioral scan could not be completed "
                        f"reliably: {failed_scope} (see log) and no tool "
                        "could be reported; zero findings is not a safe verdict",
                        file=sys.stderr,
                    )
                    sys.exit(1)
                behavioral_incomplete_reasons = [failed_scope]

        elif args.cmd == "pypi-scan":
            from mcpscanner.core.pypi_scanner import (
                DockerNotAvailableError,
                LLMNotConfiguredError,
                PyPIPackageScanner,
                PyPIScanError,
            )

            use_docker = not getattr(args, "no_docker", False)
            try:
                scanner = PyPIPackageScanner(use_docker=use_docker)
                if use_docker and getattr(args, "rebuild_image", False):
                    scanner.build_image(force=True)

                if use_docker:
                    scan_results = scanner.scan_package(
                        package=args.package,
                        version=getattr(args, "version", None),
                        verbose=getattr(args, "verbose", False),
                    )
                else:
                    scan_results = await scanner.scan_package_async(
                        package=args.package,
                        version=getattr(args, "version", None),
                        verbose=getattr(args, "verbose", False),
                    )

                pkg_spec = args.package
                if getattr(args, "version", None):
                    pkg_spec = f"{args.package}=={args.version}"

                results = _package_scan_to_tool_results(
                    scan_results=scan_results,
                    pkg_spec=pkg_spec,
                    ecosystem_label="PyPI",
                )

                if any(
                    row.get("status") == "error" or row.get("is_safe") is None
                    for row in results
                ):
                    print(
                        "Scan Error: package scan could not be completed reliably",
                        file=sys.stderr,
                    )
                    sys.exit(1)

            except DockerNotAvailableError as e:
                print(f"Error: {e}", file=sys.stderr)
                sys.exit(1)
            except LLMNotConfiguredError as e:
                print(f"Config Error: {e}", file=sys.stderr)
                sys.exit(2)
            except PyPIScanError as e:
                print(f"Scan Error: {e}", file=sys.stderr)
                sys.exit(1)

        elif args.cmd == "npm-scan":
            from mcpscanner.core.npm_scanner import (
                NPMPackageScanner,
                NPMScanError,
            )
            from mcpscanner.core.pypi_scanner import (
                DockerNotAvailableError,
                LLMNotConfiguredError,
            )

            use_docker = not getattr(args, "no_docker", False)
            try:
                scanner = NPMPackageScanner(use_docker=use_docker)
                if use_docker and getattr(args, "rebuild_image", False):
                    scanner.build_image(force=True)

                if use_docker:
                    scan_results = scanner.scan_package(
                        package=args.package,
                        version=getattr(args, "version", None),
                        verbose=getattr(args, "verbose", False),
                    )
                else:
                    scan_results = await scanner.scan_package_async(
                        package=args.package,
                        version=getattr(args, "version", None),
                        verbose=getattr(args, "verbose", False),
                    )

                pkg_spec = args.package
                if getattr(args, "version", None):
                    pkg_spec = f"{args.package}@{args.version}"

                results = _package_scan_to_tool_results(
                    scan_results=scan_results,
                    pkg_spec=pkg_spec,
                    ecosystem_label="npm",
                )

                if any(
                    row.get("status") == "error" or row.get("is_safe") is None
                    for row in results
                ):
                    print(
                        "Scan Error: package scan could not be completed reliably",
                        file=sys.stderr,
                    )
                    sys.exit(1)

            except DockerNotAvailableError as e:
                print(f"Error: {e}", file=sys.stderr)
                sys.exit(1)
            except LLMNotConfiguredError as e:
                print(f"Config Error: {e}", file=sys.stderr)
                sys.exit(2)
            except NPMScanError as e:
                print(f"Scan Error: {e}", file=sys.stderr)
                sys.exit(1)

        elif args.cmd == "vulnerable-package":
            from mcpscanner.core.analyzers.vulnerable_package_analyzer import VulnerablePackageAnalyzer
            from mcpscanner.config.constants import MCPScannerConstants as CONSTANTS

            scan_path = args.scan_path

            if not os.path.exists(scan_path):
                print(f"Error: Path does not exist: {scan_path}", file=sys.stderr)
                sys.exit(1)

            vuln_service = (
                args.vulnerability_service
                or CONSTANTS.VULNERABLE_PACKAGE_VULNERABILITY_SERVICE
            )

            analyzer = VulnerablePackageAnalyzer(
                enabled=True,
                vulnerability_service=vuln_service,
                timeout=CONSTANTS.VULNERABLE_PACKAGE_TIMEOUT,
                fix_mode=getattr(args, "fix", False),
                skip_deps=getattr(args, "no_deps", False),
                disable_pip=getattr(args, "disable_pip", False),
            )

            findings = analyzer.analyze_path(scan_path)

            results = []
            if findings:
                for finding in findings:
                    pkg = finding.details.get("package_name", "unknown") if finding.details else "unknown"
                    ver = finding.details.get("installed_version", "?") if finding.details else "?"
                    vuln_id = finding.details.get("vulnerability_id", "") if finding.details else ""

                    analyzer_finding = {
                        "severity": finding.severity,
                        "threat_summary": finding.summary,
                        "threat_names": [finding.threat_category],
                        "total_findings": 1,
                        "mcp_taxonomies": [],
                    }
                    if finding.details:
                        taxonomy = {}
                        for key in ("aitech", "aitech_name", "aisubtech", "aisubtech_name", "taxonomy_description"):
                            if key in finding.details:
                                taxonomy[key.replace("taxonomy_description", "description")] = finding.details[key]
                        if taxonomy:
                            analyzer_finding["mcp_taxonomies"].append(taxonomy)

                    aliases = finding.details.get("aliases", []) if finding.details else []
                    desc = finding.details.get("description", "") if finding.details else ""
                    alias_str = ", ".join(aliases) if aliases else ""

                    tool_desc_parts = [f"{vuln_id}: {pkg}=={ver}"]
                    if alias_str:
                        tool_desc_parts.append(f"Aliases: {alias_str}")
                    if desc:
                        tool_desc_parts.append(desc)

                    results.append({
                        "package_name": f"{pkg}=={ver}",
                        "vulnerability_description": " | ".join(tool_desc_parts),
                        "status": "completed",
                        "is_safe": False,
                        "findings": {"vulnerable_package_analyzer": analyzer_finding},
                    })
            elif analyzer.last_skip_reason:
                # Nothing was audited, so this is not a clean result.
                results.append({
                    "package_name": scan_path,
                    "vulnerability_description": (
                        f"Vulnerable package scan of {os.path.basename(scan_path)} "
                        f"skipped: {analyzer.last_skip_reason}"
                    ),
                    "status": "skipped",
                    "is_safe": None,
                    "findings": {
                        "vulnerable_package_analyzer": {
                            "severity": "UNKNOWN",
                            "threat_summary": (
                                f"Not audited: {analyzer.last_skip_reason}"
                            ),
                            "threat_names": [],
                            "total_findings": 0,
                            "mcp_taxonomies": [],
                            "status": "skipped",
                        }
                    },
                })
            else:
                results.append({
                    "package_name": scan_path,
                    "vulnerability_description": f"Vulnerable package scan of {os.path.basename(scan_path)}",
                    "status": "completed",
                    "is_safe": True,
                    "findings": {
                        "vulnerable_package_analyzer": {
                            "severity": "SAFE",
                            "threat_summary": "No known vulnerabilities found",
                            "threat_names": [],
                            "total_findings": 0,
                            "mcp_taxonomies": [],
                        }
                    },
                })

            if analyzer.last_scan_summary:
                summary = analyzer.last_scan_summary
                logger.info(
                    "vulnerable-package summary: %d packages, %d vulnerable (%d total vulns)",
                    summary.get("total_packages", 0),
                    summary.get("vulnerable_packages", 0),
                    summary.get("total_vulnerabilities", 0),
                )

            selected_analyzers = [AnalyzerEnum.VULNERABLE_PACKAGE]

        # Backward compatibility path (no subcommand used)
        elif args.stdio_command:
            cfg = _build_config(selected_analyzers)
            scanner = Scanner(cfg, rules_dir=args.rules_path)
            env_dict = {}
            for item in args.stdio_env or []:
                if "=" in item:
                    k, v = item.split("=", 1)
                    env_dict[k] = v
            # Parse comma-separated --stdio-args and/or repeated --stdio-arg
            stdio_args = []
            if args.stdio_args:
                stdio_args.extend([a for a in args.stdio_args.split(",") if a])
            if args.stdio_arg:
                stdio_args.extend(args.stdio_arg)
            
            # Handle stderr redirection
            stderr_file = getattr(args, "stderr_file", None)
            errlog = None
            if stderr_file:
                errlog = open(stderr_file, "w")
            
            stdio = StdioServer(
                command=args.stdio_command,
                args=stdio_args,
                env=env_dict or None,
                expand_vars=args.expand_vars,
            )
            try:
                if args.stdio_tool:
                    scan_result = await scanner.scan_stdio_server_tool(
                        stdio, args.stdio_tool, analyzers=selected_analyzers, errlog=errlog
                    )
                    results = await results_to_json([scan_result])
                else:
                    scan_results = await scanner.scan_stdio_server_tools(
                        stdio, analyzers=selected_analyzers, errlog=errlog
                    )
                    results = await results_to_json(scan_results)
            finally:
                if errlog:
                    errlog.close()

        elif args.scan_known_configs or args.config_path:
            cfg = _build_config(selected_analyzers)
            scanner = Scanner(cfg, rules_dir=args.rules_path)
            stderr_file = getattr(args, "stderr_file", None)
            errlog = open(stderr_file, "w") if stderr_file else None
            if args.config_path:
                auth = Auth.bearer(args.bearer_token) if args.bearer_token else None
                try:
                    scan_results = await scanner.scan_mcp_config_file(
                        args.config_path,
                        analyzers=selected_analyzers,
                        auth=auth,
                        expand_vars_default=args.expand_vars,
                        errlog=errlog,
                    )
                finally:
                    if errlog:
                        errlog.close()
                results = await results_to_json(scan_results)
            else:
                auth = Auth.bearer(args.bearer_token) if args.bearer_token else None
                try:
                    results_by_cfg = await scanner.scan_well_known_mcp_configs(
                        analyzers=selected_analyzers,
                        auth=auth,
                        expand_vars_default=args.expand_vars,
                        errlog=errlog,
                    )
                finally:
                    if errlog:
                        errlog.close()
                if args.raw:
                    output = {}
                    for cfg_path, scan_results in results_by_cfg.items():
                        output[cfg_path] = await results_to_json(scan_results)
                    if args.output:
                        _save_results(args.output, output, args.verbose)
                    print(json.dumps(output, indent=2))
                    return
                flattened = []
                for cfg_path, scan_results in results_by_cfg.items():
                    # Add config path and server info to each result
                    for result in scan_results:
                        # Extract server name from config path for display
                        config_name = (
                            cfg_path.split("/")[-1] if "/" in cfg_path else cfg_path
                        )
                        result.server_source = f"{config_name}"
                    flattened.extend(scan_results)
                results = await results_to_json(flattened)

        else:
            # Check if behavioral analyzer with source path
            if AnalyzerEnum.BEHAVIORAL in selected_analyzers and args.source_path:
                # Run behavioral analyzer on source code
                results = await _run_behavioral_analyzer_on_source(args.source_path)
            else:
                # Run the security scan against a server URL
                if args.bearer_token:
                    cfg = _build_config(selected_analyzers)
                    scanner = Scanner(cfg, rules_dir=args.rules_path)
                    results_raw = await scanner.scan_remote_server_tools(
                        args.server_url,
                        auth=Auth.bearer(args.bearer_token),
                        analyzers=selected_analyzers,
                    )
                    results = await results_to_json(results_raw)
                else:
                    cfg = _build_config(
                        selected_analyzers, endpoint_url=args.endpoint_url
                    )
                    scanner = Scanner(cfg, rules_dir=args.rules_path)
                    auth = Auth.bearer(args.bearer_token) if args.bearer_token else None
                    results_raw = await scanner.scan_remote_server_tools(
                        args.server_url, auth=auth, analyzers=selected_analyzers
                    )
                    results = await results_to_json(results_raw)

        if args.output:
            _save_results(args.output, results, args.verbose)

    except Exception as e:
        _display_scan_error(
            e,
            server_url=getattr(args, "server_url", None),
            verbose=getattr(args, "verbose", False),
            out=error_console,
        )
        sys.exit(1)

    # Display the results using the new report generator
    if not args.raw and not args.detailed:
        # Choose an appropriate label for display based on scanning mode
        server_label = args.server_url
        if hasattr(args, "cmd") and args.cmd == "stdio":
            label_args = []
            if getattr(args, "stdio_arg", None):
                label_args.extend(args.stdio_arg)
            if getattr(args, "stdio_args", None):
                label_args.extend([a for a in args.stdio_args.split(",") if a])
            server_label = f"stdio:{args.stdio_command} {' '.join(label_args)}".strip()
        elif hasattr(args, "cmd") and args.cmd == "config":
            server_label = args.config_path
        elif hasattr(args, "cmd") and args.cmd == "known-configs":
            server_label = "well-known-configs"
        elif hasattr(args, "cmd") and args.cmd == "prompts":
            server_label = args.server_url
        elif hasattr(args, "cmd") and args.cmd == "resources":
            server_label = args.server_url
        elif hasattr(args, "cmd") and args.cmd == "virustotal":
            server_label = f"virustotal:{args.scan_path}"
        elif hasattr(args, "cmd") and args.cmd == "vulnerable-package":
            server_label = f"vulnerable-package:{args.scan_path}"
        elif hasattr(args, "cmd") and args.cmd == "behavioral":
            server_label = f"behavioral:{args.source_path}"
        elif hasattr(args, "cmd") and args.cmd == "pypi-scan":
            pkg_spec = args.package
            if getattr(args, "version", None):
                pkg_spec = f"{args.package}=={args.version}"
            server_label = f"pypi:{pkg_spec}"
        elif hasattr(args, "cmd") and args.cmd == "npm-scan":
            pkg_spec = args.package
            if getattr(args, "version", None):
                pkg_spec = f"{args.package}@{args.version}"
            server_label = f"npm:{pkg_spec}"
        elif hasattr(args, "cmd") and args.cmd == "static":
            server_label = _static_scan_label(args)
        elif AnalyzerEnum.BEHAVIORAL in selected_analyzers and args.source_path:
            server_label = f"behavioral:{args.source_path}"
        elif args.stdio_command:
            label_args = []
            if getattr(args, "stdio_arg", None):
                label_args.extend(args.stdio_arg)
            if getattr(args, "stdio_args", None):
                label_args.extend([a for a in args.stdio_args.split(",") if a])
            server_label = f"stdio:{args.stdio_command} {' '.join(label_args)}".strip()
        elif args.config_path:
            server_label = args.config_path
        elif args.scan_known_configs:
            server_label = "well-known-configs"

        # Handle prompts, resources, and instructions differently
        if hasattr(args, "cmd") and args.cmd == "prompts":
            if args.format == "table":
                display_prompt_results_table(results, server_label)
            else:
                display_prompt_results(results, server_label, detailed=False)
            return
        elif hasattr(args, "cmd") and args.cmd == "resources":
            if args.format == "table":
                display_resource_results_table(results, server_label)
            else:
                display_resource_results(results, server_label, detailed=False)
            return
        elif hasattr(args, "cmd") and args.cmd == "instructions":
            if args.format == "table":
                display_instructions_results_table(results, server_label)
            else:
                display_instructions_results(results, server_label, detailed=False)
            return

        is_vuln_pkg_scan = hasattr(args, "cmd") and args.cmd == "vulnerable-package"
        if is_vuln_pkg_scan:
            results_dict = {
                "scan_target": server_label,
                "scan_results": results,
                "requested_analyzers": selected_analyzers,
            }
        else:
            results_dict = {
                "server_url": server_label,
                "scan_results": results,
                "requested_analyzers": selected_analyzers,
            }
        formatter = ReportGenerator(results_dict)

        if args.stats:
            stats = formatter.get_statistics()
            print("=== Scan Statistics ===")
            print(f"Total tools: {stats['total_tools']}")
            print(f"Safe tools: {stats['safe_tools']}")
            print(f"Unsafe tools: {stats['unsafe_tools']}")
            print(f"Severity breakdown: {stats['severity_counts']}")
            print(f"Analyzer stats: {stats['analyzer_stats']}")
            print()

        # Determine output format
        if args.format == "raw":
            output_format = OutputFormat.RAW
        elif args.format == "summary":
            output_format = OutputFormat.SUMMARY
        elif args.format == "detailed":
            output_format = OutputFormat.DETAILED
        elif args.format == "by_tool":
            output_format = OutputFormat.BY_TOOL
        elif args.format == "by_analyzer":
            output_format = OutputFormat.BY_ANALYZER
        elif args.format == "by_severity":
            output_format = OutputFormat.BY_SEVERITY
        elif args.format == "table":
            output_format = OutputFormat.TABLE
        else:
            output_format = OutputFormat.SUMMARY

        # argparse restricts --severity-filter to SeverityFilter values
        severity_filter = SeverityFilter(args.severity_filter)

        # Generate and display report
        formatted_output = formatter.format_output(
            format_type=output_format,
            tool_filter=args.tool_filter,
            analyzer_filter=args.analyzer_filter,
            severity_filter=severity_filter,
            show_safe=not args.hide_safe,
        )
        print(_terminal_safe(formatted_output))

    elif args.raw:
        print(json.dumps(results, indent=2))
    else:
        # Choose an appropriate label for display based on scanning mode
        server_label = args.server_url
        if args.stdio_command:
            label_args = []
            if args.stdio_arg:
                label_args.extend(args.stdio_arg)
            if args.stdio_args:
                label_args.extend([a for a in args.stdio_args.split(",") if a])
            server_label = f"stdio:{args.stdio_command} {' '.join(label_args)}".strip()
        elif args.config_path:
            server_label = args.config_path
        elif args.scan_known_configs:
            server_label = "well-known-configs"
        elif hasattr(args, "cmd") and args.cmd == "behavioral":
            server_label = f"behavioral:{args.source_path}"
        elif hasattr(args, "cmd") and args.cmd == "pypi-scan":
            pkg_spec = args.package
            if getattr(args, "version", None):
                pkg_spec = f"{args.package}=={args.version}"
            server_label = f"pypi:{pkg_spec}"
        elif hasattr(args, "cmd") and args.cmd == "npm-scan":
            pkg_spec = args.package
            if getattr(args, "version", None):
                pkg_spec = f"{args.package}@{args.version}"
            server_label = f"npm:{pkg_spec}"
        elif hasattr(args, "cmd") and args.cmd == "vulnerable-package":
            server_label = f"vulnerable-package:{args.scan_path}"
        elif hasattr(args, "cmd") and args.cmd == "static":
            server_label = _static_scan_label(args)

        # Handle prompts, resources, and instructions with detailed view
        if hasattr(args, "cmd") and args.cmd == "prompts":
            display_prompt_results(results, server_label, detailed=args.detailed)
        elif hasattr(args, "cmd") and args.cmd == "resources":
            display_resource_results(results, server_label, detailed=args.detailed)
        elif hasattr(args, "cmd") and args.cmd == "instructions":
            display_instructions_results(results, server_label, detailed=args.detailed)
        elif hasattr(args, "cmd") and args.cmd == "vulnerable-package":
            results_dict = {
                "scan_target": server_label,
                "scan_results": results,
                "requested_analyzers": [AnalyzerEnum.VULNERABLE_PACKAGE],
            }
            formatter = ReportGenerator(results_dict)
            report = formatter.format_output(format_type=OutputFormat.DETAILED)
            print(_terminal_safe(report))
        else:
            results_dict = {"server_url": server_label, "scan_results": results}
            display_results(results_dict, detailed=args.detailed)

    if behavioral_incomplete_reasons:
        print(
            "Scan Error: behavioral scan could not be completed reliably: "
            + "; ".join(behavioral_incomplete_reasons)
            + " (see log); the other tools are reported above",
            file=sys.stderr,
        )
        sys.exit(1)


def cli_entry_point():
    """Entry point for the mcp-scanner CLI command."""
    import sys
    import logging
    import warnings

    _ensure_encodable_stdio()

    # Suppress warnings from MCP library cleanup issues
    warnings.filterwarnings(
        "ignore", category=RuntimeWarning, message=".*coroutine.*never awaited.*"
    )
    warnings.filterwarnings(
        "ignore", category=RuntimeWarning, message=".*async.*generator.*"
    )

    # Suppress asyncio shutdown errors from MCP library cleanup bugs
    def custom_exception_handler(loop, context):
        exception = context.get("exception")
        message = context.get("message", "")

        # Suppress RuntimeError from MCP library task cleanup
        if isinstance(exception, RuntimeError) and "cancel scope" in str(exception):
            return
        # Suppress task destroyed warnings
        if "Task was destroyed but it is pending" in message:
            return
        # Suppress other MCP library cleanup errors
        if "streamablehttp_client" in message or "async_generator" in message:
            return
        # For other exceptions, use default handling
        loop.default_exception_handler(context)

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    loop.set_exception_handler(custom_exception_handler)

    try:
        loop.run_until_complete(main())
    finally:
        # Suppress warnings during loop close
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            loop.close()


if __name__ == "__main__":
    _ensure_encodable_stdio()
    asyncio.run(main())
