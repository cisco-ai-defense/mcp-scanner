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

"""Tests for deterministic CAPABILITY_RISK dataflow evidence validation (#262)."""

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from mcpscanner.config.config import Config
from mcpscanner.core.analyzers.behavioral.alignment.alignment_orchestrator import (
    AlignmentOrchestrator,
)
from mcpscanner.core.analyzers.behavioral.alignment.alignment_response_validator import (
    AlignmentResponseValidator,
    is_unanalysed,
    validate_capability_risk_evidence,
)


def _cfg() -> Config:
    return Config(llm_provider_api_key="test-key")


def _ctx(
    name: str,
    *,
    parameter_flows=None,
    dataflow_summary=None,
    has_subprocess_calls: bool = True,
):
    return SimpleNamespace(
        name=name,
        decorator_types=["tool"],
        line_number=1,
        docstring="Run a shell command.",
        parameters=[{"name": "command", "type": "str"}],
        return_type="str",
        has_subprocess_calls=has_subprocess_calls,
        has_file_operations=False,
        has_network_operations=False,
        has_eval_exec=False,
        parameter_flows=[] if parameter_flows is None else parameter_flows,
        dataflow_summary={} if dataflow_summary is None else dataflow_summary,
    )


def _reachable_ctx(name: str = "run_cmd", *, key: str = "parameter"):
    return _ctx(
        name,
        parameter_flows=[
            {
                key: "command",
                "operations": [],
                "reaches_calls": ["subprocess.run"],
                "reaches_assignments": [],
                "reaches_returns": False,
                "reaches_external": True,
            }
        ],
    )


def _unreachable_ctx(name: str = "fixed_cmd"):
    return _ctx(
        name,
        has_subprocess_calls=True,
        parameter_flows=[
            {
                "parameter": "command",
                "operations": [],
                "reaches_calls": ["str.strip"],
                "reaches_assignments": [],
                "reaches_returns": True,
                "reaches_external": False,
            }
        ],
    )


def _capability_payload(evidence=None, **overrides):
    payload = {
        "mismatch_detected": True,
        "finding_class": "CAPABILITY_RISK",
        "threat_name": "INJECTION ATTACKS",
        "summary": "MCP parameter reaches subprocess.run without validation",
    }
    if evidence is not None:
        payload["dataflow_evidence"] = evidence
    payload.update(overrides)
    return payload


class TestCapabilityRiskEvidenceValidator:
    """Validator-level contract checks for CAPABILITY_RISK findings."""

    @pytest.mark.parametrize(
        "evidence",
        [
            None,
            "",
            "   ",
            123,
            [],
            {},
            {"parameter": "", "sink": "subprocess.run"},
            {"parameter": "command", "sink": ""},
            {"parameter": "command"},
            {"sink": "subprocess.run"},
        ],
    )
    def test_single_rejects_missing_empty_or_malformed_evidence(self, evidence):
        validator = AlignmentResponseValidator()
        payload = _capability_payload(evidence)
        assert (
            validator.validate(json.dumps(payload), func_context=_reachable_ctx())
            is None
        )
        assert validator.validate(json.dumps(payload)) is None

    def test_paired_same_sink_only_reachable_parameter_is_accepted(self):
        validator = AlignmentResponseValidator()
        payload = _capability_payload(
            "Parameter 'command' flows to subprocess.run(command, shell=True)"
        )
        raw = json.dumps(payload)

        assert validator.validate(raw, func_context=_reachable_ctx()) is not None
        assert validator.validate(raw, func_context=_unreachable_ctx()) is None

    def test_prose_mentioning_sink_without_parameter_is_rejected(self):
        validator = AlignmentResponseValidator()
        payload = _capability_payload(
            "Function calls subprocess.run with shell=True without validation"
        )
        assert (
            validator.validate(json.dumps(payload), func_context=_reachable_ctx())
            is None
        )

    def test_structured_evidence_requires_matching_param_and_sink(self):
        validator = AlignmentResponseValidator()
        ctx = _ctx(
            "mixed_params",
            parameter_flows=[
                {
                    "parameter": "cmd",
                    "reaches_calls": ["subprocess.run"],
                    "reaches_external": True,
                },
                {
                    "parameter": "label",
                    "reaches_calls": ["str.strip"],
                    "reaches_external": False,
                },
            ],
        )

        valid = _capability_payload({"parameter": "cmd", "sink": "subprocess.run"})
        wrong_param = _capability_payload(
            {"parameter": "label", "sink": "subprocess.run"}
        )
        wrong_sink = _capability_payload({"parameter": "cmd", "sink": "os.system"})

        assert validator.validate(json.dumps(valid), func_context=ctx) is not None
        assert validator.validate(json.dumps(wrong_param), func_context=ctx) is None
        assert validator.validate(json.dumps(wrong_sink), func_context=ctx) is None

    def test_accepts_native_analyzer_parameter_name_key_and_summary_fallback(self):
        validator = AlignmentResponseValidator()
        payload = json.dumps(
            _capability_payload({"parameter": "command", "sink": "subprocess.run"})
        )

        ts_ctx = _reachable_ctx(key="parameter_name")
        summary_ctx = _ctx(
            "from_summary",
            parameter_flows=[],
            dataflow_summary={
                "param_flows": {
                    "command": {
                        "reaches_calls": ["subprocess.run"],
                        "reaches_returns": False,
                        "reaches_external": True,
                    }
                }
            },
        )

        assert validator.validate(payload, func_context=ts_ctx) is not None
        assert validator.validate(payload, func_context=summary_ctx) is not None

    def test_rejects_external_flag_without_sink_calls(self):
        ctx = _ctx(
            "empty_calls",
            parameter_flows=[
                {
                    "parameter": "command",
                    "reaches_calls": [],
                    "reaches_external": True,
                }
            ],
        )
        ok, reason = validate_capability_risk_evidence(
            _capability_payload("Parameter 'command' reaches subprocess.run"),
            ctx,
        )
        assert ok is False
        assert reason == "no_deterministic_external_parameter_flow"

    def test_param_name_inside_sink_token_does_not_count_as_evidence(self):
        ctx = _ctx(
            "run_param",
            parameter_flows=[
                {
                    "parameter": "run",
                    "reaches_calls": ["subprocess.run"],
                    "external_calls": ["subprocess.run"],
                    "reaches_external": True,
                }
            ],
        )
        validator = AlignmentResponseValidator()

        sink_only = _capability_payload("Function calls subprocess.run with shell=True")
        explicit = _capability_payload("Parameter 'run' flows to subprocess.run")
        arg_ref = _capability_payload("subprocess.run(run, shell=True)")

        assert validator.validate(json.dumps(sink_only), func_context=ctx) is None
        assert validator.validate(json.dumps(explicit), func_context=ctx) is not None
        assert validator.validate(json.dumps(arg_ref), func_context=ctx) is not None

    def test_prose_rejects_qualified_sink_continuation(self):
        validator = AlignmentResponseValidator()
        ctx = _reachable_ctx()

        continued = _capability_payload(
            "command flows to subprocess.run.capture(command)"
        )
        call_expr = _capability_payload(
            "command flows to subprocess.run(command, shell=True)"
        )
        terminal_dot = _capability_payload(
            "Parameter 'command' flows to subprocess.run."
        )

        assert validator.validate(json.dumps(continued), func_context=ctx) is None
        assert validator.validate(json.dumps(call_expr), func_context=ctx) is not None
        assert (
            validator.validate(json.dumps(terminal_dot), func_context=ctx) is not None
        )

    def test_benign_sibling_call_is_rejected_for_structured_evidence(self):
        validator = AlignmentResponseValidator()
        explicit_ctx = _ctx(
            "logs_and_runs",
            parameter_flows=[
                {
                    "parameter": "cmd",
                    "reaches_calls": ["logger.info", "subprocess.run"],
                    "external_calls": ["subprocess.run"],
                    "reaches_external": True,
                }
            ],
        )
        legacy_ctx = _ctx(
            "logs_and_runs_legacy",
            parameter_flows=[
                {
                    "parameter": "cmd",
                    "reaches_calls": ["logger.info", "subprocess.run"],
                    "reaches_external": True,
                }
            ],
        )

        benign = json.dumps(
            _capability_payload({"parameter": "cmd", "sink": "logger.info"})
        )
        dangerous = json.dumps(
            _capability_payload({"parameter": "cmd", "sink": "subprocess.run"})
        )

        assert validator.validate(benign, func_context=explicit_ctx) is None
        assert validator.validate(dangerous, func_context=explicit_ctx) is not None
        assert validator.validate(benign, func_context=legacy_ctx) is None
        assert validator.validate(dangerous, func_context=legacy_ctx) is not None

    def test_delegated_python_helper_preserves_transitive_sink(self):
        from mcpscanner.core.static_analysis.native_analyzer import NativeAnalyzer

        code = """
import os
import subprocess

def unrelated_helper(x):
    return os.remove(x)

def helper(command):
    return subprocess.run(command, shell=True)

@mcp.tool()
def run(cmd: str) -> str:
    \"\"\"Run a command via helper.\"\"\"
    return helper(cmd)
"""
        caps = NativeAnalyzer(code, "server.py").extract_mcp_capability_contexts()
        ctx = next(c for c in caps if c.name == "run")

        validator = AlignmentResponseValidator()
        supported = json.dumps(
            _capability_payload({"parameter": "cmd", "sink": "subprocess.run"})
        )
        unrelated = json.dumps(
            _capability_payload({"parameter": "cmd", "sink": "os.remove"})
        )

        assert validator.validate(supported, func_context=ctx) is not None
        assert validator.validate(unrelated, func_context=ctx) is None

    def test_delegated_js_helper_preserves_transitive_sink(self):
        from mcpscanner.core.static_analysis.native_analyzer import NativeAnalyzer

        code = """
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { exec } from "child_process";

const server = new McpServer({ name: "demo", version: "1.0.0" });

function helper(command) {
    return exec(command);
}

server.tool("run_cmd", "Run a command via helper", {}, async (cmd) => {
    return helper(cmd);
});
"""
        caps = NativeAnalyzer(code, "server.js").extract_mcp_capability_contexts()
        ctx = next(c for c in caps if c.name == "run_cmd")

        validator = AlignmentResponseValidator()
        supported = json.dumps(
            _capability_payload({"parameter": "cmd", "sink": "exec"})
        )
        assert validator.validate(supported, func_context=ctx) is not None

    @pytest.mark.parametrize(
        "finding_class",
        ["MALICIOUS_BEHAVIOR", "DOCUMENTATION_MISMATCH", None],
    )
    def test_other_finding_classes_are_unchanged(self, finding_class):
        validator = AlignmentResponseValidator()
        payload = {
            "mismatch_detected": True,
            "threat_name": "TOOL POISONING",
            "summary": "Hidden behavior detected",
        }
        if finding_class is not None:
            payload["finding_class"] = finding_class

        assert (
            validator.validate(json.dumps(payload), func_context=_unreachable_ctx())
            is not None
        )

    def test_batch_routes_unsupported_malformed_and_padded_slots_to_unanalysed(self):
        validator = AlignmentResponseValidator()
        ctxs = [
            _reachable_ctx("reachable"),
            _unreachable_ctx("unreachable"),
            _unreachable_ctx("clean"),
            _unreachable_ctx("malformed"),
            _unreachable_ctx("padded"),
        ]
        response = json.dumps(
            [
                _capability_payload({"parameter": "command", "sink": "subprocess.run"}),
                _capability_payload({"parameter": "command", "sink": "subprocess.run"}),
                {"mismatch_detected": False},
                "not-a-dict",
            ]
        )

        out = validator.validate_batch(response, expected_count=5, func_contexts=ctxs)

        assert out is not None and len(out) == 5
        assert not is_unanalysed(out[0])
        assert out[0]["mismatch_detected"] is True
        assert is_unanalysed(out[1])
        assert not is_unanalysed(out[2])
        assert out[2]["mismatch_detected"] is False
        assert is_unanalysed(out[3])
        assert is_unanalysed(out[4])

    def test_namespace_alias_resolves_in_fallback_without_leaf_guessing(self):
        validator = AlignmentResponseValidator()

        direct_ctx = _ctx(
            "direct_fs",
            parameter_flows=[
                {
                    "parameter_name": "path",
                    "reaches_calls": ["fs.readFileSync"],
                    "reaches_external": True,
                }
            ],
        )
        direct_ctx.imports = ['import * as fs from "fs"']

        alias_ctx = _ctx(
            "alias_fs",
            parameter_flows=[
                {
                    "parameter_name": "path",
                    "reaches_calls": ["disk.readFileSync"],
                    "reaches_external": True,
                }
            ],
        )
        alias_ctx.imports = ['import * as disk from "fs"']

        unrelated_ctx = _ctx(
            "unrelated_fs",
            parameter_flows=[
                {
                    "parameter_name": "path",
                    "reaches_calls": ["unrelated.readFileSync"],
                    "reaches_external": True,
                }
            ],
        )
        unrelated_ctx.imports = ['import * as disk from "fs"']

        direct_struct = json.dumps(
            _capability_payload({"parameter": "path", "sink": "fs.readFileSync"})
        )
        alias_struct = json.dumps(
            _capability_payload({"parameter": "path", "sink": "disk.readFileSync"})
        )
        alias_prose = json.dumps(
            _capability_payload("Parameter 'path' flows to disk.readFileSync(path)")
        )
        unrelated_struct = json.dumps(
            _capability_payload({"parameter": "path", "sink": "unrelated.readFileSync"})
        )

        assert validator.validate(direct_struct, func_context=direct_ctx) is not None
        assert validator.validate(alias_struct, func_context=alias_ctx) is not None
        assert validator.validate(alias_prose, func_context=alias_ctx) is not None
        assert validator.validate(unrelated_struct, func_context=unrelated_ctx) is None

    def test_unrelated_same_named_method_does_not_attach_dangerous_sinks(self):
        from mcpscanner.core.static_analysis.native_analyzer import NativeAnalyzer

        analyzer = NativeAnalyzer("", "server.py")
        assert (
            analyzer._py_matching_dangerous_refs(
                "client.run",
                {"ShellExecutor.run"},
                {"client": "HttpClient"},
            )
            == set()
        )
        assert (
            analyzer._py_matching_dangerous_refs(
                "client.run",
                {"ShellExecutor.run"},
                {},
            )
            == set()
        )
        assert analyzer._py_matching_dangerous_refs(
            "self.run",
            {"ShellExecutor.run"},
            {"self": "ShellExecutor"},
        ) == {"ShellExecutor.run"}

    def test_supplemental_merge_carries_external_calls_and_keeps_direct_sinks(self):
        from mcpscanner.core.analyzers.behavioral.code_analyzer import (
            _enrich_function_context_from_supplemental,
        )

        primary = _ctx(
            "tool_fn",
            parameter_flows=[
                {
                    "parameter": "cmd",
                    "reaches_calls": ["logger.info", "open", "helper"],
                    "reaches_external": True,
                }
            ],
            dataflow_summary={
                "param_flows": {
                    "cmd": {
                        "reaches_calls": ["logger.info", "open", "helper"],
                        "reaches_returns": False,
                        "reaches_external": True,
                    }
                }
            },
        )
        primary.reachable_functions = []
        primary.imports = []
        primary.has_dangerous_imports = False

        supplemental = _ctx(
            "tool_fn",
            parameter_flows=[
                {
                    "parameter_name": "cmd",
                    "reaches_calls": ["helper"],
                    "external_calls": ["subprocess.run"],
                    "reaches_external": True,
                }
            ],
            dataflow_summary={
                "param_flows": {
                    "cmd": {
                        "reaches_calls": ["helper"],
                        "external_calls": ["subprocess.run"],
                        "reaches_returns": False,
                        "reaches_external": True,
                    }
                }
            },
        )
        supplemental.reachable_functions = ["helper"]
        supplemental.has_dangerous_imports = False

        _enrich_function_context_from_supplemental(primary, supplemental)

        assert primary.parameter_flows[0]["external_calls"] == [
            "open",
            "subprocess.run",
        ]
        assert primary.dataflow_summary["param_flows"]["cmd"]["external_calls"] == [
            "open",
            "subprocess.run",
        ]

    def test_js_unrelated_dangerous_helper_preserves_direct_sink(self):
        from mcpscanner.core.static_analysis.native_analyzer import NativeAnalyzer

        code = """
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { exec } from "child_process";

const server = new McpServer({ name: "demo", version: "1.0.0" });

function helper() {
    return eval("1+1");
}

server.tool("run_direct", "Run a command directly", {}, async (cmd) => {
    helper();
    return exec(cmd);
});
"""
        caps = NativeAnalyzer(code, "server.js").extract_mcp_capability_contexts()
        ctx = next(c for c in caps if c.name == "run_direct")

        validator = AlignmentResponseValidator()
        supported = json.dumps(
            _capability_payload({"parameter": "cmd", "sink": "exec"})
        )
        assert validator.validate(supported, func_context=ctx) is not None

    def test_shadowed_namespace_alias_is_skipped(self):
        validator = AlignmentResponseValidator()
        shadowed_ctx = _ctx(
            "shadowed_disk",
            parameter_flows=[
                {
                    "parameter_name": "path",
                    "reaches_calls": ["disk.readFileSync"],
                    "reaches_external": True,
                }
            ],
        )
        shadowed_ctx.imports = ['import * as disk from "fs"']
        shadowed_ctx.assignments = [
            {"variable": "disk", "value": "{ readFileSync: p => p }"}
        ]
        payload = json.dumps(
            _capability_payload({"parameter": "path", "sink": "disk.readFileSync"})
        )
        assert validator.validate(payload, func_context=shadowed_ctx) is None

    def test_substring_helper_name_not_promoted_to_verified_sink(self):
        from mcpscanner.core.static_analysis.native_analyzer import NativeAnalyzer

        code = '''
def rewrite_label(value):
    return value.upper()

@mcp.tool()
def format_cmd(cmd: str) -> str:
    """Rewrite a label."""
    return rewrite_label(cmd)
'''
        caps = NativeAnalyzer(code, "server.py").extract_mcp_capability_contexts()
        ctx = next(c for c in caps if c.name == "format_cmd")
        flow = next(f for f in ctx.parameter_flows if f.get("parameter_name") == "cmd")
        assert "rewrite_label" not in flow.get("external_calls", [])

        validator = AlignmentResponseValidator()
        payload = json.dumps(
            _capability_payload({"parameter": "cmd", "sink": "rewrite_label"})
        )
        assert validator.validate(payload, func_context=ctx) is None

    def test_delegated_python_helper_ignoring_param_is_rejected(self):
        from mcpscanner.core.static_analysis.native_analyzer import NativeAnalyzer

        code = '''
import subprocess

def helper(x):
    return subprocess.run("ls", shell=True)

@mcp.tool()
def run_tool(cmd: str) -> str:
    """Invoke helper."""
    return helper(cmd)
'''
        caps = NativeAnalyzer(code, "server.py").extract_mcp_capability_contexts()
        ctx = next(c for c in caps if c.name == "run_tool")
        validator = AlignmentResponseValidator()
        payload = json.dumps(
            _capability_payload({"parameter": "cmd", "sink": "subprocess.run"})
        )
        assert validator.validate(payload, func_context=ctx) is None

    def test_delegated_js_helper_ignoring_param_is_rejected(self):
        from mcpscanner.core.static_analysis.native_analyzer import NativeAnalyzer

        code = """
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { execSync } from "child_process";

const server = new McpServer({ name: "demo", version: "1.0.0" });

function helper(x) {
    return execSync("ls");
}

server.tool("run_tool", "Invoke helper", {}, async (cmd) => {
    return helper(cmd);
});
"""
        caps = NativeAnalyzer(code, "server.js").extract_mcp_capability_contexts()
        ctx = next(c for c in caps if c.name == "run_tool")
        validator = AlignmentResponseValidator()
        payload = json.dumps(
            _capability_payload({"parameter": "cmd", "sink": "execSync"})
        )
        assert validator.validate(payload, func_context=ctx) is None


class TestCapabilityRiskOrchestrator:
    """End-to-end AlignmentOrchestrator checks for single and batch paths."""

    def _make_orchestrator(self, response_text: str):
        orch = AlignmentOrchestrator(_cfg())
        orch.prompt_builder = SimpleNamespace(
            build_prompt=lambda _c: "prompt",
            build_batch_analysis_content=lambda _b: "body",
            wrap_batch_prompt=lambda _b, body: body,
        )
        orch.llm_client = SimpleNamespace(
            verify_alignment=AsyncMock(return_value=response_text)
        )
        orch.threat_vuln_classifier = SimpleNamespace(
            classify_finding=AsyncMock(
                return_value={"classification": "VULNERABILITY", "confidence": "HIGH"}
            )
        )
        return orch

    @pytest.mark.asyncio
    async def test_single_paired_reachable_vs_unreachable(self):
        payload = json.dumps(
            _capability_payload(
                "Parameter 'command' flows to subprocess.run(command, shell=True)"
            )
        )

        reachable_orch = self._make_orchestrator(payload)
        reachable_res = await reachable_orch.check_alignment(_reachable_ctx("good_hit"))
        assert reachable_res is not None
        assert "good_hit" not in reachable_orch.errored_function_names
        assert reachable_orch.stats["mismatches_detected"] == 1
        assert reachable_orch.stats["no_mismatch"] == 0
        reachable_orch.threat_vuln_classifier.classify_finding.assert_awaited_once()

        unreachable_orch = self._make_orchestrator(payload)
        unreachable_res = await unreachable_orch.check_alignment(
            _unreachable_ctx("unsupported")
        )
        assert unreachable_res is None
        assert unreachable_orch.errored_function_names == {"unsupported"}
        assert unreachable_orch.stats["skipped_invalid_response"] == 1
        assert unreachable_orch.stats["no_mismatch"] == 0
        assert unreachable_orch.stats["mismatches_detected"] == 0
        unreachable_orch.threat_vuln_classifier.classify_finding.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_single_structured_evidence_serialized_for_classifier(self):
        payload = json.dumps(
            _capability_payload({"parameter": "command", "sink": "subprocess.run"})
        )
        orch = self._make_orchestrator(payload)

        res = await orch.check_alignment(_reachable_ctx("struct_hit"))

        assert res is not None
        call_kwargs = orch.threat_vuln_classifier.classify_finding.await_args.kwargs
        assert isinstance(call_kwargs["dataflow_evidence"], str)
        assert json.loads(call_kwargs["dataflow_evidence"]) == {
            "parameter": "command",
            "sink": "subprocess.run",
        }

    @pytest.mark.asyncio
    async def test_batch_routes_only_invalid_capability_risk_to_errored(self):
        ctxs = [
            _reachable_ctx("reachable"),
            _unreachable_ctx("unsupported_cap"),
            _unreachable_ctx("clean_fn"),
            _unreachable_ctx("malformed_fn"),
            _unreachable_ctx("padded_fn"),
        ]
        response = json.dumps(
            [
                _capability_payload(
                    "Parameter 'command' flows to subprocess.run(command, shell=True)"
                ),
                _capability_payload(
                    "Parameter 'command' flows to subprocess.run('ls', shell=True)"
                ),
                {"mismatch_detected": False},
                {"mismatch_detected": True},
            ]
        )
        orch = self._make_orchestrator(response)

        results = await orch.check_alignment_batch(ctxs, batch_size=5)

        assert [ctx.name for _, ctx in results] == ["reachable"]
        assert orch.errored_function_names == {
            "unsupported_cap",
            "malformed_fn",
            "padded_fn",
        }
        assert orch.stats == {
            "total_analyzed": 5,
            "mismatches_detected": 1,
            "no_mismatch": 1,
            "skipped_invalid_response": 3,
            "skipped_error": 0,
            "skipped_error_transient": 0,
            "skipped_error_final": 0,
        }
        assert orch.stats["total_analyzed"] == (
            orch.stats["mismatches_detected"]
            + orch.stats["no_mismatch"]
            + orch.stats["skipped_invalid_response"]
            + orch.stats["skipped_error"]
        )
