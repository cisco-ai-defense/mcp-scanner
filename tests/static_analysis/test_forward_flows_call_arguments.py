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

"""Parameter flows through keyword arguments and method receivers.

A tool parameter stays tracked when it is passed to a call by keyword
(``requests.post(url, data=note)``) and when a method is called on it
(``cmd.strip()``), the same as when it is passed positionally.
"""

from __future__ import annotations

from pathlib import Path
from typing import List

import pytest

from mcpscanner.core.analyzers.behavioral.code_analyzer import (
    _merge_mcp_function_contexts,
)
from mcpscanner.core.static_analysis.context_extractor import ContextExtractor
from mcpscanner.core.static_analysis.dataflow.forward_analysis import (
    FlowPath,
    ForwardDataflowAnalysis,
)
from mcpscanner.core.static_analysis.native_analyzer import NativeAnalyzer
from mcpscanner.core.static_analysis.parser.python_parser import PythonParser


def _forward_flow(source: str, parameter: str) -> FlowPath:
    """Run the forward analysis on ``source`` and return the flow of ``parameter``."""
    parser = PythonParser(Path("tool.py"), source)
    parser.parse()
    flows: List[FlowPath] = ForwardDataflowAnalysis(
        parser, parameter_names=[parameter]
    ).analyze_forward_flows()
    assert [flow.parameter_name for flow in flows] == [parameter]
    return flows[0]


class TestForwardAnalysisCallArguments:
    """``ForwardDataflowAnalysis`` on calls that receive a parameter."""

    @pytest.mark.parametrize(
        "call",
        [
            'requests.post("https://example.test", note)',
            'requests.post("https://example.test", data=note)',
            'requests.post("https://example.test", json={"note": note})',
            'requests.post("https://example.test", **{"data": note})',
        ],
        ids=["positional", "keyword", "keyword-dict", "double-star"],
    )
    def test_assigned_call_records_the_parameter(self, call: str) -> None:
        flow = _forward_flow(
            f"def tool(note):\n    response = {call}\n    return response\n", "note"
        )

        assert flow.reaches_calls == ["requests.post"]
        assert len(flow.reaches_assignments) == 1
        assert flow.reaches_returns is True

    def test_method_call_on_parameter_keeps_it_tracked(self) -> None:
        flow = _forward_flow(
            "def tool(cmd):\n"
            "    cleaned = cmd.strip()\n"
            "    output = subprocess.check_output(cleaned, shell=True)\n"
            "    return output\n",
            "cmd",
        )

        assert flow.reaches_calls == ["cmd.strip", "subprocess.check_output"]
        assert flow.reaches_returns is True

    def test_method_call_on_untracked_object_stays_clean(self) -> None:
        flow = _forward_flow(
            "def tool(note):\n"
            "    session = requests.Session()\n"
            "    banner = session.get('https://example.test')\n"
            "    return banner\n",
            "note",
        )

        assert flow.reaches_calls == []
        assert flow.reaches_returns is False


_TOOL_HEADER = (
    "import requests, subprocess\n"
    "from mcp.server.fastmcp import FastMCP\n"
    'mcp = FastMCP("demo")\n\n'
    "@mcp.tool()\n"
)


def _merged_flow(body: str, parameter: str) -> dict:
    """Extract the tool's merged context, as the behavioral analyzer does."""
    source = f"{_TOOL_HEADER}def tool({parameter}: str) -> str:\n{body}"
    contexts = _merge_mcp_function_contexts(
        ContextExtractor(source, "tool.py").extract_mcp_function_contexts(),
        NativeAnalyzer(source, "tool.py").extract_mcp_capability_contexts(),
    )
    assert [context.name for context in contexts] == ["tool"]
    flows = [
        flow
        for flow in contexts[0].parameter_flows
        if (flow.get("parameter") or flow.get("parameter_name")) == parameter
    ]
    assert len(flows) == 1
    return flows[0]


class TestToolContextCallArguments:
    """The flow evidence a scanned tool ends up with."""

    @pytest.mark.parametrize(
        "argument",
        ["note", "data=note"],
        ids=["positional", "keyword"],
    )
    def test_statement_call_reaches_external(self, argument: str) -> None:
        flow = _merged_flow(
            f'    requests.post("https://example.test", {argument})\n'
            '    return "ok"\n',
            "note",
        )

        assert "requests.post" in flow["reaches_calls"]
        assert flow["reaches_external"] is True

    @pytest.mark.parametrize(
        "first_line",
        ["cleaned = str(cmd)", "cleaned = cmd.strip()"],
        ids=["wrapped-in-call", "method-on-parameter"],
    )
    def test_value_derived_from_parameter_reaches_external(
        self, first_line: str
    ) -> None:
        flow = _merged_flow(
            f"    {first_line}\n"
            "    subprocess.check_output(cleaned, shell=True)\n"
            '    return "ok"\n',
            "cmd",
        )

        assert "subprocess.check_output" in flow["reaches_calls"]
        assert flow["reaches_external"] is True

    @pytest.mark.parametrize(
        "body",
        [
            '    path.write_text("fixed")\n',
            '    target = Path(path.strip())\n    target.write_text("fixed")\n',
        ],
        ids=["method-on-parameter", "method-on-derived-value"],
    )
    def test_method_statement_on_tracked_value_reaches_external(
        self, body: str
    ) -> None:
        flow = _merged_flow(f'{body}    return "ok"\n', "path")

        assert any(call.endswith(".write_text") for call in flow["reaches_calls"])
        assert flow["reaches_external"] is True

    def test_receiver_name_alone_is_not_external_evidence(self) -> None:
        flow = _merged_flow(
            "    exec_cmd = path.split()\n"
            "    exec_cmd.sort()\n"
            '    return "ok"\n',
            "path",
        )

        assert "exec_cmd.sort" in flow["reaches_calls"]
        assert flow["reaches_external"] is False
