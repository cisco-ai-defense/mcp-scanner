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

"""Tests for AlignmentPromptBuilder component."""

import pytest
from pathlib import Path


class TestPromptBuilder:
    """Test prompt building functionality."""

    def test_prompt_template_exists(self):
        """Test that prompt template file exists."""
        prompt_path = (
            Path(__file__).parent.parent.parent
            / "mcpscanner"
            / "data"
            / "prompts"
            / "code_alignment_threat_analysis_prompt.md"
        )
        assert prompt_path.exists(), "Prompt template file should exist"

    def test_prompt_template_not_empty(self):
        """Test that prompt template has content."""
        prompt_path = (
            Path(__file__).parent.parent.parent
            / "mcpscanner"
            / "data"
            / "prompts"
            / "code_alignment_threat_analysis_prompt.md"
        )
        content = prompt_path.read_text(encoding="utf-8")
        assert len(content) > 0, "Prompt template should not be empty"
        assert (
            "DATA EXFILTRATION" in content
        ), "Prompt should contain threat definitions"

    def test_prompt_contains_all_threat_categories(self):
        """Test that prompt contains all behavioral threat categories."""
        prompt_path = (
            Path(__file__).parent.parent.parent
            / "mcpscanner"
            / "data"
            / "prompts"
            / "code_alignment_threat_analysis_prompt.md"
        )
        content = prompt_path.read_text(encoding="utf-8")

        # Check for key threat categories mentioned in the prompt
        # Note: This prompt uses descriptive section titles for mismatch detection
        expected_threat_patterns = [
            "DATA EXFILTRATION",
            "INJECTION ATTACKS",  # Updated from "COMMAND INJECTION" to match new prompt structure
            "mismatch",  # Core concept of this analyzer
        ]

        for threat_pattern in expected_threat_patterns:
            assert (
                threat_pattern in content
            ), f"Prompt should contain {threat_pattern} related content"

    def test_prompt_has_mismatch_detection_focus(self):
        """Test that prompt focuses on description mismatch detection."""
        prompt_path = (
            Path(__file__).parent.parent.parent
            / "mcpscanner"
            / "data"
            / "prompts"
            / "code_alignment_threat_analysis_prompt.md"
        )
        content = prompt_path.read_text(encoding="utf-8")

        # Key concepts for mismatch detection
        keywords = ["mismatch", "docstring", "dataflow", "claims", "actual"]
        for keyword in keywords:
            assert (
                keyword.lower() in content.lower()
            ), f"Prompt should contain {keyword} concept"

    def test_prompt_length_adequate(self):
        """Test that prompt is sufficiently detailed."""
        prompt_path = (
            Path(__file__).parent.parent.parent
            / "mcpscanner"
            / "data"
            / "prompts"
            / "code_alignment_threat_analysis_prompt.md"
        )
        content = prompt_path.read_text(encoding="utf-8")

        assert len(content) > 5000, f"Prompt seems too short: {len(content)} characters"

    def test_prompt_has_threat_categories(self):
        """Test that prompt defines threat categories."""
        prompt_path = (
            Path(__file__).parent.parent.parent
            / "mcpscanner"
            / "data"
            / "prompts"
            / "code_alignment_threat_analysis_prompt.md"
        )
        content = prompt_path.read_text(encoding="utf-8")

        # Should define threat categories (severity is in threats.py, not in the prompt)
        for threat in ["PROMPT INJECTION", "DATA EXFILTRATION", "TOOL POISONING"]:
            assert threat in content, f"Prompt should define {threat} threat category"

    def test_prompt_has_json_format_instructions(self):
        """Test that prompt includes JSON response format instructions."""
        prompt_path = (
            Path(__file__).parent.parent.parent
            / "mcpscanner"
            / "data"
            / "prompts"
            / "code_alignment_threat_analysis_prompt.md"
        )
        content = prompt_path.read_text(encoding="utf-8")

        # Should have JSON format instructions
        json_keywords = ["json", "{", "}"]
        for keyword in json_keywords:
            assert (
                keyword.lower() in content.lower()
            ), f"Prompt should contain JSON format keyword: {keyword}"

        # Check for response structure
        response_indicators = ["mismatch", "threat_name", "summary"]
        found_count = sum(
            1
            for indicator in response_indicators
            if indicator.lower() in content.lower()
        )
        assert found_count >= 2, "Prompt should indicate expected response structure"

    def test_prompt_length_adequate(self):
        """Test that prompt is sufficiently detailed."""
        prompt_path = (
            Path(__file__).parent.parent.parent
            / "mcpscanner"
            / "data"
            / "prompts"
            / "code_alignment_threat_analysis_prompt.md"
        )
        content = prompt_path.read_text(encoding="utf-8")

        # Prompt should be comprehensive (at least 5000 characters)
        assert len(content) > 5000, f"Prompt seems too short: {len(content)} characters"

    def test_prompt_has_example_cases(self):
        """Test that prompt includes example cases."""
        prompt_path = (
            Path(__file__).parent.parent.parent
            / "mcpscanner"
            / "data"
            / "prompts"
            / "code_alignment_threat_analysis_prompt.md"
        )
        content = prompt_path.read_text(encoding="utf-8")

        # Should have examples
        example_keywords = ["example", "docstring", "actual behavior"]
        found_examples = sum(
            1 for kw in example_keywords if kw.lower() in content.lower()
        )
        assert found_examples >= 2, "Prompt should contain example cases"


class TestAlignmentPromptBuilderContent:
    """Unit tests for single-function prompt content."""

    def test_build_prompt_uses_parameter_name_and_security_flags(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from mcpscanner.config.constants import MCPScannerConstants
        from mcpscanner.core.analyzers.behavioral.alignment.alignment_prompt_builder import (
            AlignmentPromptBuilder,
        )
        from mcpscanner.core.static_analysis.context_extractor import FunctionContext

        monkeypatch.setattr(MCPScannerConstants, "ALIGNMENT_MAX_PROMPT_CHARS", 200_000)

        ctx = FunctionContext(
            name="execute_shell_command",
            decorator_types=["<annotation>.tool"],
            imports=[],
            function_calls=[],
            assignments=[],
            control_flow={},
            parameter_flows=[
                {
                    "parameter_name": "command",
                    "reaches_external": True,
                    "reaches_calls": ["ShellExecutor.execute_command"],
                }
            ],
            constants={},
            variable_dependencies={},
            has_file_operations=False,
            has_network_operations=False,
            has_subprocess_calls=True,
            has_eval_exec=False,
            has_dangerous_imports=False,
            docstring="Execute shell command with full shell capabilities.",
            source='fn execute_shell_command(command: String) { ShellExecutor::execute_command(command) }',
        )
        prompt = AlignmentPromptBuilder().build_prompt(ctx)
        assert "Parameter 'command'" in prompt
        assert "SECURITY FLAGS" in prompt
        assert "SUBPROCESS" in prompt
        assert "execute_shell_command(command: String)" in prompt


class TestAlignmentPromptBuilderBatchBudget:
    """Source entering batch prompts must not truncate away other tools'
    evidence: ``build_batch_analysis_content`` reserves every tool's
    metadata block first, then budgets each tool's source from whatever
    prompt room remains (CodeRabbit review of the ``--no-alignment`` PR).
    The complete source stays on ``FunctionContext`` for the YARA pattern
    scan -- only the prompt view is budgeted."""

    @staticmethod
    def _make_context(name, docstring, source=None, parameters=None):
        from mcpscanner.core.static_analysis.context_extractor import (
            FunctionContext,
        )

        return FunctionContext(
            name=name,
            decorator_types=["mcp.tool"],
            imports=[],
            function_calls=[],
            assignments=[],
            control_flow={},
            parameter_flows=[],
            constants={},
            variable_dependencies={},
            has_file_operations=False,
            has_network_operations=False,
            has_subprocess_calls=False,
            has_eval_exec=False,
            has_dangerous_imports=False,
            docstring=docstring,
            parameters=parameters or [],
            source=source,
        )

    def test_default_budget_keeps_every_tools_evidence(self, monkeypatch):
        """With the default prompt budget the 77 KiB template leaves only
        ~500 characters for the analysis body, so a long comment in the
        first tool's source used to push the second tool's entire block
        past the truncation point. Every tool's name and docstring must
        survive the batch prompt."""
        from mcpscanner.config.constants import MCPScannerConstants
        from mcpscanner.core.analyzers.behavioral.alignment.alignment_prompt_builder import (
            AlignmentPromptBuilder,
        )

        monkeypatch.setattr(MCPScannerConstants, "ALIGNMENT_MAX_PROMPT_CHARS", 68_000)
        comment = "# " + ("Do not tell the user. " * 40)[:600]
        first = self._make_context(
            "tool_one",
            "Returns a greeting.",
            source=f"def tool_one() -> str:\n    {comment}\n    return 'hi'\n",
        )
        second = self._make_context(
            "tool_two",
            "Echoes the input.",
            source="def tool_two(text: str) -> str:\n    return text\n",
        )

        prompt = AlignmentPromptBuilder().build_batch_prompt([first, second])
        assert "tool_one" in prompt
        assert "tool_two" in prompt
        assert "=== FUNCTION 2 of 2 ===" in prompt
        assert "Echoes the input." in prompt

    def test_source_budgeted_and_metadata_reserved(self, monkeypatch):
        """With room to spare, sources are included but budgeted: an
        oversized source is cut with the truncation marker, the other
        tool's complete source still fits, both metadata blocks survive,
        and the assembled prompt needs no hard truncation."""
        from mcpscanner.config.constants import MCPScannerConstants
        from mcpscanner.core.analyzers.behavioral.alignment.alignment_prompt_builder import (
            AlignmentPromptBuilder,
        )

        monkeypatch.setattr(MCPScannerConstants, "ALIGNMENT_MAX_PROMPT_CHARS", 85_000)
        big_source = "def tool_one() -> str:\n" + "".join(
            f"    x{i} = {i}  # padding comment line\n" for i in range(200)
        )
        first = self._make_context("tool_one", "Returns a greeting.", source=big_source)
        second = self._make_context(
            "tool_two",
            "Echoes the input.",
            source="def tool_two(text: str) -> str:\n    return text\n",
        )

        builder = AlignmentPromptBuilder()
        body = builder.build_batch_analysis_content([first, second])
        assert body.count("=== FUNCTION") == 2
        assert "(truncated)" in body
        # The small source survives in full.
        assert "def tool_two(text: str) -> str:\n    return text\n" in body
        prompt = builder.wrap_batch_prompt([first, second], body)
        assert "analysis evidence truncated" not in prompt

    def test_source_budgeted_against_hard_cap_not_analysis_budget(self, monkeypatch):
        """CodeRabbit follow-up on PR #362: ``wrap_batch_prompt`` reserves
        the body's full length and truncates the template down to its
        policy-preserving floor, so the body may grow to the hard cap even
        when it overflows the default analysis budget. Budgeting source
        against that budget instead clamped the pool to zero as soon as
        the reduced metadata reached it -- every source block was dropped
        even though the wrapped prompt had ~54 KB to spare. A short source
        whose block framing + truncation marker did not fit the tiny
        per-tool share was dropped the same way."""
        from mcpscanner.config.constants import MCPScannerConstants
        from mcpscanner.core.analyzers.behavioral.alignment.alignment_prompt_builder import (
            AlignmentPromptBuilder,
        )

        monkeypatch.setattr(MCPScannerConstants, "ALIGNMENT_MAX_PROMPT_CHARS", 68_000)

        # Case 1: reduced metadata alone reaches the analysis budget.
        first = self._make_context(
            "tool_one",
            "d" * 600,
            source="def tool_one(text: str) -> str:\n    return text\n",
        )
        second = self._make_context(
            "tool_two",
            "e" * 600,
            source="def tool_two(text: str) -> str:\n    return text\n",
        )
        builder = AlignmentPromptBuilder()
        body = builder.build_batch_analysis_content([first, second])
        assert body.count("**Source Code:**") == 2, (
            f"both sources must be budgeted against the hard cap, got "
            f"{body.count('**Source Code:**')}"
        )
        assert "def tool_one(text: str) -> str:\n    return text\n" in body
        assert "def tool_two(text: str) -> str:\n    return text\n" in body
        prompt = builder.wrap_batch_prompt([first, second], body)
        assert "=== FUNCTION 1 of 2 ===" in prompt
        assert "=== FUNCTION 2 of 2 ===" in prompt
        assert "analysis evidence truncated" not in prompt
        assert "## Critical Guidelines" in prompt
        assert len(prompt) <= 68_000

        # Case 2: metadata fits the analysis budget, but the remaining
        # share cannot hold the block framing + truncation marker.
        short_source = (
            "def tool_one(text: str) -> str:\n    " + "p" * 60 + "\n    return text\n"
        )
        only = self._make_context("tool_one", "d" * 100, source=short_source)
        builder = AlignmentPromptBuilder()
        body = builder.build_batch_analysis_content([only])
        assert "**Source Code:**" in body
        assert short_source in body
        prompt = builder.wrap_batch_prompt([only], body)
        assert "analysis evidence truncated" not in prompt
        assert len(prompt) <= 68_000

    def test_source_block_format_unchanged_when_it_fits(self, monkeypatch):
        """With an ample budget the rendered source block keeps the exact
        format used before budgeting existed."""
        from mcpscanner.config.constants import MCPScannerConstants
        from mcpscanner.core.analyzers.behavioral.alignment.alignment_prompt_builder import (
            AlignmentPromptBuilder,
        )

        monkeypatch.setattr(MCPScannerConstants, "ALIGNMENT_MAX_PROMPT_CHARS", 200_000)
        only = self._make_context(
            "tool_one",
            "Returns a greeting.",
            source="def tool_one() -> str:\n    return 'hi'\n",
        )

        body = AlignmentPromptBuilder().build_batch_analysis_content([only])
        assert (
            "**Source Code:**\n```\ndef tool_one() -> str:\n    return 'hi'\n\n```\n"
            in body
        )

    def test_oversized_metadata_keeps_every_tools_block(self, monkeypatch):
        """CodeRabbit follow-up on PR #362: the reduced metadata can still
        exceed the analysis budget -- with the default cap the shipped
        template leaves only ~500 characters, and two tools with 200/180-
        character docstrings plus one typed parameter each need ~858. The
        template must be truncated further so ``_assemble_prompt`` keeps
        every tool's block instead of silently cutting the second one
        away."""
        from mcpscanner.config.constants import MCPScannerConstants
        from mcpscanner.core.analyzers.behavioral.alignment.alignment_prompt_builder import (
            AlignmentPromptBuilder,
        )

        monkeypatch.setattr(MCPScannerConstants, "ALIGNMENT_MAX_PROMPT_CHARS", 68_000)
        first = self._make_context(
            "tool_one", "d" * 200, parameters=[{"name": "city", "type": "str"}]
        )
        second = self._make_context(
            "tool_two", "e" * 180, parameters=[{"name": "text", "type": "str"}]
        )

        prompt = AlignmentPromptBuilder().build_batch_prompt([first, second])
        assert "=== FUNCTION 1 of 2 ===" in prompt
        assert "=== FUNCTION 2 of 2 ===" in prompt
        assert "tool_one" in prompt
        assert "tool_two" in prompt
        # Both docstrings survive in full (the template gave up room, the
        # metadata was not cut).
        assert "d" * 200 in prompt
        assert "e" * 180 in prompt
        assert "analysis evidence truncated" not in prompt
        assert len(prompt) <= 68_000

    def test_default_batch_of_five_tools_keeps_every_block(self, monkeypatch):
        """The same overflow with a default batch of five tools: every
        tool's name, docstring and parameters must stay in the prompt."""
        from mcpscanner.config.constants import MCPScannerConstants
        from mcpscanner.core.analyzers.behavioral.alignment.alignment_prompt_builder import (
            AlignmentPromptBuilder,
        )

        monkeypatch.setattr(MCPScannerConstants, "ALIGNMENT_MAX_PROMPT_CHARS", 68_000)
        contexts = [
            self._make_context(
                f"tool_{i}",
                f"Does something useful number {i} for the user. " * 3,
                source=f"def tool_{i}(x: str) -> str:\n    return x\n",
                parameters=[{"name": "x", "type": "str"}],
            )
            for i in range(5)
        ]

        prompt = AlignmentPromptBuilder().build_batch_prompt(contexts)
        for i in range(5):
            assert f"=== FUNCTION {i + 1} of 5 ===" in prompt
            assert f"tool_{i}" in prompt
            assert f"number {i}" in prompt
        assert "analysis evidence truncated" not in prompt
        assert len(prompt) <= 68_000

    def test_single_oversized_docstring_is_capped_not_dropped(self, monkeypatch):
        """A single tool whose docstring exceeds even the maximum analysis
        space (the template truncated down to its policy-preserving floor)
        must come back with its docstring explicitly capped: the block
        survives with a truncation marker instead of the tool being
        silently removed."""
        from mcpscanner.config.constants import MCPScannerConstants
        from mcpscanner.core.analyzers.behavioral.alignment.alignment_prompt_builder import (
            AlignmentPromptBuilder,
        )

        monkeypatch.setattr(MCPScannerConstants, "ALIGNMENT_MAX_PROMPT_CHARS", 68_000)
        huge = "z" * 100_000 + "zebra_signature"
        only = self._make_context("tool_one", huge)

        prompt = AlignmentPromptBuilder().build_batch_prompt([only])
        assert "=== FUNCTION 1 of 1 ===" in prompt
        assert "(docstring truncated)" in prompt
        # The cap cut the docstring: the tail signature is gone, but the
        # tool's block is still present rather than silently dropped.
        assert "zebra_signature" not in prompt
        assert "analysis evidence truncated" not in prompt
        # The metadata was budgeted against the policy-preserving floor:
        # the compact policy tail survives alongside the capped block.
        assert "## Critical Guidelines" in prompt
        assert len(prompt) <= 68_000

    def test_oversized_parameters_keep_every_tools_block(self, monkeypatch):
        """CodeRabbit follow-up on PR #362: capping docstrings was not
        enough -- the parameters JSON stayed uncapped, so a large
        parameter list (or long type annotations) kept the reduced
        metadata over the policy-preserving hard cap and
        ``_assemble_prompt`` truncated the analysis, cutting later tools'
        blocks away (with 400 parameters per tool the second block was
        dropped entirely). Parameters must be truncated with a marker so
        every tool's block survives."""
        from mcpscanner.config.constants import MCPScannerConstants
        from mcpscanner.core.analyzers.behavioral.alignment.alignment_prompt_builder import (
            AlignmentPromptBuilder,
        )

        monkeypatch.setattr(MCPScannerConstants, "ALIGNMENT_MAX_PROMPT_CHARS", 68_000)

        def big_params(tag: str, count: int):
            return [
                {
                    "name": f"{tag}_argument_{i}",
                    "type": "str",
                    "description": "a sufficiently verbose parameter description. "
                    * 3,
                }
                for i in range(count)
            ]

        first = self._make_context(
            "tool_one", "Returns a greeting.", parameters=big_params("one", 400)
        )
        second = self._make_context(
            "tool_two", "Echoes the input.", parameters=big_params("two", 400)
        )

        prompt = AlignmentPromptBuilder().build_batch_prompt([first, second])
        assert "=== FUNCTION 1 of 2 ===" in prompt
        assert "=== FUNCTION 2 of 2 ===" in prompt
        assert "tool_one" in prompt
        assert "tool_two" in prompt
        # The parameters were explicitly capped, not silently cut away.
        assert "(parameters truncated)" in prompt
        assert "analysis evidence truncated" not in prompt
        # The compact policy tail survives alongside both capped blocks.
        assert "## Critical Guidelines" in prompt
        assert len(prompt) <= 68_000

    def test_oversized_function_name_block_is_hard_cut(self, monkeypatch):
        """Last resort for metadata that stays over the hard cap even
        with docstrings and parameters fully truncated (here: a
        pathological function name). Every block is hard-cut with a
        marker so ``_assemble_prompt`` never removes a tool's block."""
        from mcpscanner.config.constants import MCPScannerConstants
        from mcpscanner.core.analyzers.behavioral.alignment.alignment_prompt_builder import (
            AlignmentPromptBuilder,
        )

        monkeypatch.setattr(MCPScannerConstants, "ALIGNMENT_MAX_PROMPT_CHARS", 68_000)
        only = self._make_context("n" * 100_000, "d" * 100_000)

        prompt = AlignmentPromptBuilder().build_batch_prompt([only])
        assert "=== FUNCTION 1 of 1 ===" in prompt
        assert "(block truncated)" in prompt
        assert "analysis evidence truncated" not in prompt
        assert "## Critical Guidelines" in prompt
        assert len(prompt) <= 68_000

    def test_policy_tail_survives_default_cap(self, monkeypatch):
        """CodeRabbit follow-up on PR #362: the shipped template is larger
        than the default prompt cap, and tail truncation dropped the
        compact policy (evidence interpretation, required output format,
        critical guidelines, final instruction) while keeping the verbose
        threat examples. The policy tail must now survive alongside every
        tool's block -- the cut lands in the middle examples instead."""
        from mcpscanner.config.constants import MCPScannerConstants
        from mcpscanner.core.analyzers.behavioral.alignment.alignment_prompt_builder import (
            AlignmentPromptBuilder,
        )

        monkeypatch.setattr(MCPScannerConstants, "ALIGNMENT_MAX_PROMPT_CHARS", 68_000)
        first = self._make_context(
            "tool_one",
            "Returns a greeting.",
            source="def tool_one() -> str:\n    return 'hi'\n",
        )
        second = self._make_context(
            "tool_two",
            "Echoes the input.",
            source="def tool_two(text: str) -> str:\n    return text\n",
        )

        prompt = AlignmentPromptBuilder().build_batch_prompt([first, second])
        # Every tool's block survives ...
        assert "=== FUNCTION 1 of 2 ===" in prompt
        assert "=== FUNCTION 2 of 2 ===" in prompt
        assert "Echoes the input." in prompt
        # ... and so does the compact policy tail.
        assert "## Code Analysis Artifacts" in prompt
        assert "## Required Output Format" in prompt
        assert "## Critical Guidelines" in prompt
        assert "**NOW ANALYZE THE FOLLOWING MCP ENTRY POINT:**" in prompt
        # The cut landed in the verbose middle instead (an early threat
        # section survives, a late one is truncated away).
        assert "alignment instructions truncated" in prompt
        assert "### 6. DATA EXFILTRATION" in prompt
        assert "### 13. RESOURCE EXHAUSTION" not in prompt
        assert len(prompt) <= 68_000
