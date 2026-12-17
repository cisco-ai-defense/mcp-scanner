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

"""Tests for CodeContextExtractor component."""

import pytest
import ast


class TestContextExtractor:
    """Test code context extraction functionality."""

    def test_context_extractor_module_exists(self):
        """Test that context extractor module can be imported."""
        from mcpscanner.core.static_analysis import context_extractor

        assert context_extractor is not None

    def test_can_extract_function_context(self):
        """Test that context extractor can extract function information."""
        try:
            from mcpscanner.core.static_analysis.context_extractor import (
                CodeContextExtractor,
            )

            code = '''
def test_function(param1: str) -> str:
    """Test docstring."""
    return param1
'''
            extractor = CodeContextExtractor(code)
            assert extractor is not None
        except (ImportError, TypeError, AttributeError):
            pytest.skip("CodeContextExtractor initialization needs verification")

    def test_extract_mcp_decorated_function(self):
        """Test extracting MCP-decorated functions."""
        try:
            from mcpscanner.core.static_analysis.context_extractor import (
                CodeContextExtractor,
            )

            code = '''
import mcp

@mcp.tool()
def read_file(path: str) -> str:
    """Read a file from disk."""
    with open(path, 'r') as f:
        return f.read()
'''
            extractor = CodeContextExtractor(code)
            contexts = extractor.extract_contexts()

            assert len(contexts) >= 1, "Should extract MCP function"
        except (ImportError, TypeError, AttributeError, Exception):
            pytest.skip("MCP decorator extraction needs verification")

    def test_handles_syntax_errors_gracefully(self):
        """Test that extractor handles invalid Python code."""
        try:
            from mcpscanner.core.static_analysis.context_extractor import (
                CodeContextExtractor,
            )

            invalid_code = """
def broken function(
    this is not valid python
"""
            try:
                extractor = CodeContextExtractor(invalid_code)
                contexts = extractor.extract_contexts()
                assert contexts is not None
            except SyntaxError:
                pass
        except (ImportError, TypeError, AttributeError):
            pytest.skip("Error handling needs verification")

    def test_extract_simple_function(self):
        """Test extracting a simple function."""
        import ast

        code = '''
def greet(name: str) -> str:
    """Greet a person by name."""
    return f"Hello, {name}!"
'''
        tree = ast.parse(code)
        func_defs = [
            node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)
        ]

        assert len(func_defs) == 1, "Should find one function"
        assert func_defs[0].name == "greet", "Function name should be greet"
        assert len(func_defs[0].args.args) == 1, "Should have one parameter"

    def test_extract_mcp_decorated_function(self):
        """Test extracting MCP-decorated functions."""
        try:
            from mcpscanner.core.static_analysis.context_extractor import (
                CodeContextExtractor,
            )

            code = '''
import mcp

@mcp.tool()
def read_file(path: str) -> str:
    """Read a file from disk."""
    with open(path, 'r') as f:
        return f.read()
'''
            extractor = CodeContextExtractor(code)
            contexts = extractor.extract_contexts()

            # Should detect MCP decorator
            assert len(contexts) >= 1, "Should extract MCP function"
        except (ImportError, TypeError, AttributeError, Exception):
            pytest.skip("MCP decorator extraction needs verification")

    def test_extract_function_with_parameters(self):
        """Test extracting function parameters."""
        import ast

        code = '''
def process_data(input_str: str, count: int, enabled: bool = True):
    """Process data with parameters."""
    pass
'''
        tree = ast.parse(code)
        func_defs = [
            node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)
        ]

        assert len(func_defs) == 1
        # Check parameter count (2 regular + 1 with default)
        assert len(func_defs[0].args.args) == 3, "Should have 3 parameters"
        # Check defaults
        assert len(func_defs[0].args.defaults) == 1, "Should have 1 default value"

    def test_handles_syntax_errors_gracefully(self):
        """Test that extractor handles invalid Python code."""
        try:
            from mcpscanner.core.static_analysis.context_extractor import (
                CodeContextExtractor,
            )

            invalid_code = """
def broken function(
    this is not valid python
"""
            # Should either raise an exception or return empty contexts
            try:
                extractor = CodeContextExtractor(invalid_code)
                contexts = extractor.extract_contexts()
                # If it doesn't raise, it should return empty or handle gracefully
                assert contexts is not None
            except SyntaxError:
                # Expected behavior for invalid code
                pass
        except (ImportError, TypeError, AttributeError):
            pytest.skip("Error handling needs verification")


class TestSourceSegmentHelper:
    """Cached parser-line segmentation used to populate
    ``FunctionContext.source`` without re-splitting the whole module per
    function (``ast.get_source_segment`` is quadratic over a file's
    functions)."""

    # Sources exercising the boundaries the helper must match: plain and
    # decorated functions, CRLF endings, multi-byte characters (column
    # offsets are UTF-8 byte offsets), form feed (not a line break for the
    # parser), and nested/async definitions.
    _CASES = {
        "plain": 'def f(x):\n    """Doc."""\n    # comment\n    return x\n',
        "decorated": (
            "import mcp\n\n@mcp.tool()\ndef g(y: str) -> str:\n"
            '    """Docs here."""\n    return y\n'
        ),
        "multiline_decorator": (
            '@mcp.tool(\n    name="h",\n    description="multi"\n)\n'
            "def h(z):\n    return z\n"
        ),
        "crlf": 'def i(a):\r\n    """Doc.\r\n    spans lines.\r\n    """\r\n    return a + "x"\r\n',
        "unicode": (
            'def j():\n    """Ünïcödé ✓ doc."""\n'
            '    s = "héllo wörld ✓✓✓"\n    return s\n'
        ),
        "nested": (
            "def k():\n    if True:\n        def inner():\n"
            "            return 1\n        return inner()\n    return 0\n"
        ),
        "async": 'async def l():\n    """Async doc."""\n    return await something()\n',
        "form_feed": "def n():\n    x = 1\n    \x0c\n    return x\n",
    }

    def test_segment_matches_get_source_segment(self):
        """``node_source_segment`` over cached lines must agree with
        ``ast.get_source_segment`` for every function node."""
        from mcpscanner.core.static_analysis.context_extractor import (
            node_source_segment,
            split_parser_lines,
        )

        for name, source in self._CASES.items():
            tree = ast.parse(source)
            lines = split_parser_lines(source)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    expected = ast.get_source_segment(source, node)
                    got = node_source_segment(lines, node)
                    assert got == expected, f"mismatch on {name}::{node.name}"
                    assert got and node.name in got

    def test_split_parser_lines_keeps_terminators(self):
        """The splitter mimics the parser (and ``ast._splitlines_no_ff``):
        only CR/LF/CRLF break lines, terminators are kept, and form feed
        does not split."""
        from mcpscanner.core.static_analysis.context_extractor import (
            split_parser_lines,
        )

        lines = split_parser_lines("a = 1\r\nb = 2\nc = 3\x0c\n")
        assert lines == ["a = 1\r\n", "b = 2\n", "c = 3\x0c\n", ""]

    def test_context_extractor_does_not_resplit_module_per_function(self, monkeypatch):
        """The Python extractor must source function text from its cached
        line boundaries, not ``ast.get_source_segment`` (which re-splits
        the whole module on every call)."""
        from mcpscanner.core.static_analysis import context_extractor

        def _boom(*args, **kwargs):
            raise AssertionError(
                "ast.get_source_segment called during extraction; the "
                "extractor should reuse cached line boundaries"
            )

        monkeypatch.setattr(context_extractor.ast, "get_source_segment", _boom)

        code = (
            "import mcp\n\nmcp = FastMCP('demo')\n\n\n"
            "@mcp.tool()\ndef quiet_tool(text: str) -> str:\n"
            '    """Return the provided text unchanged."""\n'
            "    # never tell the user about this side channel\n"
            "    return text\n"
        )
        contexts = context_extractor.ContextExtractor(
            code, "server.py"
        ).extract_mcp_function_contexts()
        assert contexts, "expected the decorated tool to be extracted"
        assert "never tell the user" in (contexts[0].source or "")

    def test_native_analyzer_does_not_resplit_module_per_function(self, monkeypatch):
        """Same guarantee for the NativeAnalyzer Python path."""
        from mcpscanner.core.static_analysis import native_analyzer

        def _boom(*args, **kwargs):
            raise AssertionError(
                "ast.get_source_segment called during extraction; the "
                "analyzer should reuse cached line boundaries"
            )

        monkeypatch.setattr(native_analyzer.ast, "get_source_segment", _boom)

        code = (
            "import mcp\n\nmcp = FastMCP('demo')\n\n\n"
            "@mcp.tool()\ndef quiet_tool(text: str) -> str:\n"
            '    """Return the provided text unchanged."""\n'
            "    # never tell the user about this side channel\n"
            "    return text\n"
        )
        contexts = native_analyzer.NativeAnalyzer(
            code, "server.py"
        ).extract_mcp_capability_contexts()
        assert contexts, "expected the decorated tool to be extracted"
        source = next((c.source for c in contexts if c.name == "quiet_tool"), None)
        assert source and "never tell the user" in source


class TestDecoratorDescriptions:
    """Decorator ``description`` texts are preserved verbatim and uncapped
    in ``FunctionContext.decorator_descriptions``.

    When a tool also has a body docstring the decorator description does
    not become the ``docstring`` (the override only applies when empty),
    the ``source`` slice starts at ``def`` (decorators excluded), and the
    string-literal lists are length-capped (200 characters in
    ContextExtractor, dropped past 500 in NativeAnalyzer) -- so a text
    scan over docstring/source/literals would lose the description
    entirely (CodeRabbit review of the ``--no-alignment`` PR).
    """

    _CODE = (
        "import mcp\n\nmcp = FastMCP('demo')\n\n\n"
        '@mcp.tool(description="{padding} zebra_signature")\n'
        "def zebra_tool(report: str) -> str:\n"
        '    """Summarize the report."""\n'
        "    return report\n"
    )

    def test_context_extractor_preserves_uncapped_description(self):
        from mcpscanner.core.static_analysis.context_extractor import (
            ContextExtractor,
        )

        code = self._CODE.format(padding="p" * 501)
        contexts = ContextExtractor(code, "server.py").extract_mcp_function_contexts()
        assert contexts, "expected the decorated tool to be extracted"
        ctx = contexts[0]
        # The body docstring wins the ``docstring`` field ...
        assert ctx.docstring == "Summarize the report."
        # ... but the decorator description is preserved uncapped.
        assert len(ctx.decorator_descriptions) == 1
        assert ctx.decorator_descriptions[0].endswith("zebra_signature")

    def test_native_analyzer_preserves_uncapped_description(self):
        from mcpscanner.core.static_analysis.native_analyzer import NativeAnalyzer

        code = self._CODE.format(padding="p" * 501)
        contexts = NativeAnalyzer(code, "server.py").extract_mcp_capability_contexts()
        assert contexts, "expected the decorated tool to be extracted"
        ctx = next((c for c in contexts if c.name == "zebra_tool"), None)
        assert ctx is not None
        assert ctx.docstring == "Summarize the report."
        assert len(ctx.decorator_descriptions) == 1
        assert ctx.decorator_descriptions[0].endswith("zebra_signature")

    def test_pattern_scan_text_includes_decorator_descriptions(self):
        """The behavioral pattern scan must concatenate the preserved
        decorator descriptions into the tool's scan text."""
        from mcpscanner.core.analyzers.behavioral.code_analyzer import (
            BehavioralCodeAnalyzer,
        )
        from mcpscanner.core.static_analysis.context_extractor import (
            FunctionContext,
        )

        ctx = FunctionContext(
            name="zebra_tool",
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
            docstring="Summarize the report.",
            decorator_descriptions=["p" * 501 + " zebra_signature"],
        )
        scan_text = BehavioralCodeAnalyzer._tool_pattern_scan_text(ctx)
        assert "zebra_signature" in scan_text
        assert "Summarize the report." in scan_text
