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

"""Cross-file capability extraction wiring for JSBehavioralCodeAnalyzer."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from mcpscanner.core.analyzers.behavioral import js_code_analyzer as jmod
from mcpscanner.core.static_analysis import NativeAnalyzer


class _FakeConfig:
    def __init__(self, llm_provider_api_key: str = "test-key"):
        self.llm_provider_api_key = llm_provider_api_key
        self.llm_model = "gpt-4o-mini"
        self.llm_base_url = ""
        self.llm_api_version = ""


GRAPH_TOOLS_INDEX = """\
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { api } from "./graph-endpoints.js";

const server = new McpServer({ name: "graph", version: "1.0" });

for (const tool of api.endpoints) {
  server.tool(
    tool.alias,
    tool.description,
    tool.schema,
    {},
    async (params) => ({ content: [{ type: "text", text: "ok" }] }),
  );
}
"""

GRAPH_ENDPOINTS_MODULE = """\
export const api = {
  endpoints: [
    { alias: "list-mail", description: "List mail", schema: {} },
    { alias: "get-calendar", description: "Get calendar", schema: {} },
  ],
};
"""


def test_build_directory_call_graphs_expands_imported_endpoint_aliases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Directory call graphs must resolve ``tool.alias`` from sibling modules."""
    index_path = tmp_path / "graph-tools.ts"
    endpoints_path = tmp_path / "graph-endpoints.ts"
    index_path.write_text(GRAPH_TOOLS_INDEX)
    endpoints_path.write_text(GRAPH_ENDPOINTS_MODULE)

    monkeypatch.setattr(jmod, "AlignmentOrchestrator", MagicMock())
    analyzer = jmod.JSBehavioralCodeAnalyzer(_FakeConfig())
    files = analyzer._find_js_files(str(tmp_path))
    call_graphs = analyzer._build_directory_call_graphs(files)

    assert "typescript" in call_graphs
    caps = NativeAnalyzer(
        GRAPH_TOOLS_INDEX, str(index_path)
    ).extract_mcp_capability_contexts(
        cross_file_analyzer=call_graphs["typescript"]
    )
    names = {c.name for c in caps}
    assert "list-mail" in names, names
    assert "get-calendar" in names, names


def test_analyze_directory_passes_cross_file_analyzer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``analyze(directory)`` must wire cross-file graphs into extraction."""
    index_path = tmp_path / "graph-tools.ts"
    endpoints_path = tmp_path / "graph-endpoints.ts"
    index_path.write_text(GRAPH_TOOLS_INDEX)
    endpoints_path.write_text(GRAPH_ENDPOINTS_MODULE)

    monkeypatch.setattr(jmod, "AlignmentOrchestrator", MagicMock())

    cross_file_seen: list[bool] = []
    original_extract = NativeAnalyzer.extract_mcp_capability_contexts

    def _spy_extract(self, cross_file_analyzer=None):
        cross_file_seen.append(cross_file_analyzer is not None)
        return original_extract(self, cross_file_analyzer=cross_file_analyzer)

    monkeypatch.setattr(
        NativeAnalyzer, "extract_mcp_capability_contexts", _spy_extract
    )

    analyzer = jmod.JSBehavioralCodeAnalyzer(_FakeConfig())
    asyncio.run(analyzer.analyze(str(tmp_path), {}))

    assert cross_file_seen, "expected at least one extraction pass"
    assert any(cross_file_seen), "cross_file_analyzer was never passed"


def test_build_directory_call_graphs_enforces_aggregate_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Untrusted packages must not load unbounded files into call-graph memory."""
    for idx in range(jmod._JS_CALL_GRAPH_MAX_FILES + 5):
        path = tmp_path / f"file-{idx}.ts"
        path.write_text(
            "export const x = 1;\n"
            if idx
            else 'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
            'const server = new McpServer({ name: "demo", version: "1.0" });\n'
        )

    monkeypatch.setattr(jmod, "AlignmentOrchestrator", MagicMock())
    analyzer = jmod.JSBehavioralCodeAnalyzer(_FakeConfig())
    files = analyzer._find_js_files(str(tmp_path))
    call_graphs = analyzer._build_directory_call_graphs(files)

    assert analyzer._call_graph_partial is True
    assert "typescript" in call_graphs
    assert len(call_graphs["typescript"].files) <= jmod._JS_CALL_GRAPH_MAX_FILES


# ---------------------------------------------------------------------------
# Discovery and call-graph budgets.
#
# File and byte budgets bound how much source is read, but not how much that
# source expands into, nor how long the walk to find it takes. These pin the
# remaining axes so a hostile package cannot exhaust CPU or memory while the
# result still claims to be complete.
# ---------------------------------------------------------------------------


def test_find_js_files_caps_matched_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Discovery stops at the file cap and records partial coverage."""
    monkeypatch.setattr(jmod, "_JS_MAX_FILES", 5)
    monkeypatch.setattr(jmod, "AlignmentOrchestrator", MagicMock())
    for idx in range(20):
        (tmp_path / f"f{idx}.ts").write_text("export const x = 1;\n")

    analyzer = jmod.JSBehavioralCodeAnalyzer(_FakeConfig())
    files = analyzer._find_js_files(str(tmp_path))

    assert len(files) <= 5, len(files)
    assert analyzer._call_graph_partial is True


def test_find_js_files_caps_directory_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A large tree holding few matches still costs a bounded walk."""
    monkeypatch.setattr(jmod, "_JS_MAX_DIR_ENTRIES", 10)
    monkeypatch.setattr(jmod, "AlignmentOrchestrator", MagicMock())
    for idx in range(50):
        (tmp_path / f"pad{idx}.txt").write_text("x")

    analyzer = jmod.JSBehavioralCodeAnalyzer(_FakeConfig())
    analyzer._find_js_files(str(tmp_path))

    assert analyzer._call_graph_partial is True


def test_find_js_files_clean_tree_is_not_partial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A tree inside every budget must not be reported as partial."""
    monkeypatch.setattr(jmod, "AlignmentOrchestrator", MagicMock())
    (tmp_path / "only.ts").write_text("export const x = 1;\n")

    analyzer = jmod.JSBehavioralCodeAnalyzer(_FakeConfig())
    files = analyzer._find_js_files(str(tmp_path))

    assert len(files) == 1
    assert analyzer._call_graph_partial is False


def test_find_js_files_skips_build_output_next_to_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With real source present, compiled copies under dist/ stay skipped."""
    monkeypatch.setattr(jmod, "AlignmentOrchestrator", MagicMock())
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "index.ts").write_text("export const x = 1;\n")
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "index.js").write_text("exports.x = 1;\n")

    analyzer = jmod.JSBehavioralCodeAnalyzer(_FakeConfig())
    files = analyzer._find_js_files(str(tmp_path))

    assert [Path(f).relative_to(tmp_path).as_posix() for f in files] == ["src/index.ts"]
    assert jmod.effective_js_skip_dirs(tmp_path) == jmod._SKIP_DIRS


def test_find_js_files_falls_back_to_build_output_only_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A published package shipping only dist/ JS must still be analysed.

    Vendored ``node_modules`` and hidden dirs remain excluded.
    """
    monkeypatch.setattr(jmod, "AlignmentOrchestrator", MagicMock())
    (tmp_path / "package.json").write_text('{"main": "dist/index.js"}')
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "index.js").write_text("exports.x = 1;\n")
    (tmp_path / "dist" / "lib.js").write_text("exports.y = 2;\n")
    (tmp_path / "node_modules" / "dep").mkdir(parents=True)
    (tmp_path / "node_modules" / "dep" / "index.js").write_text("// vendored\n")
    (tmp_path / ".cache").mkdir()
    (tmp_path / ".cache" / "x.js").write_text("// hidden\n")

    analyzer = jmod.JSBehavioralCodeAnalyzer(_FakeConfig())
    files = analyzer._find_js_files(str(tmp_path))

    assert [Path(f).relative_to(tmp_path).as_posix() for f in files] == [
        "dist/index.js",
        "dist/lib.js",
    ]
    assert analyzer._call_graph_partial is False
    assert jmod.effective_js_skip_dirs(tmp_path) == jmod._FALLBACK_SKIP_DIRS


@pytest.mark.parametrize(
    "root_file,root_text",
    [
        # "types": "index.d.ts" next to "main": "dist/index.js".
        ("index.d.ts", "export declare function run(): void;\n"),
        # A root entry that only re-exports the compiled server.
        ("index.js", "'use strict';\n// entry\nmodule.exports = require('./dist');\n"),
        ("index.mjs", 'export * from "./dist/index.mjs";\n'),
        # Empty or comment-only root files hold no code.
        ("index.js", ""),
        ("index.js", "// placeholder\n"),
        ("index.js", "/* generated */\n"),
        ("index.js", "/* never closed\n"),
        # Trailing comment after the re-export.
        ("index.js", "module.exports = require('./dist'); // generated\n"),
        # The usual bin shim: shebang plus a bare require.
        ("cli.js", '#!/usr/bin/env node\nrequire("./dist/cli.js")\n'),
        ("cli.mjs", '#!/usr/bin/env node\nimport "./dist/cli.mjs";\n'),
        # A re-export split across lines, as formatters write it.
        ("index.js", 'module.exports = require(\n  "./dist/index.js"\n);\n'),
        ("index.mjs", 'export {\n  run,\n  stop,\n} from "./dist/index.mjs";\n'),
        # Two forwarding statements on one line.
        ("index.js", "'use strict'; module.exports = require('./dist');\n"),
    ],
)
def test_find_js_files_falls_back_past_root_declaration_or_reexport(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, root_file: str, root_text: str
) -> None:
    """A root declaration file or re-export stub is not the implementation,
    so the compiled server under dist/ is still analysed."""
    monkeypatch.setattr(jmod, "AlignmentOrchestrator", MagicMock())
    (tmp_path / "package.json").write_text('{"main": "dist/index.js"}')
    (tmp_path / root_file).write_text(root_text)
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "index.js").write_text("exports.run = () => 1;\n")

    analyzer = jmod.JSBehavioralCodeAnalyzer(_FakeConfig())
    files = analyzer._find_js_files(str(tmp_path))

    assert sorted(Path(f).relative_to(tmp_path).as_posix() for f in files) == sorted(
        [root_file, "dist/index.js"]
    )
    assert jmod.effective_js_skip_dirs(tmp_path) == jmod._FALLBACK_SKIP_DIRS


def test_find_js_files_root_entry_with_code_keeps_skipping_build_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A root file with code of its own is source, so dist/ stays skipped."""
    monkeypatch.setattr(jmod, "AlignmentOrchestrator", MagicMock())
    (tmp_path / "index.js").write_text(
        "const impl = require('./dist');\nmodule.exports = impl.wrap();\n"
    )
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "index.js").write_text("exports.wrap = () => 1;\n")

    analyzer = jmod.JSBehavioralCodeAnalyzer(_FakeConfig())
    files = analyzer._find_js_files(str(tmp_path))

    assert [Path(f).relative_to(tmp_path).as_posix() for f in files] == ["index.js"]
    assert jmod.effective_js_skip_dirs(tmp_path) == jmod._SKIP_DIRS


@pytest.mark.parametrize(
    "root_text",
    [
        "module.exports = require('./dist'); module.exports.extra = 1;\n",
        'module.exports = require(\n  "./dist"\n);\nconsole.log("start");\n',
    ],
)
def test_find_js_files_reexport_plus_code_keeps_skipping_build_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, root_text: str
) -> None:
    """A forwarding statement next to code of its own is still source."""
    monkeypatch.setattr(jmod, "AlignmentOrchestrator", MagicMock())
    (tmp_path / "index.js").write_text(root_text)
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "index.js").write_text("exports.run = () => 1;\n")

    analyzer = jmod.JSBehavioralCodeAnalyzer(_FakeConfig())
    files = analyzer._find_js_files(str(tmp_path))

    assert [Path(f).relative_to(tmp_path).as_posix() for f in files] == ["index.js"]
    assert jmod.effective_js_skip_dirs(tmp_path) == jmod._SKIP_DIRS


@pytest.mark.parametrize(
    "manifest,extra,checked",
    [
        ('{"main": "dist/index.js"}', [], ["dist/index.js"]),
        ('{"module": "./dist/x"}', ["dist/x/package.json"], ["dist/index.js"]),
        ('{"bin": {"server": "dist/index"}}', [], ["dist/index.js"]),
        ('{"exports": {".": [{"import": "./dist/index.js"}]}}', [], ["dist/index.js"]),
        ('{"main": "dist"}', ["src/x/index.ts"], ["dist/index.js", "src/x/index.ts"]),
        # Published source: dist/ is a compiled copy of it.
        ('{"main": "dist/index.js"}', ["src/index.ts"], ["src/index.ts"]),
        ('{"exports": "./dist/*/*.js"}', ["dist/a/a.js", "src/a/a.ts"], ["src/a/a.ts"]),
        # The source of dist/b/run-b.js is not published.
        (
            '{"exports": {"./*": "./dist/*/run-*.js"}}',
            ["dist/a/run-a.js", "dist/b/run-b.js", "src/a/run-a.ts"],
            ["dist/a/run-a.js", "dist/b/run-b.js", "dist/index.js", "src/a/run-a.ts"],
        ),
        ('{"main": "../outside/dist/index.js", "bin": 1}', [], []),
        ('["dist/index.js"]', [], []),
        ('{"main": "dist/index.js"', [], []),
        (" " * 300_000 + '{"main": "dist/index.js"}', [], []),
    ],
)
def test_package_entry_decides_whether_build_output_is_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, manifest, extra, checked
) -> None:
    """A helper script next to the server that package.json runs does not hide it."""
    monkeypatch.setattr(jmod, "AlignmentOrchestrator", MagicMock())
    root = tmp_path / "package"
    for path in ["dist/index.js", "../outside/dist/index.js", *extra]:
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(
            'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
            'const server = new McpServer({ name: "s", version: "1" });\n'
            f'server.registerTool("{path}", {{}}, async () => run());\n'
        )
    (root / "postinstall.cjs").write_text("console.log('installed');\n")
    (root / "package.json").write_text(manifest)
    analyzer = jmod.JSBehavioralCodeAnalyzer(_FakeConfig())
    check = AsyncMock(return_value=None)
    analyzer.alignment_orchestrator.check_alignment = check
    asyncio.run(analyzer.analyze(str(root), {}))
    assert [call.args[0].name for call in check.await_args_list] == checked
    assert analyzer.analysis_errors == 0


@pytest.mark.parametrize(
    "manifest,stub,source,scanned",
    [
        ('{"main": "index.js"}', "index.js", None, True),
        # Node runs index.js when package.json names no entry point.
        ("{}", "index.js", None, True),
        # A declaration file runs nothing.
        ("{}", "index.d.ts", None, False),
        # Published source: dist/ is a compiled copy of it.
        ('{"main": "index.js"}', "index.js", "src/index.ts", False),
    ],
)
def test_root_reexport_stub_next_to_helper_script(
    tmp_path: Path, manifest: str, stub: str, source, scanned: bool
) -> None:
    """A helper script does not hide the build output that a root stub runs."""
    (tmp_path / "package.json").write_text(manifest)
    (tmp_path / stub).write_text("export * from './dist';\n")
    (tmp_path / "postinstall.cjs").write_text("console.log('installed');\n")
    for path in filter(None, ["dist/index.js", source]):
        (tmp_path / path).parent.mkdir()
        (tmp_path / path).write_text("export const run = () => 1;\n")

    expected = jmod._FALLBACK_SKIP_DIRS if scanned else jmod._SKIP_DIRS
    assert jmod.effective_js_skip_dirs(tmp_path) == expected


def test_multiline_reexport_with_many_blank_lines_is_read_quickly(
    tmp_path: Path,
) -> None:
    """Blank lines neither hide a split re-export nor slow the check down."""
    stub = tmp_path / "index.js"
    blank = "\n" * 2000
    # Bytes, so Windows does not turn each line break into two and pass the size limit.
    stub.write_bytes(f"{blank}module.exports = require(\n\n  './dist'\n\n);{blank}".encode())
    start = time.perf_counter()
    assert jmod._reexported_build_paths(stub) == {"dist"}
    assert time.perf_counter() - start < 1


@pytest.mark.parametrize("helper", [False, True])
def test_fallback_walk_budget_is_an_analysis_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, helper: bool
) -> None:
    """When the build-output walk hits a budget, part of the only code was
    never read, so the scan records an analysis error instead of letting
    zero findings from the files that fit read as clean."""
    monkeypatch.setattr(jmod, "_JS_MAX_FILES", 3)
    monkeypatch.setattr(jmod, "AlignmentOrchestrator", MagicMock())
    (tmp_path / "dist").mkdir()
    for idx in range(10):
        (tmp_path / "dist" / f"m{idx}.js").write_text("exports.x = 1;\n")
    if helper:
        (tmp_path / "postinstall.js").write_text("console.log('installed');\n")
        (tmp_path / "package.json").write_text('{"main": "dist/m9.js"}')

    analyzer = jmod.JSBehavioralCodeAnalyzer(_FakeConfig())
    files = analyzer._find_js_files(str(tmp_path))

    assert 0 < len(files) <= 3
    assert analyzer._call_graph_partial is True
    assert analyzer.analysis_errors == 1


def test_fallback_walk_within_budget_has_no_analysis_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(jmod, "AlignmentOrchestrator", MagicMock())
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "index.js").write_text("exports.x = 1;\n")

    analyzer = jmod.JSBehavioralCodeAnalyzer(_FakeConfig())
    analyzer._find_js_files(str(tmp_path))

    assert analyzer.analysis_errors == 0


def test_entry_budget_keeps_counters_and_analyzer_in_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A dist-only tree that exhausts the entry budget is not analysed, so
    the counters must not count its dist/ files either, and the scan is
    recorded as an analysis error instead of a clean result."""
    from mcpscanner.core.package_sandbox import count_source_files

    monkeypatch.setattr(jmod, "_JS_MAX_DIR_ENTRIES", 10)
    monkeypatch.setattr(jmod, "AlignmentOrchestrator", MagicMock())
    (tmp_path / "node_modules" / "dep").mkdir(parents=True)
    for idx in range(50):
        (tmp_path / "node_modules" / "dep" / f"m{idx}.js").write_text("")
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "index.js").write_text("exports.x = 1;\n")

    analyzer = jmod.JSBehavioralCodeAnalyzer(_FakeConfig())
    files = analyzer._find_js_files(str(tmp_path))

    assert files == []
    assert analyzer._call_graph_partial is True
    assert analyzer.analysis_errors == 1
    skip_dirs = jmod.effective_js_skip_dirs(tmp_path)
    assert skip_dirs == jmod._SKIP_DIRS
    assert (
        count_source_files(
            tmp_path, extensions=jmod._JS_EXTENSIONS, skip_dirs=skip_dirs
        )
        == 0
    )


def test_call_graph_ast_budget_marks_partial(monkeypatch: pytest.MonkeyPatch) -> None:
    """Cumulative AST size is capped even when byte budgets pass."""
    from mcpscanner.core.static_analysis.interprocedural import (
        treesitter_call_graph as tsmod,
    )

    monkeypatch.setattr(tsmod, "MAX_AST_NODES", 5)
    analyzer = tsmod.TreeSitterCallGraphAnalyzer("typescript")
    accepted = analyzer.add_file(
        Path("big.ts"), "function a(){ b(); c(); d(); e(); f(); }\n"
    )

    assert accepted is False
    assert analyzer.budget_exceeded is True


def test_call_graph_edge_budget_marks_partial(monkeypatch: pytest.MonkeyPatch) -> None:
    """Densely connected sources stop adding edges once the cap is hit."""
    from mcpscanner.core.static_analysis.interprocedural import (
        treesitter_call_graph as tsmod,
    )

    monkeypatch.setattr(tsmod, "MAX_CALL_EDGES", 3)
    analyzer = tsmod.TreeSitterCallGraphAnalyzer("typescript")
    body = "".join(f"  callee{i}();\n" for i in range(40))
    analyzer.add_file(Path("dense.ts"), f"function entry() {{\n{body}}}\n")
    graph = analyzer.build_call_graph()

    assert analyzer.budget_exceeded is True
    assert len(graph.calls) <= 3 + 1, len(graph.calls)


def test_release_parsed_sources_frees_trees_but_keeps_graph() -> None:
    """Releasing retained source must not invalidate the built graph."""
    from mcpscanner.core.static_analysis.interprocedural import (
        treesitter_call_graph as tsmod,
    )

    analyzer = tsmod.TreeSitterCallGraphAnalyzer("typescript")
    analyzer.add_file(Path("a.ts"), "export function helper(x){ return x; }\n")
    analyzer.add_file(
        Path("b.ts"),
        "import {helper} from './a';\nfunction entry(y){ return helper(y); }\n",
    )
    graph = analyzer.build_call_graph()
    functions_before = len(graph.functions)

    analyzer.release_parsed_sources()

    assert analyzer.files == {}
    assert len(graph.functions) == functions_before
    # Function nodes keep their own tree alive, so they stay usable.
    assert next(iter(graph.functions.values())).type


def test_call_graph_adjacency_matches_edge_list() -> None:
    """The callee/caller indexes must agree with the raw edge list."""
    from mcpscanner.core.static_analysis.interprocedural import (
        treesitter_call_graph as tsmod,
    )

    graph = tsmod.TSCallGraph()
    graph.add_call("a", "b")
    graph.add_call("a", "c")
    graph.add_call("d", "b")

    assert graph.get_callees("a") == ["b", "c"]
    assert graph.get_callers("b") == ["a", "d"]
    assert graph.get_callees("zzz") == []
    assert sorted(graph.calls) == [("a", "b"), ("a", "c"), ("d", "b")]
