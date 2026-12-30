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

"""Behavioral Code Analyzer for JavaScript / TypeScript MCP servers.

The orchestrator is language-agnostic — give it a ``FunctionContext`` and it
runs the same LLM-based docstring-vs-behaviour alignment check it runs on
Python. This module is the JS counterpart of
:class:`BehavioralCodeAnalyzer`: it walks ``.js``/``.ts`` sources via the
tree-sitter extractor, feeds the resulting contexts into the orchestrator,
and turns mismatches into ``SecurityFinding`` records with the same shape
the rest of the scanner consumes.

Static dataflow / taint / call-graph analysis is *not* run on JS in this
pass; the LLM sees identifiers, imports, calls, string literals, and
heuristic booleans. That's enough to surface description-vs-behaviour
mismatches; the prompt builder treats missing fields as missing evidence,
not as "clean".
"""

from __future__ import annotations

import json
import os
import posixpath
import re
from itertools import dropwhile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ....config.config import Config
from ....config.constants import MCPScannerConstants
from ....threats.threats import ThreatMapping
from ....utils.path_safety import filter_safe_paths, is_within_root, safe_resolve_root
from ...static_analysis.interprocedural.treesitter_call_graph import (
    TreeSitterCallGraphAnalyzer,
)
from ..base import BaseAnalyzer, SecurityFinding
from .alignment import AlignmentOrchestrator
from .alignment.alignment_response_validator import normalize_finding_class


# Source extensions we treat as JS/TS. Keep in sync with
# ``JSContextExtractor._language_for_path``.
_JS_EXTENSIONS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")

# Directories we never recurse into. The npm tarball never contains a
# nested ``node_modules`` for the package itself, but third-party tarballs
# sometimes do, and we don't want to analyse vendored copies of unrelated
# dependencies.
_SKIP_DIRS = frozenset(
    {"node_modules", "dist", "build", "out", ".git", ".next", ".turbo", "coverage"}
)

# Build-output directories in ``_SKIP_DIRS``. In a source checkout they only
# hold compiled copies of ``src/``, but many published npm packages ship
# *only* compiled JavaScript under one of them (``package/dist/index.js``).
# When nothing is found outside them, discovery falls back to scanning them
# rather than reporting a package with no analysed code as safe.
_BUILD_OUTPUT_DIRS = frozenset({"dist", "build", "out"})
_FALLBACK_SKIP_DIRS = _SKIP_DIRS - _BUILD_OUTPUT_DIRS

_COMPILED_DIRS = _BUILD_OUTPUT_DIRS | {"esm", "es", "cjs", "commonjs"}
_PACKAGE_JSON_MAX_BYTES = 256 * 1024


# TypeScript declaration files describe an API; they hold no runtime code.
_JS_DECLARATION_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")

# Files larger than this are never treated as a bare re-export stub.
_REEXPORT_STUB_MAX_BYTES = 4096

_BUILD_DIR_SPEC = r"""["'](?:\./)?(?:dist|build|out)(?:/[^"']*)?["']"""
_REEXPORT_STUB_LINE = re.compile(
    r"""^(?:"""
    r"""["']use strict["'];?"""
    rf"""|export\s+(?:\*|\*\s+as\s+\w+|\{{[^}}]*\}}|type\s+\{{[^}}]*\}})\s+from\s+{_BUILD_DIR_SPEC};?"""
    rf"""|export\s+\{{\s*default\s*\}}\s+from\s+{_BUILD_DIR_SPEC};?"""
    rf"""|module\.exports\s*=\s*require\(\s*{_BUILD_DIR_SPEC}\s*\);?"""
    rf"""|require\(\s*{_BUILD_DIR_SPEC}\s*\);?"""
    rf"""|import\s+{_BUILD_DIR_SPEC};?"""
    r""")$"""
)
# An unclosed ``/*`` runs to the end of the file, so the rest is read once.
_JS_COMMENTS = re.compile(
    r"/\*.*?(?:\*/|\Z)|^[^\S\n]*//[^\n]*", re.DOTALL | re.MULTILINE
)
# A ``// comment`` after a statement that ends in ``;``, ``)`` or a quote,
# e.g. ``module.exports = require('./dist'); // generated``.
_JS_TRAILING_COMMENT = re.compile(r"""(?<=[;)"'])\s*//[^\n]*$""", re.MULTILINE)
_JS_SHEBANG = re.compile(r"\A#![^\n]*")
# Line breaks inside a statement's parentheses or braces, so that
# ``require(\n  "./dist"\n)`` is matched as one statement.
_JS_OPEN_BREAK = re.compile(r"([({,])\s*\n\s*")
# Starts only at the first character of a whitespace run and splits it at its first
# line break, so that a long run of blank lines is read once.
_JS_CLOSE_BREAK = re.compile(r"(?<!\s)[^\S\n]*\n\s*([)}])")


def _is_declaration_file(path: Path) -> bool:
    return path.name.lower().endswith(_JS_DECLARATION_SUFFIXES)


def _reexported_build_paths(path: Path) -> Optional[Set[str]]:
    """Return the build output paths that a small entry file forwards to, or
    ``None`` when the file does anything else. Examples are a root ``index.js``
    containing ``module.exports = require('./dist')`` or a bin shim
    ``#!/usr/bin/env node`` + ``require("./dist/cli.js")``.

    An empty or comment-only file holds no code either, so it gives an empty
    set and does not keep build output from being scanned.
    """
    try:
        if path.stat().st_size > _REEXPORT_STUB_MAX_BYTES:
            return None
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    code = _JS_COMMENTS.sub("", _JS_SHEBANG.sub("", text))
    code = _JS_TRAILING_COMMENT.sub("", code)
    code = _JS_CLOSE_BREAK.sub(r"\1", _JS_OPEN_BREAK.sub(r"\1", code))
    statements = [
        statement.strip()
        for line in code.splitlines()
        for statement in line.split(";")
        if statement.strip()
    ]
    if not all(_REEXPORT_STUB_LINE.match(statement) for statement in statements):
        return None
    specs = re.findall(_BUILD_DIR_SPEC, "\n".join(statements))
    return {posixpath.normpath(spec[1:-1]) for spec in specs}


def _is_build_reexport_stub(path: Path) -> bool:
    return _reexported_build_paths(path) is not None


def _is_primary_js_source(path: Path) -> bool:
    """Whether ``path`` holds code of its own, so that build output next to
    it is a compiled copy rather than the only implementation."""
    return not _is_declaration_file(path) and not _is_build_reexport_stub(path)


def _walk_js_sources(
    root: Path, skip_dirs: frozenset
) -> Tuple[List[str], Optional[str], int]:
    """Bounded walk shared by the analyzer and the file counters.

    Returns ``(files, budget_hit, examined)`` where ``budget_hit`` is
    ``"entry"`` or ``"file"`` when a discovery budget stopped the walk.
    """
    resolved_root = safe_resolve_root(root)
    out: List[str] = []
    examined = 0
    for path in root.rglob("*"):
        examined += 1
        if examined > _JS_MAX_DIR_ENTRIES:
            return sorted(out), "entry", examined
        try:
            is_regular = path.is_file()
        except OSError:
            continue
        if not is_regular:
            continue
        if path.suffix.lower() not in _JS_EXTENSIONS:
            continue
        # Only inspect components *below* the scan root: an absolute
        # ``path.parts`` would also see ancestor dirs (e.g. a hidden
        # ``TMPDIR``) and wrongly skip every file. Keep this in lockstep
        # with ``count_source_files`` so reported and analysed counts
        # never diverge.
        try:
            rel_parts = path.relative_to(root).parts
        except ValueError:  # pragma: no cover - rglob stays under root
            rel_parts = path.parts
        if any(part in skip_dirs for part in rel_parts):
            continue
        # Skip hidden dotfiles / dotted dirs within the package.
        if any(part.startswith(".") for part in rel_parts):
            continue
        # Enforce symlink containment before updating discovery budgets or
        # letting fallback/stub readers open the candidate file.
        safe, _skipped = filter_safe_paths(
            [path], resolved_root, audit_label="js_behavioral"
        )
        if not safe:
            continue
        if len(out) >= _JS_MAX_FILES:
            return sorted(out), "file", examined
        out.append(str(path))
    return sorted(out), None, examined


def _build_output_targets(root: Path) -> Set[str]:
    """Return the build output paths that ``package.json`` runs or exports. The
    package controls this file, so an unreadable or malformed one gives none."""
    path = root / "package.json"
    try:
        if (
            not is_within_root(path, safe_resolve_root(root))
            or path.stat().st_size > _PACKAGE_JSON_MAX_BYTES
        ):
            return set()
        manifest = json.loads(path.read_text(encoding="utf-8-sig", errors="replace"))
        pending = [manifest.get(key) for key in ("main", "module", "bin", "exports")]
    except (AttributeError, OSError, RecursionError, ValueError):
        return set()
    targets: Set[str] = set()
    while pending:
        value = pending.pop()
        if isinstance(value, (dict, list)):
            pending.extend(value.values() if isinstance(value, dict) else value)
        elif isinstance(value, str) and _BUILD_OUTPUT_DIRS & set(value.split("/")):
            targets.add(posixpath.normpath(value))
    return targets


def _source_key(path: Path) -> Tuple[str, ...]:
    """Drop the leading compiled directories and then a leading ``src``, so that
    ``dist/esm/tools/run.js`` and ``src/tools/run.ts`` share a key."""
    dirs = list(dropwhile(_COMPILED_DIRS.__contains__, path.parent.parts))
    return (*(dirs[1:] if dirs[:1] == ["src"] else dirs), path.stem)


def _runs_unpublished_source(root: Path, files: List[str]) -> bool:
    """Whether ``package.json`` or a root re-export stub (``index.js`` with
    ``require('./dist')``) runs build output whose source is not among ``files``.
    Any code in ``files`` is then something else, such as a ``postinstall.cjs``
    or ``eslint.config.mjs`` published next to ``dist/``."""
    targets = _build_output_targets(root)
    for f in files:
        if Path(f).parent == root and not _is_declaration_file(Path(f)):
            targets |= _reexported_build_paths(Path(f)) or set()
    if not targets:
        return False
    sources = {
        _source_key(Path(f).relative_to(root))
        for f in files
        if _is_primary_js_source(Path(f))
    }
    scannable, budget_hit, _ = _walk_js_sources(root, _FALLBACK_SKIP_DIRS)
    compiled = {
        path.as_posix(): _source_key(path)
        for path in (Path(f).relative_to(root) for f in scannable)
        if not _is_declaration_file(path)
    }
    for target in targets:
        # ``exports`` may hold patterns. Every ``*`` stands for the same text.
        stars, at = target.count("*"), target.find("*")
        names = [target, f"{target}.js", f"{target}/index.js"]
        if stars:
            ends = {n: at + (len(n) - len(target)) // stars + 1 for n in compiled}
            names = [n for n, e in ends.items() if target.replace("*", n[at:e]) == n]
        keys = {compiled[name] for name in names if name in compiled}
        # Scan when unsure: the walk was cut short, or a directory has a manifest.
        partial = budget_hit and (stars or not keys)
        if keys - sources or partial or os.path.isfile(root / target / "package.json"):
            return True
    return False


def _needs_build_output_fallback(
    root: Path, files: List[str], budget_hit: Optional[str]
) -> bool:
    """Scan build output when the first walk completed and either found no
    JS/TS file with code of its own (only declarations or re-export stubs,
    or nothing at all), or found only code other than what the package runs.
    A walk cut short by a budget never falls back."""
    if budget_hit is not None:
        return False
    has_source = any(_is_primary_js_source(Path(f)) for f in files)
    return not has_source or _runs_unpublished_source(root, files)


def effective_js_skip_dirs(source_root: Union[str, Path]) -> frozenset:
    """Return the skip list JS/TS discovery applies under ``source_root``.

    ``_SKIP_DIRS`` normally; ``_FALLBACK_SKIP_DIRS`` (build output allowed)
    when the analyzer would fall back to build output. Uses the same
    bounded walk as the analyzer, so a tree that exhausts the discovery
    budget keeps ``_SKIP_DIRS`` here too and file counters report what
    the analyzer reads.
    """
    files, budget_hit, _ = _walk_js_sources(Path(source_root), _SKIP_DIRS)
    if _needs_build_output_fallback(Path(source_root), files, budget_hit):
        return _FALLBACK_SKIP_DIRS
    return _SKIP_DIRS


# Aggregate budgets for directory-wide JS/TS call-graph construction.
_JS_CALL_GRAPH_MAX_FILES = 200
_JS_CALL_GRAPH_MAX_TOTAL_BYTES = MCPScannerConstants.MAX_FILE_SIZE_BYTES * 50

# Budgets for source discovery itself, applied before any file is read.
# ``_JS_MAX_DIR_ENTRIES`` bounds the walk of a hostile directory tree;
# ``_JS_MAX_FILES`` bounds how many matches are analysed.
_JS_MAX_FILES = 2_000
_JS_MAX_DIR_ENTRIES = 100_000

# Keep in sync with ``BehavioralCodeAnalyzer._EXT_TO_TS_LANGUAGE`` for JS/TS.
_EXT_TO_TS_LANGUAGE = {
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
}


class JSBehavioralCodeAnalyzer(BaseAnalyzer):
    """Run behavioural alignment analysis on JS/TS MCP server source.

    Drop-in counterpart of
    :class:`mcpscanner.core.analyzers.behavioral.code_analyzer.
    BehavioralCodeAnalyzer`; same constructor, same ``analyze`` signature,
    same ``SecurityFinding`` output shape. Operators can wire either one
    into the same scanner pipeline.
    """

    def __init__(self, config: Config):
        super().__init__(name="Behavioural (JS)")
        self._config = config
        self.alignment_orchestrator = AlignmentOrchestrator(config)
        # Counts failures that happen *before* the orchestrator is reached
        # (extractor construction, AST context extraction, or a top-level
        # crash in ``analyze``). The orchestrator only tracks per-function
        # LLM-stage errors, so without this counter a wholesale parse/extract
        # failure would surface zero findings and be misread as "safe".
        # ``analysis_scan_status`` reads it to downgrade such scans to
        # ``error`` instead of reporting ``is_safe=True``.
        self.analysis_errors = 0
        self._source_cache: Dict[str, str] = {}
        self._call_graph_partial = False
        self.logger.debug(
            "JSBehavioralCodeAnalyzer initialised with alignment orchestrator"
        )

    async def analyze(
        self, content: str, context: Dict[str, Any]
    ) -> List[SecurityFinding]:
        """Analyze a JS/TS file, directory, or source string for
        docstring/behaviour mismatches.

        Args:
            content: File path, directory path, or raw JS/TS source string.
            context: Free-form context dict; ``file_path`` is used when
                ``content`` is raw source.

        Returns:
            ``SecurityFinding`` records for each mismatch the orchestrator
            confirms.
        """
        self.analysis_errors = 0
        self._source_cache = {}
        self._call_graph_partial = False
        try:
            if os.path.isdir(content):
                return await self._analyze_directory(content, context)
            if os.path.isfile(content):
                return await self._analyze_file(content, context)
            # Treat as raw source.
            return await self._analyze_source_code(
                content, context.get("file_path", "inline.ts"), context
            )
        except Exception as e:  # noqa: BLE001 - surface any failure as zero findings
            self.analysis_errors += 1
            self.logger.error(
                "js behavioural analysis failed error=%s", e, exc_info=True
            )
            return []

    # ------------------------------------------------------------------
    # File / directory walking
    # ------------------------------------------------------------------

    async def _analyze_directory(
        self, directory: str, context: Dict[str, Any]
    ) -> List[SecurityFinding]:
        """Recurse into ``directory``, analyse every JS/TS file we find."""
        files = self._find_js_files(directory)
        self.logger.debug(
            "js behavioural scan root=%s files=%d", directory, len(files)
        )
        call_graphs = self._build_directory_call_graphs(files)
        if self._call_graph_partial:
            context = context.copy()
            context["call_graph_partial"] = True
        findings: List[SecurityFinding] = []
        try:
            for path in files:
                file_context = context.copy()
                lang = self._language_for_path(path)
                if lang:
                    file_context["cross_file_analyzer"] = call_graphs.get(lang)
                file_findings = await self._analyze_file(path, file_context)
                findings.extend(file_findings)
        finally:
            # Parse trees and source bytes are retained for the whole
            # directory scan because cross-file handler and endpoint-table
            # resolution reads them per file. Release once the last file is
            # done rather than holding a copy of the package until the
            # analyzer itself is collected.
            for analyzer in call_graphs.values():
                try:
                    analyzer.release_parsed_sources()
                except Exception:  # noqa: BLE001 - cleanup must not fail a scan
                    self.logger.debug("js behavioural call_graph release_failed")
        return findings

    async def _analyze_file(
        self, file_path: str, context: Dict[str, Any]
    ) -> List[SecurityFinding]:
        """Read ``file_path`` and run the source through the extractor +
        orchestrator pipeline. Per-file errors are logged and swallowed so
        a single bad file can't tank the whole scan."""
        try:
            file_size = os.path.getsize(file_path)
            if file_size > MCPScannerConstants.MAX_FILE_SIZE_BYTES * 5:
                self.logger.error(
                    "js behavioural skip file=%s size=%d -- too large",
                    file_path,
                    file_size,
                )
                return []
            if file_path in self._source_cache:
                source_code = self._source_cache.pop(file_path)
            else:
                with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
                    source_code = fh.read()
        except OSError as e:
            self.analysis_errors += 1
            self.logger.warning(
                "js behavioural failed_to_read file=%s error=%s", file_path, e
            )
            return []

        findings = await self._analyze_source_code(source_code, file_path, context)
        for finding in findings:
            if finding.details is not None:
                finding.details["source_file"] = file_path
        return findings

    def _find_js_files(self, directory: str) -> List[str]:
        """Return absolute paths of JS/TS files under ``directory``,
        skipping vendored deps and build artefacts.

        Enumeration is bounded on two axes: how many matching files are
        returned, and how many directory entries are examined to find
        them. The second matters because a hostile package can bury a few
        sources under a very large tree, making the walk itself expensive
        even though the match count stays small. Hitting either bound
        marks the scan partial -- the filter rules still mirror
        ``count_source_files``, so the reported total stays truthful while
        the partial flag records that not all of it was analysed.
        """
        files, budget_hit = self._walk_js_files(directory, _SKIP_DIRS)
        if _needs_build_output_fallback(Path(directory), files, budget_hit):
            # Nothing outside build output is the code the package runs: likely
            # a published package that ships only compiled JS (e.g.
            # ``dist/index.js``, maybe next to a root ``index.d.ts`` or a
            # one-line re-export). Analyse that instead of returning an
            # empty or declaration-only, "clean" result.
            files, fallback_budget_hit = self._walk_js_files(
                directory, _FALLBACK_SKIP_DIRS
            )
            if fallback_budget_hit is not None:
                # Build output was cut short, so part of the only code in
                # the package was never read. Record an analysis error so
                # zero findings from the files that fit do not read as clean.
                self.analysis_errors += 1
                self.logger.warning(
                    "js behavioural build output discovery hit the %s budget "
                    "root=%s",
                    fallback_budget_hit,
                    directory,
                )
            if files:
                self.logger.info(
                    "js behavioural discovery using build output dirs "
                    "files=%d root=%s",
                    len(files),
                    directory,
                )
        elif budget_hit is not None and not any(
            _is_primary_js_source(Path(f)) for f in files
        ):
            # The walk was cut short before any file with code of its own
            # turned up, and build output is not scanned after a budget hit.
            # Nothing was analysed, so record it as an analysis error rather
            # than letting zero findings read as a clean scan.
            self.analysis_errors += 1
            self.logger.warning(
                "js behavioural discovery found no analysable source before "
                "the %s budget was hit root=%s",
                budget_hit,
                directory,
            )
        return files

    def _walk_js_files(
        self, directory: str, skip_dirs: frozenset
    ) -> Tuple[List[str], Optional[str]]:
        """Bounded walk behind :meth:`_find_js_files` for one skip list."""
        out, budget_hit, examined = _walk_js_sources(Path(directory), skip_dirs)
        if budget_hit == "entry":
            self._call_graph_partial = True
            self.logger.warning(
                "js behavioural discovery entry_budget_exceeded examined=%d "
                "limit=%d matched=%d root=%s",
                examined,
                _JS_MAX_DIR_ENTRIES,
                len(out),
                directory,
            )
        elif budget_hit == "file":
            self._call_graph_partial = True
            self.logger.warning(
                "js behavioural discovery file_budget_exceeded matched=%d "
                "limit=%d root=%s",
                len(out),
                _JS_MAX_FILES,
                directory,
            )
        return out, budget_hit

    @staticmethod
    def _language_for_path(file_path: str) -> Optional[str]:
        """Map a source path to its tree-sitter language id."""
        return _EXT_TO_TS_LANGUAGE.get(Path(file_path).suffix.lower())

    def _build_directory_call_graphs(
        self, files: List[str]
    ) -> Dict[str, TreeSitterCallGraphAnalyzer]:
        """Build per-language cross-file call graphs for a directory scan.

        ``NativeAnalyzer`` needs these to resolve imported endpoint tables
        (``tool.alias`` loops backed by ``api.endpoints`` in sibling modules).
        Enforces aggregate file and byte budgets so untrusted packages cannot
        exhaust memory before behavioural analysis begins.
        """
        analyzers: Dict[str, TreeSitterCallGraphAnalyzer] = {}
        files_added = 0
        total_bytes = 0
        for path in files:
            if files_added >= _JS_CALL_GRAPH_MAX_FILES:
                self._call_graph_partial = True
                self.logger.warning(
                    "js behavioural call_graph budget_exceeded files=%d limit=%d",
                    files_added,
                    _JS_CALL_GRAPH_MAX_FILES,
                )
                break
            lang = self._language_for_path(path)
            if not lang:
                continue
            try:
                file_size = os.path.getsize(path)
                if file_size > MCPScannerConstants.MAX_FILE_SIZE_BYTES * 5:
                    self.logger.error(
                        "js behavioural skip call_graph file=%s size=%d -- too large",
                        path,
                        file_size,
                    )
                    continue
                if total_bytes + file_size > _JS_CALL_GRAPH_MAX_TOTAL_BYTES:
                    self._call_graph_partial = True
                    self.logger.warning(
                        "js behavioural call_graph byte_budget_exceeded bytes=%d limit=%d",
                        total_bytes,
                        _JS_CALL_GRAPH_MAX_TOTAL_BYTES,
                    )
                    break
                if path in self._source_cache:
                    source_code = self._source_cache[path]
                else:
                    with open(path, "r", encoding="utf-8", errors="replace") as fh:
                        source_code = fh.read()
                    self._source_cache[path] = source_code
            except OSError as e:
                self.logger.warning(
                    "js behavioural call_graph read_failed file=%s error=%s",
                    path,
                    e,
                )
                continue

            if lang not in analyzers:
                analyzers[lang] = TreeSitterCallGraphAnalyzer(lang)
            analyzers[lang].add_file(Path(path), source_code)
            files_added += 1
            total_bytes += file_size

        for lang, analyzer in analyzers.items():
            try:
                call_graph = analyzer.build_call_graph()
                # A node/function/edge/time budget hit inside the builder is
                # partial coverage too, not just the file and byte budgets
                # enforced above.
                if getattr(analyzer, "budget_exceeded", False):
                    self._call_graph_partial = True
                self.logger.debug(
                    "js behavioural call_graph_built language=%s functions=%d "
                    "partial=%s",
                    lang,
                    len(call_graph.functions),
                    getattr(analyzer, "budget_exceeded", False),
                )
            except Exception as e:  # noqa: BLE001
                # A failed build is unanalysed, not clean.
                self._call_graph_partial = True
                self.logger.warning(
                    "js behavioural call_graph_build_failed language=%s error=%s",
                    lang,
                    e,
                )
        return analyzers

    # ------------------------------------------------------------------
    # Per-source orchestrator call
    # ------------------------------------------------------------------

    async def _analyze_source_code(
        self, source_code: str, file_path: str, context: Dict[str, Any]
    ) -> List[SecurityFinding]:
        """Extract function contexts from ``source_code`` and run them
        through the alignment orchestrator."""
        from ...static_analysis.native_analyzer import NativeAnalyzer

        try:
            analyzer = NativeAnalyzer(source_code, file_path)
        except Exception as e:  # noqa: BLE001
            # Parser / language-detection crash. Record as an analysis error
            # rather than letting a zero-finding result look "safe".
            self.analysis_errors += 1
            self.logger.error(
                "js behavioural native_analyzer_init_failed file=%s error=%s",
                file_path,
                e,
            )
            return []

        try:
            contexts = analyzer.extract_mcp_capability_contexts(
                cross_file_analyzer=context.get("cross_file_analyzer")
            )
        except Exception as e:  # noqa: BLE001
            self.analysis_errors += 1
            self.logger.error(
                "js behavioural extract_failed file=%s error=%s",
                file_path,
                e,
            )
            return []

        if not contexts:
            self.logger.debug("js behavioural no_mcp_calls file=%s", file_path)
            return []

        self.logger.debug(
            "js behavioural functions file=%s count=%d", file_path, len(contexts)
        )

        findings: List[SecurityFinding] = []
        use_batching = context.get("use_batching", True)
        batch_size = context.get("batch_size", 5)
        pairs: List[tuple] = []
        if use_batching and len(contexts) > 1:
            batch_results = await self.alignment_orchestrator.check_alignment_batch(
                contexts, batch_size=batch_size
            )
            pairs = list(batch_results or [])
        else:
            for ctx in contexts:
                result = await self.alignment_orchestrator.check_alignment(ctx)
                if result is not None:
                    pairs.append(result)
        for analysis, returned_ctx in pairs:
            finding = self._create_security_finding(analysis, returned_ctx, file_path)
            if finding is not None:
                findings.append(finding)
        return findings

    # ------------------------------------------------------------------
    # Finding construction (parity with Python BehavioralCodeAnalyzer)
    # ------------------------------------------------------------------

    def _create_security_finding(
        self, analysis: Dict[str, Any], func_context, file_path: str
    ) -> Optional[SecurityFinding]:
        """Translate one ``(analysis, ctx)`` orchestrator result into a
        ``SecurityFinding``. Mirrors the Python analyzer so the downstream
        reporters don't need a JS-specific code path."""
        try:
            threat_name = (analysis.get("threat_name") or "").upper()
            if not threat_name:
                self.logger.warning(
                    "js behavioural no_threat_name function=%s", func_context.name
                )
                return None
            try:
                threat_info = ThreatMapping.get_threat_mapping("behavioral", threat_name)
            except ValueError as e:
                self.logger.warning(
                    "js behavioural unknown_threat threat=%s function=%s error=%s",
                    threat_name,
                    func_context.name,
                    e,
                )
                return None

            severity = threat_info["severity"]
            description_claims = analysis.get("description_claims", "")
            actual_behavior = analysis.get("actual_behavior", "")
            line_info = f"Line {func_context.line_number}: "

            if description_claims and actual_behavior:
                summary = (
                    f"{line_info}{threat_name} - "
                    f"Description claims: '{description_claims}' | "
                    f"Actual behavior: {actual_behavior}"
                )
            else:
                summary = f"{line_info}{threat_name} in {func_context.name}"

            return SecurityFinding(
                severity=severity,
                summary=summary,
                analyzer="Behavioral",
                threat_category=threat_info["scanner_category"],
                details={
                    "function_name": func_context.name,
                    "decorator_type": (
                        func_context.decorator_types[0]
                        if func_context.decorator_types
                        else "unknown"
                    ),
                    "line_number": func_context.line_number,
                    "source_file": file_path,
                    "threat_name": threat_name,
                    "threat_type": threat_name,
                    "mismatch_type": analysis.get("mismatch_type"),
                    "description_claims": description_claims,
                    "actual_behavior": actual_behavior,
                    "security_implications": analysis.get("security_implications"),
                    "confidence": analysis.get("confidence"),
                    "dataflow_evidence": analysis.get("dataflow_evidence"),
                    "finding_class": normalize_finding_class(
                        analysis.get("finding_class")
                    ),
                    "threat_vulnerability_classification": analysis.get(
                        "threat_vulnerability_classification"
                    ),
                    "aitech": threat_info["aitech"],
                    "aitech_name": threat_info["aitech_name"],
                    "aisubtech": threat_info["aisubtech"],
                    "aisubtech_name": threat_info["aisubtech_name"],
                    "taxonomy_description": threat_info["description"],
                    "language": "javascript",
                },
            )
        except Exception as e:  # noqa: BLE001
            self.logger.error(
                "js behavioural finding_creation_failed error=%s", e, exc_info=True
            )
            return None
