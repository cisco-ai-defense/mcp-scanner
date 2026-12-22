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

"""Native Code Analyzer - AST-based multi-language analyzer.

This module provides code analyzer that works when the primary
ContextExtractor fails or cannot understand the code structure.
It supports MCP servers written in multiple languages.

Supported languages and MCP SDK patterns:
- Python (via built-in ast module): @mcp.tool(), @mcp.resource(), @mcp.prompt()
- TypeScript/JavaScript (via tree-sitter): server.registerTool(), server.tool()
- Go (via tree-sitter): mcp.AddTool(server, &mcp.Tool{...}, handler)
- Java/Spring (via tree-sitter): @Tool, @ToolParam annotations on @Service classes
- Kotlin (via tree-sitter): server.addTool(name, description, inputSchema) { handler }
- C#/.NET (via tree-sitter): [McpServerTool], [Description] on [McpServerToolType] classes
- Rust (via tree-sitter): #[tool], #[tool_router] macros (rmcp crate)
- Ruby (via tree-sitter): # @tool comment annotations
- PHP (via tree-sitter): @Tool annotations in docblocks
- Swift (via tree-sitter): General function analysis

Key features:
- Pure AST extraction - NO hardcoded patterns
- Extracts ALL code elements and lets LLM analyze them
- Comprehensive taint tracking for security analysis
- Cross-language security operation detection (command injection, SQL injection, etc.)
- Outputs the same FunctionContext format as the primary analyzer
- Works regardless of decorator patterns used
"""

import ast
import logging
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, ClassVar, Dict, Iterator, List, Optional, Set, Tuple, Union

from .context_extractor import FunctionContext
from .parser.python_parser import PythonParser
from .dataflow.forward_analysis import ForwardDataflowAnalysis
from .dataflow.treesitter_analysis import TreeSitterDataflowAnalysis
from .taint.tracker import TaintStatus


# Simple TaintInfo for fallback (when full analysis fails)
@dataclass
class TaintInfo:
    """Simple taint information for fallback analysis."""
    status: TaintStatus = TaintStatus.UNTAINTED
    sources: Set[str] = field(default_factory=set)
    
    def is_tainted(self) -> bool:
        return self.status == TaintStatus.TAINTED
    
    def merge(self, other: "TaintInfo") -> "TaintInfo":
        """Merge two taint infos (union of taints)."""
        if self.status == TaintStatus.TAINTED or other.status == TaintStatus.TAINTED:
            return TaintInfo(
                status=TaintStatus.TAINTED,
                sources=self.sources | other.sources
            )
        return TaintInfo(status=self.status, sources=self.sources.copy())

# Tree-sitter imports - each language is optional
from tree_sitter import Language, Parser, Node
TREE_SITTER_AVAILABLE = True

# Language modules - imported lazily
_LANGUAGE_MODULES: Dict[str, Any] = {}

def _get_language_module(lang: str) -> Optional[Any]:
    """Lazily import tree-sitter language module."""
    if lang in _LANGUAGE_MODULES:
        return _LANGUAGE_MODULES[lang]
    
    try:
        if lang == "javascript":
            import tree_sitter_javascript as mod
        elif lang == "typescript":
            import tree_sitter_typescript as mod
        elif lang == "go":
            import tree_sitter_go as mod
        elif lang == "java":
            import tree_sitter_java as mod
        elif lang == "kotlin":
            import tree_sitter_kotlin as mod
        elif lang == "swift":
            import tree_sitter_swift as mod
        elif lang == "c_sharp":
            import tree_sitter_c_sharp as mod
        elif lang == "ruby":
            import tree_sitter_ruby as mod
        elif lang == "rust":
            import tree_sitter_rust as mod
        elif lang == "php":
            import tree_sitter_php as mod
        else:
            return None
        _LANGUAGE_MODULES[lang] = mod
        return mod
    except ImportError:
        _LANGUAGE_MODULES[lang] = None
        return None


# Method names that MCP SDKs use to register tools/prompts/resources at
# call sites. Lowercased; the observed call name is lowercased before
# comparing. Verified against the upstream SDK READMEs (TS SDK v1/v2, Go
# SDK ``mcp.AddTool``, Kotlin SDK ``server.addTool``) so the list stays
# narrow and avoids matching unrelated ``.tool``/``.prompt`` collisions.
#
# Templates (``addResourceTemplate``, ``registerResourceTemplate``,
# ``addPromptTemplate``, ``registerPromptTemplate``) are recognized too
# but normalized to their base capability kind in
# ``_normalize_capability`` and tagged with a ``.template`` subtype by
# ``_classify_template_subtype`` so reporting can distinguish them.
_MCP_REGISTRATION_METHODS: Set[str] = {
    # tools
    "tool",
    "registertool",
    "addtool",
    # prompts
    "prompt",
    "registerprompt",
    "addprompt",
    "prompttemplate",
    "registerprompttemplate",
    "addprompttemplate",
    # resources (concrete)
    "resource",
    "registerresource",
    "addresource",
    # resource templates
    "resourcetemplate",
    "registerresourcetemplate",
    "addresourcetemplate",
}


# Low-level SDK registration methods. These pass an MCP request schema
# identifier (``CallToolRequestSchema``, ``ListToolsRequestSchema``, …)
# as the first positional argument and the handler as the second. The
# schema identifier is what discriminates the capability kind, not the
# method name. See ``_LOW_LEVEL_SCHEMA_TO_CAPABILITY`` below.
_MCP_LOW_LEVEL_REGISTRATION_METHODS: Set[str] = {
    "setrequesthandler",
}


# Maps the leading ``*RequestSchema`` identifier (TS low-level SDK) to
# the canonical capability kind. Lowercased for comparison.
_LOW_LEVEL_SCHEMA_TO_CAPABILITY: Dict[str, str] = {
    "calltoolrequestschema": "tool",
    "listtoolsrequestschema": "tool",
    "calltoolresultschema": "tool",
    "callpromptrequestschema": "prompt",
    "listpromptsrequestschema": "prompt",
    "getpromptrequestschema": "prompt",
    "readresourcerequestschema": "resource",
    "listresourcesrequestschema": "resource",
    "listresourcetemplatesrequestschema": "resource",
    "subscriberequestschema": "resource",
    "unsubscriberequestschema": "resource",
}


# Canonical capability suffixes used in Python decorators (e.g. `@mcp.tool`,
# `@hello_mcp.prompt`, or the bare `@resource`). Both FastMCP-style
# (``@mcp.tool``) and low-level Server-style (``@server.call_tool``,
# ``@server.list_tools``, ``@server.read_resource``, ``@server.get_prompt``)
# decorators are recognized.
_PY_MCP_CAPABILITY_TAGS = ("tool", "prompt", "resource")
_PY_MCP_LOWLEVEL_DECORATORS: Dict[str, str] = {
    # FastMCP / high-level shorthand
    "tool": "tool",
    "prompt": "prompt",
    "resource": "resource",
    # Low-level Server (mcp.server.Server)
    "call_tool": "tool",
    "list_tools": "tool",
    "list_prompts": "prompt",
    "get_prompt": "prompt",
    "list_resources": "resource",
    "list_resource_templates": "resource",
    "read_resource": "resource",
    "subscribe_resource": "resource",
    "unsubscribe_resource": "resource",
}


# Some grammars list class-like constructs in their "function types" set
# (most notably Rust's ``impl_item`` covers both impl blocks *and* the
# methods inside them). Pass 1 of capability detection must skip the
# wrapper because it isn't a callable surface — but recursion will still
# visit the inner ``function_item`` children, so real functions inside
# ``impl Foo { ... }`` are not lost.
_TS_NON_FUNCTION_NODE_TYPES: Set[str] = {
    "impl_item",
}

# Member/property access nodes whose text is preserved as a handler or
# dynamic-name hint (``m.fn``, ``obj.handler``) when bare identifiers are
# absent.
_TS_MEMBER_EXPR_TYPES: Set[str] = {
    "member_expression",
    "property_access_expression",
    "field_expression",
    "selector_expression",
}


# Compiled once: matches an annotation/attribute/macro sigil followed by an
# identifier we want to inspect. Covers:
#   @Tool            Java/Spring AI
#   @McpTool         Spring AI MCP annotations
#   [McpServerTool]  C# attributes
#   #[tool]          Rust attribute macros (and `#[mcp::tool]`)
#   #[Tool]          PHP 8 attributes
#   # @tool          Ruby comment-style annotation
import re as _re  # local alias avoids polluting wider module namespace
# Notes for maintainers:
# - The optional namespace path consumes ``::``, ``.``, *and* ``\\``
#   separators so fully-qualified annotations like
#   ``@org.springframework.ai.Tool``,
#   ``[ModelContextProtocol.Server.McpServerTool]``, and PHP's
#   ``#[App\\Mcp\\Tool]`` still surface the LEAF identifier (``Tool``,
#   ``McpServerTool``) instead of the package head.
# - The captured identifier uses ``\w+`` (no leading ``[A-Za-z_]``
#   class) so its character set doesn't overlap with ``\w``.
#   Identifiers starting with a digit aren't a real concern here
#   because the upstream tokenizers reject them long before this
#   regex sees the source.
_MCP_ANNOTATION_RE = _re.compile(
    r"""
    (?:                                    # one of the annotation sigils
        @\#?                               #   @ or @# (rare)
      | \#\s*\[                            #   # [  (Rust / PHP 8 — note '# ' before '[')
      | \[                                 #   [  (C#)
      | \#\s*@                             #   # @ (Ruby docblock-style)
    )
    \s*
    # Optional namespace path: ``pkg::``, ``pkg.``, or ``pkg\\``
    # (Important: do not end this comment with a backslash — under
    # VERBOSE mode a trailing ``\`` escapes the newline and silently
    # eats the next line of the pattern, killing the capture group.)
    (?:\w+\s*(?:::|\.|\\))*
    (\w+)                                  # ← captured: the leaf identifier
    """,
    _re.VERBOSE,
)

# Captures the value assigned to a ``name = ...``/``name: ...`` argument on
# an annotation or registration call. Used to surface the registered MCP
# capability name (e.g. ``add`` from ``@Tool(name="add")``).
_MCP_NAME_ARG_RE = _re.compile(
    r"""\bname\s*[=:]\s*['"]([^'"]+)['"]""",
)


def _strip_string_quotes(s: str) -> str:
    """Strip matching surrounding quotes from a tree-sitter string node text."""
    s = s.strip()
    if len(s) >= 2 and s[0] in ('"', "'", "`") and s[-1] == s[0]:
        return s[1:-1]
    return s


def _bare_handler_symbol(name: str) -> str:
    """Return the unqualified handler symbol (``Type.method`` -> ``method``)."""
    if "." in name:
        return name.rsplit(".", 1)[-1]
    return name


def _effective_capability_name(
    registered_name: Optional[str],
    handler_name: str,
    capability: str,
) -> str:
    """Resolve the MCP-registered capability name for reports and LLM prompts.

    Prefer an explicitly registered name (from ``AddTool``, ``#[tool(name=…)]``,
    etc.). For tools without one, default to the bare handler symbol so
    ``ShellExecutorService.execute_shell_command`` and ``executeShellCommand``
    both surface as ``execute_shell_command`` / ``executeShellCommand`` rather
    than class-qualified Java/Rust-style names.
    """
    if registered_name:
        return registered_name
    if capability == "tool":
        return _bare_handler_symbol(handler_name)
    return handler_name


def _normalize_capability(method_name: str) -> str:
    """Map a raw SDK method name onto the canonical capability kind.

    Templates (``addResourceTemplate``, ``registerPromptTemplate``)
    collapse to their base kind so downstream filtering keeps working;
    callers who need to distinguish templates from concrete primitives
    look at the ``.template`` decorator-tag subtype instead.
    """
    lowered = method_name.lower()
    if "prompt" in lowered:
        return "prompt"
    if "resource" in lowered:
        return "resource"
    return "tool"


def _classify_template_subtype(method_name: str) -> Optional[str]:
    """Return ``'template'`` for ``*Template`` registrations, else ``None``.

    The capability kind itself is unchanged (a template is still a
    prompt/resource), but downstream consumers can branch on the
    ``<registration>.<kind>.template`` tag emitted into ``decorator_types``.
    """
    return "template" if "template" in method_name.lower() else None


# Source-file extensions stripped when normalizing module specifiers to
# path-suffix candidates. Used by both ``_normalize_module_specifier`` and
# ``_path_endswith_suffix`` so the import-map disambiguator survives small
# language differences (``.tsx`` vs ``.ts``, ``.pyi`` vs ``.py``, etc.).
_SOURCE_FILE_EXTS: "tuple[str, ...]" = (
    ".py", ".pyi", ".pyx",
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
    ".go", ".rb", ".rs",
    ".kt", ".kts",
    ".java", ".cs", ".php", ".m",
)


def _strip_source_extension(p: str) -> str:
    """Strip the trailing language source extension from ``p`` if present."""
    last_seg = p.rsplit("/", 1)[-1]
    for ext in _SOURCE_FILE_EXTS:
        if last_seg.endswith(ext):
            return p[: -len(ext)]
    return p


def _normalize_module_specifier(spec: str) -> str:
    """Normalize an import module specifier into a path-suffix candidate.

    Used by the cross-file handler resolver (Gap 2) to disambiguate
    same-named functions in different files.

    Examples::

        "./tools/add"          -> "tools/add"
        "../tools/add.js"      -> "tools/add"
        "tools.docs"           -> "tools/docs"
        ".tools.docs"          -> "tools/docs"
        "@scope/pkg/sub"       -> "@scope/pkg/sub"
        "github.com/foo/bar"   -> "github.com/foo/bar"
    """
    if not spec:
        return ""
    s = spec.strip()
    # Drop relative-path segments that would otherwise pollute the
    # suffix (``../foo/bar`` should match a file ending in ``foo/bar``).
    while s.startswith("./") or s.startswith("../"):
        s = s[3:] if s.startswith("../") else s[2:]
    # Python-style leading dots (``.tools.docs``).
    s = s.lstrip(".")
    # Strip a trailing source extension if any.
    s = _strip_source_extension(s)
    # Convert dotted Python module paths to slash form so the suffix
    # match treats both ``tools.docs`` and ``tools/docs`` identically.
    if "/" not in s:
        s = s.replace(".", "/")
    return s.strip("/")


def _path_endswith_suffix(file_path: str, candidate: str) -> bool:
    """Path-component-aware endswith.

    Returns ``True`` iff ``candidate`` (treated as a forward-slashed
    path-suffix) lines up with ``file_path``'s trailing path components.
    Tolerates a trailing source extension, separator differences, and
    package indirection through ``__init__.py``.

    Examples::

        ("/abs/repo/src/tools/add.ts",       "tools/add")     -> True
        ("/abs/repo/src/utils/add.ts",       "tools/add")     -> False
        ("/abs/repo/src/tools/add/__init__.py", "tools/add")  -> True
    """
    if not candidate:
        return False
    p = file_path.replace("\\", "/")
    p = _strip_source_extension(p)
    cand = candidate.replace("\\", "/").strip("/")
    if not cand:
        return False
    if p == cand or p.endswith("/" + cand):
        return True
    # ``foo/__init__`` matches an import targeting ``foo`` (Python pkg).
    if p.endswith("/" + cand + "/__init__"):
        return True
    return False


def _python_decorator_capability(name: str) -> Optional[str]:
    """Return the canonical capability kind for a Python decorator name.

    Accepts the raw decorator strings recorded by Python AST extraction,
    which look like ``mcp.tool``, ``hello_mcp.prompt``, ``server.call_tool``,
    or just ``tool`` for bare decorators. The suffix after the last dot
    is matched against both the FastMCP shorthand (``tool`` / ``prompt`` /
    ``resource``) and the low-level Server-style decorators
    (``call_tool``, ``list_tools``, ``read_resource``, ``get_prompt``,
    ``list_*``). Returns the canonical capability kind or ``None``.
    """
    if not name:
        return None
    bare = name.rsplit(".", 1)[-1]
    bare = bare.split("(", 1)[0].strip().lower()
    return _PY_MCP_LOWLEVEL_DECORATORS.get(bare)


def _is_mcp_capability_decorator_set(decorator_types: Optional[List[str]]) -> bool:
    """Return True if any decorator names an MCP capability.

    Recognizes both FastMCP (``@mcp.tool``, ``@hello_mcp.prompt``) and
    low-level Server (``@server.call_tool``, ``@server.list_tools``,
    ``@server.read_resource``, ``@server.get_prompt``, etc.) decorators.
    """
    if not decorator_types:
        return False
    for dec in decorator_types:
        if _python_decorator_capability(dec) is not None:
            return True
    return False


def _is_same_ts_node(a, b) -> bool:
    """Compare tree-sitter nodes by their AST byte range.

    The tree-sitter Python binding can hand back fresh wrapper objects for
    the same underlying node, so plain ``is`` / ``==`` comparisons aren't
    reliable. Two nodes with the same ``start_byte`` and ``end_byte``
    occupy the same source span, which is enough for our purposes.
    """
    if a is None or b is None:
        return False
    return (
        a.start_byte == b.start_byte
        and a.end_byte == b.end_byte
        and a.type == b.type
    )


# Exact identifier allow-list per language. Replaces the old substring
# check (``if 'tool' in 'Tooltip'``) so unrelated annotations like
# ``@Tooltip``, ``@ToolbarItem``, ``[ResourceLock]``, ``#[tool_router]``
# don't classify as MCP capabilities. Identifiers are compared in their
# **original case** so we can distinguish ``@Tool`` (Spring AI MCP
# annotation) from ``@tool`` (Rust rmcp macro) — both legitimate but in
# different languages. The map's value is the canonical capability kind.
#
# Generic identifiers (``Tool``, ``Prompt``, ``Resource``) are accepted
# only when the namespace is in ``_TRUSTED_ANNOTATION_NAMESPACES`` for
# that language — a bare ``@Tool`` is the canonical Spring AI MCP form
# but ``@some.other.lib.Tool`` shouldn't classify just because ``Tool``
# appears at the leaf.
_MCP_ANNOTATION_IDENTIFIERS: Dict[str, Dict[str, str]] = {
    "java": {
        # Spring AI MCP annotations
        "Tool": "tool",
        "McpTool": "tool",
        "ToolParam": "tool",
        "McpResource": "resource",
        "Resource": "resource",
        "McpPrompt": "prompt",
        "Prompt": "prompt",
    },
    "c_sharp": {
        # .NET MCP SDK attributes
        "McpServerTool": "tool",
        "McpServerPrompt": "prompt",
        "McpServerResource": "resource",
        "McpServerToolType": "tool",
        # Generic forms only accepted via trusted namespace check
        "Tool": "tool",
        "Prompt": "prompt",
        "Resource": "resource",
    },
    "rust": {
        # rmcp macros
        "tool": "tool",
        "prompt": "prompt",
        "resource": "resource",
        # Note: ``tool_router``, ``tool_handler`` are intentionally
        # absent. They mark the *router* / *dispatch* impl block, not
        # individual tool callables. The capability extractor walks
        # into the impl and matches the per-method ``#[tool]`` macros.
    },
    "php": {
        # php-mcp/server attributes
        "Tool": "tool",
        "McpTool": "tool",
        "Prompt": "prompt",
        "McpPrompt": "prompt",
        "Resource": "resource",
        "McpResource": "resource",
    },
    "ruby": {
        # mcp-rb / community Ruby SDKs use comment-style annotations
        # (``# @tool name: ...``); identifiers are lowercase by convention.
        "tool": "tool",
        "prompt": "prompt",
        "resource": "resource",
    },
    "python": {
        # Used by the Python branch when a tree-sitter style annotation
        # text (``@<obj>.tool``) is fed back through the same classifier.
        "tool": "tool",
        "prompt": "prompt",
        "resource": "resource",
        # Low-level server decorators
        "call_tool": "tool",
        "list_tools": "tool",
        "get_prompt": "prompt",
        "list_prompts": "prompt",
        "read_resource": "resource",
        "list_resources": "resource",
        "list_resource_templates": "resource",
    },
}

# Namespace prefixes that, when present in front of a generic
# identifier (``Tool`` / ``Prompt`` / ``Resource``), let it classify as
# MCP. Prevents false positives from unrelated DSLs that happen to use
# the same leaf name (e.g. JUnit ``@ToolProvider``, JSF ``@Resource``).
# The empty string represents "no namespace" — i.e. a bare identifier
# at the import root, which we treat as trusted because the caller
# already has to import the symbol from the MCP SDK to use it.
_TRUSTED_ANNOTATION_NAMESPACES: Dict[str, Set[str]] = {
    "java": {"", "org.springframework.ai", "io.modelcontextprotocol"},
    "c_sharp": {"", "ModelContextProtocol", "ModelContextProtocol.Server"},
    "rust": {"", "rmcp", "mcp"},
    "php": {"", "PhpMcp", "PhpMcp\\Server", "PhpMcp\\Server\\Attributes"},
    "ruby": {""},
    "python": {""},
}


# Module/package specifiers (lowercased substrings) that indicate the
# import is from a recognized MCP SDK. Used by Pass 2's receiver
# verification (Gap 4) to decide whether the local name being called
# was actually bound to an MCP server. Anything not on this list is
# treated as belonging to an unrelated DSL and skipped.
_MCP_SDK_MODULE_PREFIXES: Dict[str, "tuple[str, ...]"] = {
    "javascript": (
        "@modelcontextprotocol/sdk",
        "@modelcontextprotocol/typescript-sdk",
    ),
    "typescript": (
        "@modelcontextprotocol/sdk",
        "@modelcontextprotocol/typescript-sdk",
    ),
    "python": (
        "fastmcp",
        "mcp.server.mcpserver",
        "mcp.server",
        "mcp.types",
        "modelcontextprotocol",
    ),
    "go": (
        "modelcontextprotocol/go-sdk",
        "modelcontextprotocol/go-sdk/mcp",
    ),
    "rust": (
        "rmcp",
        "modelcontextprotocol",
    ),
    "kotlin": (
        "io.modelcontextprotocol",
    ),
    "java": (
        "io.modelcontextprotocol",
        "org.springframework.ai",
    ),
    "c_sharp": (
        "modelcontextprotocol",
    ),
    "php": (
        "phpmcp",
        "modelcontextprotocol",
    ),
    "ruby": (
        "mcp",
    ),
}


# Class names exposed by recognized MCP SDKs that, when instantiated and
# bound to a local name, mark that name as a trusted receiver for
# call-site registration detection.
_MCP_KNOWN_SERVER_CLASSES: Set[str] = {
    # TS / JS
    "McpServer",
    "Server",
    "FastMCP",
    "MCPServer",
    # Python
    "Server",
    # Kotlin
    "Server",
    # .NET (uncommon — usually attribute-driven, not instance-bound)
    "McpServer",
}


# Byte-level prefilter (Gap 12). A single compiled regex matched against
# the file's raw bytes; any hit means the file is *worth* parsing. The
# token list covers the surface every supported SDK exposes so we don't
# need a per-language prefilter — one cheap pass before tree-sitter.
#
# Tokens are conservative: anything an MCP SDK or annotation/macro form
# would emit. False-positive cost is paying for one tree-sitter parse;
# false-negative cost is silently skipping a real MCP server, so we
# err on the side of over-matching.
_MCP_PREFILTER_RE = _re.compile(
    rb"(?:"
    rb"@modelcontextprotocol/sdk"  # JS/TS module specifier
    rb"|modelcontextprotocol/go-sdk"  # Go module path
    rb"|modelcontextprotocol\.kotlin"  # Kotlin SDK
    rb"|io\.modelcontextprotocol"  # Java/Kotlin SDK
    rb"|org\.springframework\.ai"  # Spring AI MCP
    rb"|ModelContextProtocol"  # .NET SDK
    rb"|fastmcp"  # Python FastMCP (legacy)
    rb"|mcpserver"  # Python MCPServer (mcp 2.0)
    rb"|mcp\.server"  # Python low-level Server
    rb"|McpServer"  # JS/TS / .NET class
    rb"|FastMCP\("  # Python legacy instantiation
    rb"|MCPServer\("  # Python MCPServer instantiation
    rb"|McpServerTool"  # .NET attribute
    rb"|@McpTool"  # Spring AI MCP annotation
    rb"|@McpResource"
    rb"|@McpPrompt"
    rb"|@Tool\b"  # Java MCP annotation
    rb"|#\s*\[\s*tool\b"  # Rust attribute macro
    rb"|#\s*\[\s*Tool\b"  # PHP 8 attribute
    rb"|#\s*\[\s*McpTool\b"  # PHP 8 attribute
    rb"|#\s*@\s*tool\b"  # Ruby comment-style annotation
    rb"|registerTool\b|registerPrompt\b|registerResource\b"
    rb"|registerResourceTemplate\b|registerPromptTemplate\b"
    rb"|addTool\b|addPrompt\b|addResource\b"
    rb"|addResourceTemplate\b|addPromptTemplate\b"
    rb"|setRequestHandler\b"
    rb"|@server\.call_tool\b|@server\.list_tools\b"
    rb"|@server\.list_prompts\b|@server\.get_prompt\b"
    rb"|@server\.list_resources\b|@server\.read_resource\b"
    rb"|@mcp\.tool\b|@mcp\.prompt\b|@mcp\.resource\b"
    rb"|rmcp::|use\s+rmcp"  # Rust SDK
    rb")",
    _re.IGNORECASE,
)


# Per-language prefilter scope. Files whose source bytes contain none of
# the marker tokens above are skipped by the prefilter — but only for
# languages we actually support. Languages that fall outside this set
# (CSS, JSON, etc.) are skipped earlier by ``self.language`` checks.
_PREFILTER_LANGUAGES: Set[str] = {
    "python",
    "javascript",
    "typescript",
    "go",
    "rust",
    "java",
    "kotlin",
    "c_sharp",
    "php",
    "ruby",
}


def _split_annotation_namespace(ident_or_path: str) -> "tuple[str, str]":
    """Split ``rmcp::tool`` / ``mcp::tool`` / ``Tool`` into (namespace, leaf).

    Supports Rust ``::`` path separators, PHP ``\\`` separators, and dot
    separators. Returns ``("", ident)`` when there's no separator.
    """
    for sep in ("::", "\\", "."):
        if sep in ident_or_path:
            ns, _, leaf = ident_or_path.rpartition(sep)
            return ns, leaf
    return "", ident_or_path


def _classify_mcp_annotation(
    annotations: List[str], language: str = ""
) -> Optional[str]:
    """Return ``'tool'`` / ``'prompt'`` / ``'resource'`` if any annotation
    names an MCP capability; otherwise ``None``.

    Uses the per-language exact-identifier allow-list defined in
    ``_MCP_ANNOTATION_IDENTIFIERS`` so that look-alike annotations
    (``@Tooltip``, ``[ResourceLock]``, ``#[tool_router]``, ``@Toolkit``,
    ``@PromptUser``) don't false-positive as MCP capabilities. Generic
    identifiers (``Tool`` / ``Prompt`` / ``Resource`` without a vendor
    prefix) are only accepted when the annotation's namespace is in
    ``_TRUSTED_ANNOTATION_NAMESPACES`` for the active language.

    The ``language`` argument keeps the cross-language allow-list scoped
    correctly (case-sensitive Java ``@Tool`` vs case-sensitive Rust
    ``#[tool]``). When omitted, falls back to the union across all
    languages — only the Python branch should rely on that fallback.
    """
    if language and language in _MCP_ANNOTATION_IDENTIFIERS:
        allowed = _MCP_ANNOTATION_IDENTIFIERS[language]
        trusted_ns = _TRUSTED_ANNOTATION_NAMESPACES.get(language, {""})
    else:
        # Fallback: union across all languages. Only the empty namespace
        # is trusted in this mode.
        allowed = {}
        for tbl in _MCP_ANNOTATION_IDENTIFIERS.values():
            allowed.update(tbl)
        trusted_ns = {""}

    for ann in annotations or []:
        if not ann:
            continue
        for m in _MCP_ANNOTATION_RE.finditer(ann):
            ident = m.group(1)
            # Reconstruct namespace by walking back through the pre-match
            # text for ``::`` / ``\\`` / ``.`` separated segments.
            prefix = ann[: m.start(1)]
            ns_match = _re.search(r"((?:[\w]+(?:::|\\|\.))*)$", prefix)
            namespace = (ns_match.group(1).rstrip(":\\.") if ns_match else "")

            cap = allowed.get(ident)
            if cap is None:
                continue

            # Generic leaves (``Tool`` / ``Prompt`` / ``Resource``) need a
            # trusted namespace. Vendor-prefixed leaves (``McpServerTool``)
            # are accepted unconditionally because they only collide with
            # MCP itself.
            is_generic = ident in {"Tool", "Prompt", "Resource", "tool", "prompt", "resource"}
            if is_generic and namespace not in trusted_ns:
                continue

            return cap
    return None


def _parse_name_from_annotations(annotations: List[str]) -> Optional[str]:
    """Pull a ``name=...``/``name:...`` string argument out of annotations."""
    for ann in annotations or []:
        if not ann:
            continue
        m = _MCP_NAME_ARG_RE.search(ann)
        if m:
            return m.group(1)
    return None


@dataclass
class NativeAnalysisResult:
    """Result of native analysis for a single unit."""

    success: bool
    language: str
    functions: List[FunctionContext] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    partial: bool = False


class NativeAnalyzer:
    """Native AST-based code analyzer - pure extraction, no hardcoded patterns.

    This analyzer extracts ALL code elements from source code via AST parsing.
    It does NOT apply any hardcoded security patterns - that's left to the LLM.

    Supports:
    - Python: Uses built-in ast module with full dataflow analysis
    - TypeScript/JavaScript/Go/Java/Kotlin/C#/Ruby/Rust/PHP: Uses tree-sitter with dataflow

    The output format matches FunctionContext for compatibility with
    the existing analysis pipeline.
    
    Key difference from basic NativeAnalyzer:
    - Performs taint tracking from function parameters
    - Detects security-relevant operations via dataflow (not hardcoded patterns)
    - Tracks parameter flows to calls, returns, and external operations
    """

    # File extension to language mapping
    EXTENSION_MAP = {
        # Python
        ".py": "python", ".pyw": "python",
        # TypeScript
        ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
        # JavaScript
        ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
        # Go
        ".go": "go",
        # Java
        ".java": "java",
        # Kotlin
        ".kt": "kotlin", ".kts": "kotlin",
        # Swift
        ".swift": "swift",
        # C#
        ".cs": "c_sharp",
        # Ruby
        ".rb": "ruby", ".rake": "ruby", ".gemspec": "ruby",
        # Rust
        ".rs": "rust",
        # PHP
        ".php": "php", ".phtml": "php",
    }

    # Function node types per language (for tree-sitter)
    FUNCTION_NODE_TYPES = {
        "javascript": {"function_declaration", "function_expression", "arrow_function", "method_definition"},
        "typescript": {"function_declaration", "function_expression", "arrow_function", "method_definition"},
        "go": {"function_declaration", "method_declaration"},
        "java": {"method_declaration", "constructor_declaration"},
        "kotlin": {"function_declaration", "secondary_constructor", "primary_constructor", "lambda_literal", "anonymous_function"},
        "swift": {"function_declaration", "initializer_declaration"},
        "c_sharp": {"method_declaration", "constructor_declaration", "local_function_statement"},
        "ruby": {"method", "singleton_method"},
        "rust": {"function_item", "impl_item"},
        "php": {"function_definition", "method_declaration"},
    }

    # Class node types per language
    CLASS_NODE_TYPES = {
        "javascript": {"class_declaration"},
        "typescript": {"class_declaration"},
        "go": {"type_declaration"},
        "java": {"class_declaration", "interface_declaration"},
        "kotlin": {"class_declaration", "object_declaration"},
        "swift": {"class_declaration", "struct_declaration"},
        "c_sharp": {"class_declaration", "struct_declaration", "interface_declaration"},
        "ruby": {"class", "module"},
        "rust": {"struct_item", "impl_item"},
        "php": {"class_declaration", "interface_declaration"},
    }

    def __init__(self, source_code: str, file_path: str = "unknown"):
        """Initialize native analyzer.

        Args:
            source_code: Source code to analyze
            file_path: Path to source file (used for language detection)
        """
        self.source_code = source_code
        self.source_bytes = source_code.encode("utf-8")
        self.file_path = Path(file_path)
        self.lines = source_code.split("\n")
        self.logger = logging.getLogger(__name__)
        self.language = self._detect_language()
        
        # Taint tracking state (reset per function)
        self._taint_env: Dict[str, TaintInfo] = {}

    def _detect_language(self) -> str:
        """Detect programming language from file extension."""
        ext = self.file_path.suffix.lower()

        # Check extension map first
        if ext in self.EXTENSION_MAP:
            return self.EXTENSION_MAP[ext]

        # Fallback: try to parse as Python
        try:
            ast.parse(self.source_code)
            return "python"
        except SyntaxError:
            pass

        return "unknown"

    def analyze(self) -> NativeAnalysisResult:
        """Analyze source code and extract function contexts.

        Returns:
            NativeAnalysisResult with extracted functions
        """
        if self.language == "python":
            return self._analyze_python()
        elif self.language in self.FUNCTION_NODE_TYPES:
            # Use generic tree-sitter analyzer for all supported languages
            return self._analyze_tree_sitter()
        else:
            return NativeAnalysisResult(
                success=False,
                language=self.language,
                errors=[f"Unsupported language: {self.language}"],
            )

    def extract_all_function_contexts(self) -> List[FunctionContext]:
        """Extract contexts for ALL functions.

        This is the main entry point for fallback analysis.

        Returns:
            List of FunctionContext objects
        """
        result = self.analyze()
        return result.functions

    def extract_mcp_capability_contexts(
        self,
        cross_file_analyzer: Optional[Any] = None,
    ) -> List[FunctionContext]:
        """Extract contexts ONLY for functions exposed as MCP capabilities.

        The behavioral analyzer must reason about the *tools, prompts, and
        resources an MCP server exposes* — not about every helper function
        defined in the source file. ``extract_all_function_contexts()`` is
        the wrong primitive for that: it returns plain helpers like
        ``_validate`` alongside real tool callbacks, which causes the
        analyzer to spend LLM budget on non-capabilities and surface them in
        user-facing output as if they were tools.

        Detection runs in two complementary passes, sourced from each SDK's
        own README/quickstart so the patterns match real-world code:

        Pass 1 — **function-attached annotations** (function carries a
        sigil-led marker):

            * Python (FastMCP):    ``@mcp.tool``, ``.prompt``, ``.resource``
            * Java (Spring AI):    ``@Tool``, ``@McpTool``
            * C# (.NET SDK):       ``[McpServerTool]``, ``[Tool]``
            * Rust (rmcp):         ``#[tool]``, ``#[mcp::tool]``
            * PHP (php-mcp):       ``#[Tool(...)]``, ``#[McpTool(...)]``
            * Ruby (mcp-rb):       ``# @tool name: ...``

        Pass 2 — **call-site registrations** (function is registered by
        being passed to an SDK call):

            * TS SDK v1:           ``server.tool('name', schema, handler)``
            * TS SDK v2:           ``server.registerTool('name', {...}, handler)``
            * Go SDK:              ``mcp.AddTool(server, &mcp.Tool{...}, handler)``
            * Kotlin SDK:          ``server.addTool(name=..., ...) { req -> }``
              (handler is the *trailing lambda* outside ``arguments``)

        For each detected capability we return a ``FunctionContext`` whose
        ``name`` is preferred from the registered MCP name (e.g. ``'add'``)
        and whose ``decorator_types`` is tagged so downstream rendering can
        tell the function came from a capability registration vs. a plain
        function definition. Handlers are deduped by AST start-byte so the
        same function isn't returned twice if it's reachable via both
        passes.

        Plain helper functions that are not exposed as MCP capabilities are
        intentionally excluded. Languages without a tree-sitter parser
        return an empty list.
        """
        if self.language == "python":
            return self._py_extract_capability_contexts(
                cross_file_analyzer=cross_file_analyzer
            )

        # Gap 12: byte-level prefilter — skip the whole tree-sitter
        # parse for files that contain none of the MCP marker tokens.
        if not self._has_mcp_markers():
            return []

        if self.language not in self.FUNCTION_NODE_TYPES:
            return []

        lang_mod = _get_language_module(self.language)
        if lang_mod is None:
            return []

        try:
            if self.language == "typescript":
                lang = Language(lang_mod.language_typescript())
            elif self.language == "php":
                lang = Language(lang_mod.language_php())
            else:
                lang = Language(lang_mod.language())

            parser = Parser(lang)
            tree = parser.parse(self.source_bytes)
            imports = self._ts_extract_imports(tree.root_node)
        except Exception as e:
            self.logger.warning(
                f"MCP capability extraction failed for {self.file_path}: {e}"
            )
            return []

        func_types = self.FUNCTION_NODE_TYPES.get(self.language, set())
        contexts: List[FunctionContext] = []
        # Dedupe by ``(handler_start_byte, capability_kind)`` so a single
        # function registered as BOTH a tool and a prompt (legal in MCP)
        # surfaces twice — once per capability kind — instead of being
        # collapsed by whichever pass reaches it first. The kind is a
        # str (``"tool"`` / ``"prompt"`` / ``"resource"``); see Gap 9 in
        # the PR review.
        seen_handlers: Set["tuple[int, str]"] = set()

        # Gap 13: build the annotation index once, then look up
        # annotations per function via dict lookup instead of paying
        # for ``_ts_collect_function_annotations`` (a parent walk +
        # sibling scan) on every helper.
        annotation_index = self._ts_build_annotation_index(
            tree.root_node, func_types
        )

        # -----------------------------------------------------------------
        # Pass 1: function-attached annotation/attribute/macro detection
        # -----------------------------------------------------------------
        def visit_funcs(node):
            if (
                node.type in func_types
                and node.type not in _TS_NON_FUNCTION_NODE_TYPES
            ):
                annotations = annotation_index.get(node.start_byte, [])
                cap_kind = _classify_mcp_annotation(annotations, self.language)
                # Dedupe key includes capability kind so the same handler
                # registered as both a tool AND a prompt yields one
                # context per kind. See _append_capability_context which
                # also de-dupes within a single kind via the same set.
                cap_key = (node.start_byte, cap_kind) if cap_kind else None
                if cap_kind is not None and cap_key not in seen_handlers:
                    seen_handlers.add(cap_key)
                    self._append_capability_context(
                        contexts,
                        node,
                        imports,
                        capability=cap_kind,
                        registered_name=_parse_name_from_annotations(annotations),
                        source_kind="annotation",
                    )
            for child in node.children:
                visit_funcs(child)

        visit_funcs(tree.root_node)

        # -----------------------------------------------------------------
        # Pass 2: SDK call-site registration detection
        # -----------------------------------------------------------------
        # Build a per-file index of trusted MCP receiver names (Gap 4) so
        # ``Pass 2`` can require ``X.tool(...)`` / ``X.registerTool(...)``
        # / etc. to have ``X`` resolve to an instance imported from the
        # MCP SDK. Stops unrelated builder DSLs (``myToolbar.tool('save')``)
        # from false-positive-classifying as MCP registrations.
        mcp_instances = self._collect_mcp_instances(tree.root_node, imports)

        # Build an import-target map once per extract call: cross-file
        # resolution prefers entries whose defining file path matches
        # one of the calling file's import targets, killing the
        # "wrong same-named function in node_modules wins" failure mode.
        import_target_map = self._build_import_target_map(
            imports, current_file=str(self.file_path) if self.file_path else None
        )

        # Static endpoint tables (``for...of`` / ``forEach`` loops) are
        # resolved before call-site registrations so loop-variable member
        # accesses like ``tool.alias`` / ``m.name`` do not duplicate or
        # shadow the expanded literal tool names.
        table_names, table_loops = self._ts_collect_static_endpoint_tool_names(
            tree.root_node,
            import_target_map=import_target_map,
            cross_file_analyzer=cross_file_analyzer,
            trusted_receivers=mcp_instances,
        )

        wrapper_functions = self._ts_collect_tool_wrapper_functions(
            tree.root_node, mcp_instances
        )
        registrations = self._ts_find_mcp_registrations(
            tree.root_node,
            trusted_receivers=mcp_instances,
            wrapper_functions=set(wrapper_functions),
        )
        registrations.extend(
            self._ts_find_wrapper_tool_registrations(
                tree.root_node, wrapper_functions
            )
        )

        table_covered_names: Set[str] = set()

        for reg in registrations:
            call_node = reg.get("call_node")
            loop_info = self._ts_table_loop_for_node(call_node, table_loops)
            in_table_loop = loop_info is not None
            handler_node = reg.get("handler_node")
            handler_name = reg.get("handler_name")
            reg_name = reg.get("name") or ""

            # Table loops with a shared inline handler: clone the handler
            # context for every statically expanded tool name instead of
            # dropping executable evidence and emitting name-only stubs.
            if (
                in_table_loop
                and handler_node is not None
                and not reg_name
                and loop_info is not None
            ):
                cap_kind = reg["capability"]
                template_subtype = reg.get("template_subtype")
                source_kind = (
                    "registration.template"
                    if template_subtype == "template"
                    else "registration"
                )
                for tool_name in loop_info.get("names", []):
                    cap_key = (handler_node.start_byte, cap_kind, tool_name)
                    if cap_key in seen_handlers:
                        continue
                    seen_handlers.add(cap_key)
                    table_covered_names.add(tool_name)
                    self._append_capability_context(
                        contexts,
                        handler_node,
                        imports,
                        capability=cap_kind,
                        registered_name=tool_name,
                        source_kind=source_kind,
                    )
                continue

            if in_table_loop:
                dynamic_name = reg_name or (handler_name or "")
                if dynamic_name and "." in dynamic_name:
                    continue
            handler_origin: str = "inline"

            if handler_node is None and handler_name:
                handler_node = self._ts_resolve_handler_reference(
                    tree.root_node,
                    handler_name,
                    call_node or tree.root_node,
                    func_types,
                )
                if handler_node is None:
                    handler_node = self._ts_find_function_def_by_name(
                        tree.root_node, handler_name, func_types
                    )
                if handler_node is not None:
                    handler_origin = "in_file"

            # Gap 2: cross-file resolution. If the handler is a bare
            # identifier and the in-file symbol index missed it, try the
            # cross-file call graph (tree-sitter or Python) before giving
            # up. The resolver prefers matches whose path lines up with
            # one of the calling file's import targets so a sibling
            # ``tests/fixtures/add.ts`` defining the same name doesn't
            # win the suffix race.
            cross_file_match: Optional["tuple[str, Any]"] = None
            if handler_node is None and handler_name and cross_file_analyzer is not None:
                cross_file_match = self._resolve_cross_file_handler(
                    handler_name,
                    cross_file_analyzer,
                    target_module_paths=import_target_map.get(handler_name),
                )

            cap_kind = reg["capability"]

            # Gap 8: emit an ``unresolved`` placeholder when the handler
            # cannot be located in-file or cross-file. Without this, the
            # capability is silently dropped and the alignment LLM never
            # sees it. Stub contexts are tagged
            # ``<registration>.unresolved.<kind>`` so consumers can
            # distinguish them from analyzed handlers.
            if handler_node is None and cross_file_match is None:
                if not (handler_name or self._ts_registration_display_name(reg)):
                    continue
                template_subtype = reg.get("template_subtype")
                source_kind = (
                    "registration.unresolved.template"
                    if template_subtype == "template"
                    else "registration.unresolved"
                )
                # Use the call site's start byte as the dedupe key — the
                # capability extracted is the registration itself, not a
                # specific function.
                stub_key = (id(reg), cap_kind)
                if stub_key in seen_handlers:
                    continue
                seen_handlers.add(stub_key)
                self._append_unresolved_capability(
                    contexts,
                    capability=cap_kind,
                    registered_name=self._ts_registration_display_name(reg),
                    source_kind=source_kind,
                    handler_name_hint=handler_name,
                )
                continue

            if handler_node is None and cross_file_match is not None:
                # Cross-file hit: build a stub context that points at the
                # defining file/line via the call-graph node.
                cross_file_path, _ = cross_file_match
                template_subtype = reg.get("template_subtype")
                source_kind = (
                    "registration.cross_file.template"
                    if template_subtype == "template"
                    else "registration.cross_file"
                )
                stub_key = (
                    f"{cross_file_path}::{handler_name}",
                    cap_kind,
                )
                if stub_key in seen_handlers:
                    continue
                seen_handlers.add(stub_key)
                self._append_unresolved_capability(
                    contexts,
                    capability=cap_kind,
                    registered_name=self._ts_registration_display_name(reg),
                    source_kind=source_kind,
                    handler_name_hint=handler_name,
                    source_file=cross_file_path,
                )
                continue

            cap_key = (handler_node.start_byte, cap_kind)
            if cap_key in seen_handlers:
                continue
            seen_handlers.add(cap_key)

            # Tag templates with a ``.template`` subtype so reports can
            # distinguish ``addResourceTemplate`` from ``addResource``.
            template_subtype = reg.get("template_subtype")
            source_kind = (
                "registration.template"
                if template_subtype == "template"
                else "registration"
            )

            self._append_capability_context(
                contexts,
                handler_node,
                imports,
                capability=cap_kind,
                registered_name=self._ts_registration_display_name(reg),
                source_kind=source_kind,
            )

        for tool_name in table_names:
            if tool_name in table_covered_names:
                continue
            cap_key = (f"table:{tool_name}", "tool")
            if cap_key in seen_handlers:
                continue
            seen_handlers.add(cap_key)
            self._append_unresolved_capability(
                contexts,
                capability="tool",
                registered_name=tool_name,
                source_kind="registration.table",
                handler_name_hint=tool_name,
            )

        return contexts

    def _resolve_cross_file_handler(
        self,
        handler_name: str,
        cross_file_analyzer: Any,
        *,
        target_module_paths: Optional[List[str]] = None,
    ) -> Optional["tuple[str, Any]"]:
        """Look ``handler_name`` up in a cross-file call graph (Gap 2).

        Both ``CallGraph`` (Python) and ``TSCallGraph`` (tree-sitter)
        store function definitions as ``Dict[str, Node]`` keyed by
        ``f"{file_path}::{name}"``. We start by collecting every entry
        whose key ends with ``::<handler_name>``.

        When ``target_module_paths`` is provided (typically built from
        the calling file's import map), we **prefer** matches whose
        defining file path lines up with one of the import targets — so
        a handler imported from ``./tools/add`` resolves to
        ``src/tools/add.ts`` even if a sibling
        ``tests/fixtures/add.ts`` happens to define the same name.

        Falls back to the legacy "first suffix match" behavior with a
        ``DEBUG`` log when the import map can't disambiguate.

        Returns ``(defining_file_path_str, node)`` for the chosen match,
        or ``None`` if the identifier isn't in the graph at all.
        """
        graph = getattr(cross_file_analyzer, "call_graph", None)
        if graph is None:
            return None
        functions = getattr(graph, "functions", None)
        if not functions:
            return None
        suffix = f"::{handler_name}"
        matches: List["tuple[str, Any]"] = []
        for full_name, node in functions.items():
            if full_name.endswith(suffix):
                file_path = full_name[: -len(suffix)]
                matches.append((file_path, node))
        if not matches:
            return None

        if target_module_paths:
            # Score each candidate by the longest matching import-target
            # suffix. Ties go to the first inserted match (insertion
            # order is stable across Python ≥3.7 dicts), which keeps
            # behavior deterministic.
            scored: List["tuple[int, str, Any]"] = []
            for fp, node in matches:
                best = 0
                for tgt in target_module_paths:
                    if _path_endswith_suffix(fp, tgt):
                        best = max(best, len(tgt))
                if best:
                    scored.append((best, fp, node))
            if scored:
                scored.sort(key=lambda t: t[0], reverse=True)
                return scored[0][1], scored[0][2]
            self.logger.debug(
                "Cross-file handler %r: import map suggested %r, "
                "but no call-graph entry matched. Falling back to first "
                "suffix match: %r.",
                handler_name,
                target_module_paths,
                matches[0][0],
            )
            return matches[0]

        if len(matches) > 1:
            # No import-map hint: stay with the legacy behavior, but
            # surface the ambiguity at DEBUG so it's at least visible
            # when scan results disagree with expectations.
            self.logger.debug(
                "Cross-file handler %r: %d call-graph entries match by "
                "suffix. Returning first: %r.",
                handler_name,
                len(matches),
                matches[0][0],
            )
        return matches[0]

    def _build_import_target_map(
        self,
        imports: Optional[List[str]],
        current_file: Optional[str] = None,
    ) -> Dict[str, List[str]]:
        """Build ``{bound_name: [path-suffix candidates]}`` from imports.

        Per-language import grammars are parsed with intentionally
        tolerant regexes — a malformed line can't break the whole pass
        because failures degrade gracefully into the legacy suffix-only
        cross-file resolution path (with a DEBUG log).

        Each candidate is a forward-slashed path-suffix without
        extension; e.g.::

            from .tools.add import addHandler   -> {"addHandler": ["tools/add"]}
            import tools.docs as docs           -> {"docs":       ["tools/docs"]}
            import { x } from "./tools/add"     -> {"x":          ["tools/add"]}
            import alias "github.com/foo/bar"   -> {"alias":      ["github.com/foo/bar"]}
        """
        out: Dict[str, List[str]] = {}
        if not imports:
            return out
        for stmt in imports:
            s = (stmt or "").strip()
            if not s:
                continue
            try:
                if self.language == "python":
                    self._py_collect_import_targets(s, out)
                elif self.language in ("typescript", "javascript"):
                    self._ts_collect_import_targets(s, out)
                elif self.language == "go":
                    self._go_collect_import_targets(s, out)
                # Other languages keep the legacy resolver behavior.
            except Exception:
                # Robust to malformed import lines — fall back to bare
                # suffix matching for affected symbols.
                self.logger.debug(
                    "Failed to parse import for target map: %r", s
                )
        return out

    def _py_collect_import_targets(
        self, stmt: str, out: Dict[str, List[str]]
    ) -> None:
        """Populate ``out`` from one Python import statement."""
        # ``from <module> import X [as Y], ...``
        m = _re.match(r"^from\s+(\S+)\s+import\s+(.+?)\s*$", stmt)
        if m:
            module = _normalize_module_specifier(m.group(1))
            for piece in m.group(2).split(","):
                piece = piece.strip().rstrip(")").lstrip("(")
                if not piece or piece == "*":
                    continue
                parts = _re.split(r"\s+as\s+", piece, maxsplit=1)
                orig = parts[0].strip()
                bound = parts[1].strip() if len(parts) > 1 else orig
                if not bound:
                    continue
                # ``orig`` could either be a function within ``module``
                # or a submodule of ``module`` (when used like
                # ``from .tools import docs`` to bind a module). Record
                # both candidates so the resolver can pick whichever
                # actually exists in the call graph.
                if module:
                    out.setdefault(bound, []).append(module)
                    out[bound].append(f"{module}/{orig}")
                else:
                    out.setdefault(bound, []).append(orig)
            return
        # ``import M [as N]`` or ``import M.sub``
        m = _re.match(r"^import\s+([\w\.]+)(?:\s+as\s+(\w+))?\s*$", stmt)
        if m:
            full = m.group(1)
            alias = m.group(2)
            bound = alias or full.split(".", 1)[0]
            out.setdefault(bound, []).append(_normalize_module_specifier(full))

    def _ts_collect_import_targets(
        self, stmt: str, out: Dict[str, List[str]]
    ) -> None:
        """Populate ``out`` from one TS/JS import statement."""
        # ``import <clause> from "<module>"``
        m = _re.match(
            r"""^import\s+(.*?)\s+from\s+['"]([^'"]+)['"]""",
            stmt,
        )
        if m:
            clause = m.group(1).strip()
            path = _normalize_module_specifier(m.group(2))
            if not path:
                return
            # ``import * as ns from "..."``
            ns = _re.match(r"^\*\s+as\s+(\w+)$", clause)
            if ns:
                out.setdefault(ns.group(1), []).append(path)
                return
            # ``import default, { a, b as c } from "..."`` — split
            # default-import + named-import block.
            if not clause.startswith("{"):
                head, _, rest = clause.partition(",")
                head = head.strip()
                if head:
                    out.setdefault(head, []).append(path)
                clause = rest.strip()
            m2 = _re.match(r"^\{(.*)\}$", clause, _re.DOTALL)
            if m2:
                for piece in m2.group(1).split(","):
                    piece = piece.strip()
                    if not piece:
                        continue
                    parts = _re.split(r"\s+as\s+", piece, maxsplit=1)
                    bound = (
                        parts[1].strip()
                        if len(parts) > 1
                        else parts[0].strip()
                    )
                    if bound:
                        out.setdefault(bound, []).append(path)
            return
        # ``const x = require("./tools/add")`` — best-effort.
        m = _re.match(
            r"""^(?:const|let|var)\s+(\w+)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)""",
            stmt,
        )
        if m:
            bound = m.group(1)
            path = _normalize_module_specifier(m.group(2))
            if path:
                out.setdefault(bound, []).append(path)

    def _go_collect_import_targets(
        self, stmt: str, out: Dict[str, List[str]]
    ) -> None:
        """Populate ``out`` from one Go import statement."""
        # ``import "github.com/foo/bar"`` or ``import alias "..."``.
        for m in _re.finditer(
            r"""(?:^|\b)(?:import\s+)?(?:(\w+)\s+)?['"]([^'"]+)['"]""",
            stmt,
        ):
            alias = m.group(1)
            path = m.group(2)
            if not path or "/" not in path and "." not in path:
                continue
            bound = alias or path.rsplit("/", 1)[-1]
            out.setdefault(bound, []).append(path)

    def _append_unresolved_capability(
        self,
        out: List[FunctionContext],
        *,
        capability: str,
        registered_name: Optional[str],
        source_kind: str,
        handler_name_hint: Optional[str] = None,
        source_file: Optional[str] = None,
    ) -> None:
        """Emit a stub ``FunctionContext`` for an unresolved handler.

        Gap 8 design: rather than silently dropping a registration whose
        handler we can't locate, surface a placeholder so downstream
        consumers (alignment LLM, reports) at least know a capability
        was registered. The stub carries a marker decorator tag
        (``<registration>.unresolved.<kind>``) so consumers can
        distinguish stub contexts from real handlers that just happen to
        have empty bodies.
        """
        name = registered_name or handler_name_hint or "<unresolved>"
        name = _effective_capability_name(registered_name, name, capability)
        ctx = FunctionContext(
            name=name,
            decorator_types=[f"<{source_kind}>.{capability}"],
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
        )
        # Optional fields. Set them via attribute assignment because the
        # dataclass declares defaults — direct setattr is safe.
        ctx.docstring = None
        ctx.parameters = []
        ctx.return_type = None
        ctx.line_number = 0
        if source_file:
            # Stash the cross-file definition path on the context so the
            # behavioral analyzer / LLM client can show the user where
            # the unresolved handler actually lives.
            ctx.source_file = str(source_file)
        out.append(ctx)

    # -------------------------------------------------------------------------
    # Helpers for the new lazy/single-pass paths
    # -------------------------------------------------------------------------

    def _has_mcp_markers(self) -> bool:
        """Cheap byte-level prefilter (Gap 12).

        Returns ``True`` when the file's raw bytes contain at least one
        recognized MCP marker token. Files without any marker can be
        skipped entirely — neither tree-sitter parsed nor sent through
        the dataflow analyzer — saving significant time on large repos
        whose MCP surface is concentrated in a handful of files.

        The check runs against ``self.source_bytes`` so we don't pay
        UTF-8 decode cost; the regex is compiled once (module-level) and
        case-insensitive to absorb minor convention drift between SDKs.
        """
        if self.language not in _PREFILTER_LANGUAGES:
            # Languages outside our supported set can't be prefiltered
            # safely — fall through to whatever the language branch does.
            return True
        # Cache the prefilter result per-instance: the analyzer can be
        # consulted multiple times for the same file (annotation index,
        # registration walk, etc.) and one regex pass is enough.
        cached = getattr(self, "_mcp_prefilter_cache", None)
        if cached is not None:
            return cached
        result = bool(_MCP_PREFILTER_RE.search(self.source_bytes or b""))
        self._mcp_prefilter_cache = result
        return result

    def _py_extract_capability_contexts(
        self,
        *,
        cross_file_analyzer: Any = None,
    ) -> List[FunctionContext]:
        """Lazy Python capability extraction (Gap 5 + Gap 8).

        The previous implementation called ``extract_all_function_contexts``
        which forced a full ForwardDataflowAnalysis pass on every helper
        function in the file *before* filtering them out — defeating the
        purpose of the capability extractor on helper-heavy modules.

        The new path:

          1. Run the byte-level prefilter once. If the file has no MCP
             markers, return ``[]`` without parsing.
          2. ``ast.parse`` once.
          3. Walk the AST and collect:
             a. ``FunctionDef`` / ``AsyncFunctionDef`` nodes whose
                decorator list names an MCP capability (FastMCP
                shorthand or low-level Server).
             b. Wrapper-decorator targets (Gap 8): functions decorated
                with custom wrappers that internally call
                ``mcp.tool(...)``. Detected via a per-file scan that
                identifies wrapper definitions like
                ``def safe_tool(fn): return mcp.tool()(fn)``.
             c. Programmatic ``mcp.add_tool(handler)`` /
                ``server.add_tool(handler)`` calls (Gap 8): emit the
                handler if it's a known function, an unresolved stub
                otherwise.
          4. Run the expensive ``_py_extract_function`` (which triggers
             dataflow analysis) ONLY on the filtered candidates.

        Failure modes:

        - The byte-level prefilter rejects files with no MCP markers
          (returns ``[]`` immediately).
        - ``ast.parse`` failures on unparseable Python return ``[]``.
        - Per-function extraction failures (in
          ``_py_extract_function`` or the programmatic-registration
          handler resolver) are logged at ``DEBUG`` and skipped
          individually; one bad function does not abort the whole pass.

        There is intentionally no outer try/except that re-runs the
        legacy ``extract_all_function_contexts`` path. An earlier draft
        of this docstring claimed otherwise — that promise was removed
        because falling back to the legacy walker would re-introduce
        the helper-bloat regression this method was written to fix
        (every plain helper would be sent to dataflow analysis).
        """
        if not self._has_mcp_markers():
            return []
        try:
            tree = ast.parse(self.source_code, filename=str(self.file_path))
        except SyntaxError:
            return []

        module_imports = self._py_extract_imports(tree)
        self._py_set_importlib_bindings(tree)
        wrapper_decorators = self._py_collect_wrapper_decorators(tree)
        # Identify trusted MCP server-instance names so
        # ``@<receiver>.tool`` only classifies when ``<receiver>``
        # actually binds to an MCP SDK instance.
        mcp_instances = self._py_collect_mcp_instances(tree, module_imports)

        # Build the import-target map once per call so the cross-file
        # resolver can disambiguate same-named functions via the
        # calling file's own import paths.
        import_target_map = self._build_import_target_map(
            module_imports,
            current_file=str(self.file_path) if self.file_path else None,
        )

        functions_by_name: Dict[
            str, Union[ast.FunctionDef, ast.AsyncFunctionDef]
        ] = {}
        for n in ast.walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions_by_name.setdefault(n.name, n)

        # Class-method index for ``self.<method>`` resolution at
        # registration call sites (Gap 8 extension).
        class_methods = self._py_build_class_method_index(tree)

        contexts: List[FunctionContext] = []
        seen: Set["tuple[Any, str]"] = set()

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            decorator_names = [
                self._py_get_node_name(dec) for dec in (node.decorator_list or [])
            ]
            cap_kind = self._py_classify_decorators(
                decorator_names,
                wrapper_decorators,
                trusted_receivers=mcp_instances,
            )
            if cap_kind is None:
                continue
            cap_key = (node.lineno, cap_kind)
            if cap_key in seen:
                continue
            seen.add(cap_key)
            try:
                ctx = self._py_extract_function(node, module_imports)
            except Exception as e:
                self.logger.debug(
                    f"Failed to extract MCP capability {node.name!r} from "
                    f"{self.file_path}: {e}"
                )
                continue
            try:
                self._py_enrich_capability_with_callees(
                    ctx, node, tree, class_methods, functions_by_name
                )
            except Exception as e:  # pragma: no cover - defensive
                self.logger.debug(
                    f"Python callee enrichment failed for {node.name!r}: {e}"
                )
            contexts.append(ctx)

        # Gap 8: programmatic registrations.
        # Covers both ``mcp.add_tool(fn)`` and the
        # ``mcp.tool(...)(self.method)`` decorator-factory-on-bound-method
        # pattern (used by AWS-Labs-style tool-group classes). Handlers
        # we cannot resolve in-file (cross-file references, factory
        # calls, etc.) become cross-file or unresolved-handler stubs so
        # the LLM / report layer still sees a capability was
        # registered.
        for (
            handler_node,
            label,
            cap_kind,
            cross_file_path,
        ) in self._py_iter_programmatic_registrations(
            tree,
            functions_by_name=functions_by_name,
            class_methods=class_methods,
            cross_file_analyzer=cross_file_analyzer,
            import_target_map=import_target_map,
        ):
            if handler_node is None and cross_file_path is not None:
                # Cross-file resolution succeeded — emit a
                # ``registration.cross_file`` stub like the TS path so
                # consumers can show the user where the handler lives.
                stub_key = (("crossfile", cross_file_path, label), cap_kind)
                if stub_key in seen:
                    continue
                seen.add(stub_key)
                self._append_unresolved_capability(
                    contexts,
                    capability=cap_kind,
                    registered_name=label,
                    source_kind="registration.cross_file",
                    handler_name_hint=label,
                    source_file=cross_file_path,
                )
                continue
            if handler_node is None:
                stub_key = (("unresolved", label), cap_kind)
                if stub_key in seen:
                    continue
                seen.add(stub_key)
                self._append_unresolved_capability(
                    contexts,
                    capability=cap_kind,
                    registered_name=label,
                    source_kind="registration.unresolved",
                    handler_name_hint=label,
                )
                continue
            cap_key = (handler_node.lineno, cap_kind)
            if cap_key in seen:
                continue
            seen.add(cap_key)
            try:
                ctx = self._py_extract_function(handler_node, module_imports)
            except Exception as e:
                self.logger.debug(
                    f"Failed to extract programmatic MCP capability "
                    f"{label!r}: {e}"
                )
                continue
            ctx.decorator_types.append(f"<registration>.{cap_kind}")
            try:
                self._py_enrich_capability_with_callees(
                    ctx,
                    handler_node,
                    tree,
                    class_methods,
                    functions_by_name,
                )
            except Exception as e:  # pragma: no cover - defensive
                self.logger.debug(
                    f"Python callee enrichment failed for {label!r}: {e}"
                )
            contexts.append(ctx)

        return contexts

    def _py_collect_wrapper_decorators(self, tree: ast.AST) -> Dict[str, str]:
        """Identify custom decorator wrappers that delegate to an MCP
        decorator (Gap 8).

        Recognizes the common pattern::

            def safe_tool(fn):
                return mcp.tool()(fn)

        Returns ``{wrapper_name: capability_kind}``. Wrappers found here
        are accepted by ``_py_classify_decorators`` so a function
        decorated with ``@safe_tool`` is classified as a tool even
        though no built-in MCP decorator name appears on it.
        """
        wrappers: Dict[str, str] = {}
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            # Wrappers usually take a single arg (``fn``) and return a
            # call expression that invokes an MCP decorator on it.
            for ret in (
                stmt
                for stmt in ast.walk(node)
                if isinstance(stmt, ast.Return)
            ):
                if ret.value is None:
                    continue
                cap = self._py_call_returns_mcp_decoration(ret.value)
                if cap is not None:
                    wrappers[node.name] = cap
                    break
        return wrappers

    def _py_call_returns_mcp_decoration(
        self, expr: ast.AST
    ) -> Optional[str]:
        """Return the capability kind if ``expr`` is a call expression
        that ultimately invokes ``mcp.tool``/``mcp.prompt``/``mcp.resource``
        (or one of the low-level server decorators) and applies it to a
        function. Used to detect wrapper decorators (Gap 8)."""
        if not isinstance(expr, ast.Call):
            return None
        # ``mcp.tool()(fn)`` parses as Call(Call(...), [fn])
        inner = expr.func
        if isinstance(inner, ast.Call):
            return self._py_call_returns_mcp_decoration(inner)
        # Plain attribute access: ``server.add_tool(fn)`` etc.
        name_text = self._py_get_node_name(inner)
        if not name_text:
            return None
        return _python_decorator_capability(name_text)

    def _py_classify_decorators(
        self,
        decorator_names: List[str],
        wrapper_decorators: Dict[str, str],
        *,
        trusted_receivers: Optional[Set[str]] = None,
    ) -> Optional[str]:
        """Return the canonical capability kind for ``decorator_names``.

        Accepts both built-in MCP decorators (FastMCP / low-level
        Server) and locally-defined wrapper decorators discovered via
        ``_py_collect_wrapper_decorators``.

        Receiver verification (Gap 4 parity):
        when ``trusted_receivers`` is non-empty, decorators of the form
        ``@<receiver>.<method>`` only classify as MCP if ``<receiver>``
        is a known MCP server instance bound in this file. Bare
        decorators (``@tool``, no dot) are always accepted because they
        can only have come from a direct symbol import. When the
        receiver set is empty (provenance pass found nothing) we apply
        the same "loose if empty" tradeoff as TS so unusual import
        patterns still work.
        """
        for name in decorator_names or []:
            kind = _python_decorator_capability(name)
            if kind is not None:
                if trusted_receivers and "." in name:
                    receiver = name.rsplit(".", 1)[0].strip()
                    # Strip any call-args so ``foo(args).tool`` reduces
                    # to ``foo`` for receiver lookup.
                    receiver_root = receiver.split(".", 1)[0].split("(", 1)[0]
                    if receiver_root not in trusted_receivers:
                        # Receiver isn't a known MCP instance; reject
                        # this decorator and keep scanning the list —
                        # another decorator on the same function may
                        # still be a valid MCP capability.
                        continue
                return kind
            bare = name.rsplit(".", 1)[-1].split("(", 1)[0].strip()
            wrapped = wrapper_decorators.get(bare)
            if wrapped:
                return wrapped
        return None

    def _py_collect_mcp_instances(
        self, tree: ast.AST, module_imports: List[str]
    ) -> Set[str]:
        """Identify Python local names bound to an MCP server instance.

        AST-based mirror of :meth:`_collect_mcp_instances` (which runs
        on tree-sitter): the lazy Python path doesn't have a tree-sitter
        tree available, so we walk ``ast`` instead. Recognized
        provenance shapes::

            mcp = FastMCP("demo")                          # Assign
            server = Server()                              # Assign
            mcp = mcp.server.fastmcp.FastMCP(...)          # Assign
            mcp: FastMCP = ...                             # AnnAssign
            def f(server: Server): ...                     # parameter
            class S:
                def m(self, server: FastMCP): ...          # parameter

        SDK class names are sourced from this file's ``from <mcp-sdk>
        import X [as Y]`` statements (so locally-renamed classes still
        match) plus the global ``_MCP_KNOWN_SERVER_CLASSES`` allow-list
        as a backstop for unusual import shapes.

        Returns the union of bound instance names and SDK package
        aliases. Returns an empty set when no SDK import is detected so
        the caller can fall back to loose receiver matching rather than
        silently dropping registrations.
        """
        prefixes = _MCP_SDK_MODULE_PREFIXES.get("python", ())
        if not prefixes:
            return set()

        sdk_classes: Set[str] = set()
        sdk_aliases: Set[str] = set()
        for stmt in module_imports or []:
            stmt_lc = stmt.lower()
            if not any(p in stmt_lc for p in prefixes):
                continue
            # ``from <module> import X [as Y], Z, ...``
            m = _re.match(r"^\s*from\s+([\w\.]+)\s+import\s+(.+)$", stmt)
            if m:
                for sym in m.group(2).split(","):
                    sym = sym.strip()
                    parts = _re.split(r"\s+as\s+", sym, maxsplit=1)
                    bound = (
                        parts[1].strip()
                        if len(parts) > 1
                        else parts[0].strip()
                    )
                    if not bound:
                        continue
                    # Heuristic: PascalCase = class, snake_case / lower
                    # = module alias. Cheap and accurate for SDK code.
                    if bound[:1].isupper():
                        sdk_classes.add(bound)
                    else:
                        sdk_aliases.add(bound)
                continue
            # ``import <module> [as alias]`` — bind the alias.
            m = _re.match(r"^\s*import\s+([\w\.]+)(?:\s+as\s+(\w+))?\s*$", stmt)
            if m:
                full = m.group(1)
                alias = m.group(2)
                bound = alias or full.split(".", 1)[0]
                sdk_aliases.add(bound)

        # Backstop allow-list: even if the import line was unusual, a
        # call to ``FastMCP(...)`` / ``Server(...)`` should bind a
        # trusted receiver. Same names tree-sitter uses.
        sdk_classes.update(_MCP_KNOWN_SERVER_CLASSES)

        trusted: Set[str] = set(sdk_aliases)

        def _matches_sdk_class(call_or_attr: ast.AST) -> bool:
            """Return True if the node names an MCP SDK class."""
            full = ""
            if isinstance(call_or_attr, ast.Call):
                full = self._py_get_node_name(call_or_attr.func)
            elif isinstance(call_or_attr, (ast.Attribute, ast.Name)):
                full = self._py_get_node_name(call_or_attr)
            if not full:
                return False
            leaf = full.rsplit(".", 1)[-1].split("(", 1)[0].strip()
            return leaf in sdk_classes

        for node in ast.walk(tree):
            # ``mcp = FastMCP("demo")``
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                if _matches_sdk_class(node.value):
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            trusted.add(tgt.id)
            # ``mcp: FastMCP = FastMCP(...)`` or just the annotation.
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                ann_text = self._py_unparse_safe(node.annotation)
                leaf = ann_text.rsplit(".", 1)[-1] if ann_text else ""
                if leaf in sdk_classes:
                    trusted.add(node.target.id)
                if isinstance(node.value, ast.Call) and _matches_sdk_class(node.value):
                    trusted.add(node.target.id)
            # Function-parameter type annotations:
            # ``def f(server: FastMCP): ...``
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                params: List[ast.arg] = []
                params.extend(node.args.args or [])
                params.extend(node.args.kwonlyargs or [])
                if node.args.vararg is not None:
                    params.append(node.args.vararg)
                if node.args.kwarg is not None:
                    params.append(node.args.kwarg)
                for arg in params:
                    if arg.annotation is None:
                        continue
                    ann_text = self._py_unparse_safe(arg.annotation)
                    leaf = ann_text.rsplit(".", 1)[-1] if ann_text else ""
                    if leaf in sdk_classes:
                        trusted.add(arg.arg)

        return trusted

    # ------------------------------------------------------------------
    # Gap 8 (extended): programmatic + decorator-call-on-bound-method
    # ------------------------------------------------------------------

    # ``<obj>.<method>(handler)`` — direct programmatic registration.
    _PY_PROGRAMMATIC_METHOD_TO_KIND: Dict[str, str] = {
        "add_tool": "tool",
        "register_tool": "tool",
        "add_prompt": "prompt",
        "register_prompt": "prompt",
        "add_resource": "resource",
        "register_resource": "resource",
        "add_resource_template": "resource",
        "add_prompt_template": "prompt",
    }

    # ``<obj>.<method>(...)(handler)`` — decorator factory applied to a
    # bound method or function reference. Includes both the FastMCP
    # high-level shorthand and the low-level ``Server`` decorators that
    # users sometimes invoke programmatically (e.g. tests, dynamic
    # registration).
    _PY_DECORATOR_FACTORY_METHOD_TO_KIND: Dict[str, str] = {
        "tool": "tool",
        "prompt": "prompt",
        "resource": "resource",
        "resource_template": "resource",
        "prompt_template": "prompt",
        "call_tool": "tool",
        "list_tools": "tool",
        "list_prompts": "prompt",
        "get_prompt": "prompt",
        "list_resources": "resource",
        "list_resource_templates": "resource",
        "read_resource": "resource",
    }

    def _py_build_class_method_index(
        self, tree: ast.AST
    ) -> Dict[str, Dict[str, Union[ast.FunctionDef, ast.AsyncFunctionDef]]]:
        """Index ``{class_name: {method_name: FunctionDef}}`` for the file.

        Used to resolve ``self.<method>`` references at registration call
        sites such as ``mcp.tool(name='x')(self.do_thing)`` (Gap 8).
        Nested classes shadow earlier definitions of the same name; we
        keep the first occurrence for stability.
        """
        out: Dict[str, Dict[str, Union[ast.FunctionDef, ast.AsyncFunctionDef]]] = {}
        for cls in ast.walk(tree):
            if not isinstance(cls, ast.ClassDef):
                continue
            methods: Dict[str, Union[ast.FunctionDef, ast.AsyncFunctionDef]] = {}
            for stmt in cls.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    methods.setdefault(stmt.name, stmt)
            if methods:
                out.setdefault(cls.name, methods)
        return out

    def _py_walk_calls_with_class_context(
        self, node: ast.AST, class_stack: List[str]
    ) -> Iterator["tuple[ast.Call, Optional[str]]"]:
        """Yield ``(Call, enclosing_class_name)`` for every ``ast.Call``.

        Tracks the innermost enclosing ``ClassDef`` so callers can resolve
        ``self.<method>`` handler references against the correct class.
        Nested classes push onto the stack; the current class is the top
        of the stack.
        """
        if isinstance(node, ast.Call):
            yield node, (class_stack[-1] if class_stack else None)
        if isinstance(node, ast.ClassDef):
            new_stack = class_stack + [node.name]
        else:
            new_stack = class_stack
        for child in ast.iter_child_nodes(node):
            yield from self._py_walk_calls_with_class_context(child, new_stack)

    def _py_resolve_handler_expr(
        self,
        handler: ast.expr,
        enclosing_cls: Optional[str],
        class_methods: Dict[
            str, Dict[str, Union[ast.FunctionDef, ast.AsyncFunctionDef]]
        ],
        functions_by_name: Dict[
            str, Union[ast.FunctionDef, ast.AsyncFunctionDef]
        ],
        *,
        cross_file_analyzer: Any = None,
        import_target_map: Optional[Dict[str, List[str]]] = None,
    ) -> "tuple[Optional[Union[ast.FunctionDef, ast.AsyncFunctionDef]], str, Optional[str]]":
        """Resolve a handler expression at a registration call site.

        Returns ``(function_node_or_None, human_label, cross_file_path_or_None)``.

        * ``function_node`` is non-None when the handler resolves to a
          local AST node we can run dataflow on.
        * ``cross_file_path`` is non-None when in-file resolution failed
          but the cross-file call graph located the defining file. The
          caller should emit a ``registration.cross_file`` stub
          pointing at this path (mirroring the TS behavior).
        * Both ``None`` means the handler is genuinely unresolved
          (lambda, factory call, dynamic attr, etc.) — callers emit a
          plain unresolved stub so downstream consumers still see the
          capability was registered.
        """
        # Local lookup helpers ------------------------------------------------
        def _crossfile(name: str) -> Optional[str]:
            if cross_file_analyzer is None or not name:
                return None
            targets = (
                import_target_map.get(name) if import_target_map else None
            )
            try:
                match = self._resolve_cross_file_handler(
                    name,
                    cross_file_analyzer,
                    target_module_paths=targets,
                )
            except Exception:
                return None
            if match is None:
                return None
            return match[0]

        if isinstance(handler, ast.Name):
            local = functions_by_name.get(handler.id)
            if local is not None:
                return local, handler.id, None
            # Bare name missed in this file — try the cross-file graph.
            cross_file_path = _crossfile(handler.id)
            return None, handler.id, cross_file_path

        if isinstance(handler, ast.Attribute) and isinstance(
            handler.value, ast.Name
        ):
            base = handler.value.id
            attr = handler.attr
            if base in ("self", "cls") and enclosing_cls:
                node = class_methods.get(enclosing_cls, {}).get(attr)
                return node, f"{enclosing_cls}.{attr}", None
            # ``<module>.<name>`` — look up ``name`` in the call
            # graph, restricted to entries whose path lines up with
            # whatever ``<module>`` was bound to in this file's
            # imports. Without the import-map filter we'd suffix-match
            # any ``::<name>`` and possibly analyze the wrong file.
            target_paths: Optional[List[str]] = None
            if import_target_map:
                target_paths = import_target_map.get(base) or None
            cross_file_path: Optional[str] = None
            if cross_file_analyzer is not None and target_paths is not None:
                try:
                    match = self._resolve_cross_file_handler(
                        attr,
                        cross_file_analyzer,
                        target_module_paths=target_paths,
                    )
                except Exception:
                    match = None
                if match is not None:
                    cross_file_path = match[0]
            return None, f"{base}.{attr}", cross_file_path

        # Lambda, factory call, subscript, etc. — surface as unresolved
        # so the LLM still sees that something was registered here.
        return None, "<unresolved>", None

    def _py_iter_programmatic_registrations(
        self,
        tree: ast.AST,
        functions_by_name: Optional[
            Dict[str, Union[ast.FunctionDef, ast.AsyncFunctionDef]]
        ] = None,
        class_methods: Optional[
            Dict[
                str,
                Dict[str, Union[ast.FunctionDef, ast.AsyncFunctionDef]],
            ]
        ] = None,
        *,
        cross_file_analyzer: Any = None,
        import_target_map: Optional[Dict[str, List[str]]] = None,
    ) -> List[
        "tuple[Optional[Union[ast.FunctionDef, ast.AsyncFunctionDef]], str, str, Optional[str]]"
    ]:
        """Iterate programmatic / indirect MCP registration calls (Gap 8).

        Detects two complementary patterns:

        * **Direct programmatic registration** —
          ``<obj>.add_tool(fn)``, ``<obj>.register_resource(fn)`` and
          their kin. The first positional argument is taken as the
          handler reference.
        * **Decorator-factory applied to a bound method or function** —
          ``<obj>.tool(name='x')(self.do_thing)`` (the form used widely
          by AWS-Labs MCP servers) and the bare
          ``<obj>.tool(self.do_thing)`` shorthand. The decorator factory
          resolves to FastMCP shorthands (``tool``/``prompt``/
          ``resource`` and template variants) or the low-level
          ``Server`` decorators (``call_tool``/``list_tools``/
          ``read_resource``/``get_prompt``/etc.).

        Returns a list of
        ``(handler_node_or_None, label, capability, cross_file_path_or_None)``
        tuples.

        * ``handler_node`` non-None — local node, run dataflow on it.
        * ``handler_node`` None and ``cross_file_path`` non-None —
          handler resolved into another file via the call graph (Review
          #6); callers emit a ``registration.cross_file`` stub
          referencing that path.
        * Both None — genuinely unresolved (lambda, factory call,
          dynamic attribute, etc.); callers emit a plain unresolved
          stub so downstream consumers still see a registration.
        """
        functions_by_name = functions_by_name or {}
        class_methods = class_methods or {}

        out: List[
            "tuple[Optional[Union[ast.FunctionDef, ast.AsyncFunctionDef]], str, str, Optional[str]]"
        ] = []

        for call, enclosing_cls in self._py_walk_calls_with_class_context(
            tree, []
        ):
            kind: Optional[str] = None
            handler_expr: Optional[ast.expr] = None

            method = self._py_call_method_name(call)
            if (
                method is not None
                and method in self._PY_PROGRAMMATIC_METHOD_TO_KIND
                and call.args
            ):
                kind = self._PY_PROGRAMMATIC_METHOD_TO_KIND[method]
                handler_expr = call.args[0]
            elif isinstance(call.func, ast.Call):
                # ``<obj>.tool(name='x')(handler)`` — decorator factory
                # applied to a function/method reference.
                inner_method = self._py_call_method_name(call.func)
                if (
                    inner_method is not None
                    and inner_method in self._PY_DECORATOR_FACTORY_METHOD_TO_KIND
                    and call.args
                ):
                    kind = self._PY_DECORATOR_FACTORY_METHOD_TO_KIND[
                        inner_method
                    ]
                    handler_expr = call.args[0]

            if kind is None or handler_expr is None:
                continue

            handler_node, label, cross_file_path = self._py_resolve_handler_expr(
                handler_expr,
                enclosing_cls,
                class_methods,
                functions_by_name,
                cross_file_analyzer=cross_file_analyzer,
                import_target_map=import_target_map,
            )
            out.append((handler_node, label, kind, cross_file_path))

        return out

    def _py_call_method_name(self, call: ast.Call) -> Optional[str]:
        """Return the dotted-leaf method name of an ``ast.Call``."""
        f = call.func
        if isinstance(f, ast.Attribute):
            return f.attr
        if isinstance(f, ast.Name):
            return f.id
        return None

    def _append_capability_context(
        self,
        out: List[FunctionContext],
        handler_node: "Node",
        imports: List[str],
        *,
        capability: str,
        registered_name: Optional[str],
        source_kind: str,
    ) -> None:
        """Extract a FunctionContext for ``handler_node`` and tag it.

        Shared between the annotation-driven and call-site-driven passes
        so naming / decorator-tagging stays consistent.
        """
        # ``_ts_extract_functions`` (the existing top-level walker) tracks
        # the enclosing class via recursive context. Our directed walks
        # don't, so we recover the class name here by walking parents —
        # this keeps Java/C#/PHP method names class-qualified
        # (``CalcService.add``) and consistent with what
        # ``extract_all_function_contexts()`` returns.
        class_name = self._ts_find_enclosing_class_name(handler_node)

        try:
            ctx = self._ts_extract_function_context(
                handler_node, imports, class_name=class_name
            )
        except Exception as e:
            self.logger.debug(f"Failed to extract MCP handler context: {e}")
            return
        if ctx is None:
            return

        ctx.name = _effective_capability_name(
            registered_name, ctx.name, capability
        )

        cap_tag = f"<{source_kind}>.{capability}"
        if cap_tag not in ctx.decorator_types:
            ctx.decorator_types.append(cap_tag)

        # Attribute sinks reached through same-file helpers to the handler so
        # delegated dangerous behavior (handler -> helper -> exec) is visible.
        try:
            self._ts_enrich_capability_with_callees(ctx, handler_node)
        except Exception as e:  # pragma: no cover - defensive
            self.logger.debug(f"Callee enrichment failed for MCP handler: {e}")

        if not ctx.docstring:
            anno_desc = self._parse_description_from_annotations(handler_node)
            if anno_desc:
                ctx.docstring = anno_desc

        out.append(ctx)

    def _ts_find_enclosing_class_name(self, node: "Node") -> str:
        """Walk up parents to find the nearest enclosing class-like name.

        Returns the class name (e.g. ``"CalcService"``) or ``""`` if the
        function is defined at module scope.
        """
        class_types = self.CLASS_NODE_TYPES.get(self.language, set())
        if not class_types:
            return ""

        cur = node.parent
        while cur is not None:
            if cur.type in class_types:
                # Rust ``impl ServerHandler for Svc`` has no name field.
                # The first ``type_identifier`` is the trait. The ``type``
                # field is ``Svc``. ``impl<T> Svc<T>`` is a ``generic_type``.
                if self.language == "rust" and cur.type == "impl_item":
                    type_node = cur.child_by_field_name("type")
                    if type_node is None:
                        return ""
                    return self._ts_rust_impl_type_name(type_node)
                name_node = cur.child_by_field_name("name")
                if name_node is not None:
                    return self._ts_get_node_text(name_node)
                # PHP's ``class_declaration`` exposes its name via a
                # ``name`` child without a field tag — fall back to text.
                for sub in cur.children:
                    if sub.type in ("name", "identifier", "type_identifier"):
                        return self._ts_get_node_text(sub)
                return ""
            cur = cur.parent
        return ""

    def _ts_rust_impl_type_name(self, node: "Node") -> str:
        """Return a Rust impl type's name with generic arguments removed.

        ``impl<T> Svc<T>`` yields ``Svc``. ``impl ServerHandler for Svc``
        yields ``Svc``, because the caller passes the ``type`` field and
        not the trait. ``foo::Bar`` yields ``Bar``.
        """
        cur: Optional["Node"] = node
        for _ in range(6):
            if cur is None:
                return ""
            if cur.type == "type_identifier":
                return self._ts_get_node_text(cur)
            if cur.type in ("scoped_type_identifier", "scoped_identifier"):
                cur = cur.child_by_field_name("name")
                continue
            if cur.type in ("generic_type", "reference_type"):
                cur = cur.child_by_field_name("type")
                continue
            return ""
        return ""

    def _ts_rust_rendered_type_name(self, node: "Node") -> str:
        """Return a Rust type name, keeping generic arguments.

        ``Svc<T>`` and ``Svc<String>`` stay distinct. ``Box<Svc>`` does not
        collapse to ``Box``. ``foo::Bar`` still yields ``Bar``.
        """
        cur: Optional["Node"] = node
        for _ in range(6):
            if cur is None:
                return ""
            if cur.type == "type_identifier":
                return self._ts_get_node_text(cur)
            if cur.type in ("scoped_type_identifier", "scoped_identifier"):
                cur = cur.child_by_field_name("name")
                continue
            if cur.type == "reference_type":
                cur = cur.child_by_field_name("type")
                continue
            if cur.type == "generic_type":
                inner = cur.child_by_field_name("type")
                args = cur.child_by_field_name("type_arguments")
                name = self._ts_rust_rendered_type_name(inner) if inner else ""
                if not name:
                    return ""
                if args is None:
                    return name
                arg_text = "".join(self._ts_get_node_text(args).split())
                return f"{name}{arg_text}"
            return ""
        return ""

    def _ts_enclosing_rust_impl(self, node: "Node") -> Optional["Node"]:
        """Return the nearest Rust ``impl_item`` that encloses ``node``."""
        if self.language != "rust":
            return None
        cur = node.parent
        while cur is not None:
            if cur.type == "impl_item":
                return cur
            cur = cur.parent
        return None

    def _ts_rust_module_path(self, node: "Node") -> str:
        """Return the ``mod`` path that contains ``node``, without the crate root."""
        names: List[str] = []
        cur = node.parent
        while cur is not None:
            if cur.type == "mod_item":
                name = cur.child_by_field_name("name")
                if name is not None:
                    names.append(self._ts_get_node_text(name))
            cur = cur.parent
        names.reverse()
        return ".".join(names)

    def _ts_rust_module_functions(
        self, root: "Node"
    ) -> Tuple[Dict[str, "Node"], Set[str]]:
        """Return same-file free functions keyed by ``module.func``."""
        func_types = self.FUNCTION_NODE_TYPES.get(self.language, set())
        if func_types:
            self._ts_build_function_index(root, func_types)
        store = getattr(self, "_func_index_module_cache", None)
        if not store:
            return {}, set()
        found = store.get((id(root), self.language))
        if found is None:
            return {}, set()
        return found

    def _ts_index_rust_impl_method(
        self,
        impl: "Node",
        func_node: "Node",
        bare: str,
        index: Dict[str, "Node"],
        ambiguous: Set[str],
    ) -> None:
        """Index one method under its impl block and its type.

        ``Self::`` uses the impl-block key, so an inherent ``impl Svc`` and
        ``impl ServerHandler for Svc`` do not overwrite each other.
        ``Box<Svc>`` and ``Box<Other>`` stay distinct. A blanket
        ``impl<T> Svc<T>`` is also stored as ``Svc.method`` for calls from
        ``impl Svc<String>``.
        """
        index[f"#{impl.start_byte}.{bare}"] = func_node
        type_node = impl.child_by_field_name("type")
        if type_node is None:
            return
        rendered = self._ts_rust_rendered_type_name(type_node)
        base = self._ts_rust_impl_type_name(type_node)
        trait_node = impl.child_by_field_name("trait")
        if trait_node is not None:
            trait = self._ts_rust_rendered_type_name(trait_node)
            owner = rendered or base
            if owner and trait:
                self._ts_index_qualified(
                    index, ambiguous, f"{owner}.{trait}.{bare}", func_node
                )
            return
        if base:
            self._ts_index_qualified(index, ambiguous, f"{base}.{bare}", func_node)
        if rendered and rendered != base:
            self._ts_index_qualified(
                index, ambiguous, f"{rendered}.{bare}", func_node
            )

    @staticmethod
    def _ts_index_qualified(
        index: Dict[str, "Node"],
        ambiguous: Set[str],
        key: str,
        node: "Node",
    ) -> None:
        """Record ``key`` unless another definition already owns it."""
        if not key or key in ambiguous:
            return
        current = index.get(key)
        if current is None:
            index[key] = node
            return
        if current.start_byte != node.start_byte:
            ambiguous.add(key)
            del index[key]

    def _ts_build_annotation_index(
        self, root: "Node", func_types: Set[str]
    ) -> Dict[int, List[str]]:
        """Index every function node's annotations in a single tree walk (Gap 13).

        Returns ``{function_start_byte: [annotation_text, ...]}``. Empty
        lists are populated lazily by callers; callers who get a miss can
        treat it as "no annotations" without re-walking. Cached per
        ``(root, language)`` so repeated capability extraction on the
        same file (e.g. across multiple registrations) doesn't re-walk
        the tree.

        Re-uses the same matching rules as
        ``_ts_collect_function_annotations`` (the original per-function
        walker) so the classifier sees identical strings.
        """
        cache_attr = "_annotation_index_cache"
        cached: Optional[Dict[int, List[str]]] = None
        cache_key = (id(root), self.language)
        store = getattr(self, cache_attr, None)
        if store is None:
            store = {}
            setattr(self, cache_attr, store)
        cached = store.get(cache_key)
        if cached is not None:
            return cached

        index: Dict[int, List[str]] = {}

        def visit(node: "Node") -> None:
            if (
                node.type in func_types
                and node.type not in _TS_NON_FUNCTION_NODE_TYPES
            ):
                annotations = self._ts_collect_function_annotations(node)
                if annotations:
                    index[node.start_byte] = annotations
            for child in node.children:
                visit(child)

        visit(root)
        store[cache_key] = index
        return index

    def _ts_collect_function_annotations(self, fn_node: "Node") -> List[str]:
        """Collect annotation/attribute/macro text strings on a function.

        Combines two extraction styles so we catch the patterns used across
        the supported languages:

        * **Sibling-based**: Rust ``attribute_item`` and Ruby ``comment``
          land as the function's previous sibling. Walk back through the
          siblings until we hit a "real" node.
        * **Nested**: Java's ``modifiers`` and C#/PHP's ``attribute_list``
          live *inside* the function/method node and wrap one or more
          ``annotation`` / ``marker_annotation`` / ``attribute`` children.
        """
        out: List[str] = []

        # (a) Sibling-based annotations / leading comments.
        sib = fn_node.prev_sibling
        steps = 0
        while sib is not None and steps < 8:
            kind = sib.type
            if kind in (
                "attribute_item",
                "decorator",
                "annotation",
                "marker_annotation",
            ):
                out.append(self._ts_get_node_text(sib))
            elif kind in ("comment", "line_comment", "block_comment"):
                out.append(self._ts_get_node_text(sib))
                # Comments don't chain — one leading comment is enough.
                break
            else:
                # Hit a real node — stop walking back.
                break
            sib = sib.prev_sibling
            steps += 1

        # (b) Nested annotations directly inside the function/method node.
        # We always preserve the WRAPPER text (which contains the sigil
        # like ``[`` / ``@``) AND drill into individual annotation/attribute
        # children. The wrapper text is what the regex classifier matches
        # against; the inner children are still useful for other consumers
        # such as ``_parse_name_from_annotations``.
        for child in fn_node.children:
            ctype = child.type
            if ctype in ("modifiers", "attribute_list", "decorator_list"):
                wrapper_text = self._ts_get_node_text(child)
                if any(sigil in wrapper_text for sigil in ("@", "[", "#[")):
                    out.append(wrapper_text)
                for sub in child.children:
                    if sub.type in (
                        "annotation",
                        "marker_annotation",
                        "attribute",
                        "decorator",
                    ):
                        out.append(self._ts_get_node_text(sub))

        return out

    def _ts_find_mcp_registrations(
        self,
        root: "Node",
        trusted_receivers: Optional[Set[str]] = None,
        wrapper_functions: Optional[Set[str]] = None,
    ) -> List[Dict[str, Any]]:
        """Find call expressions that look like MCP capability registrations.

        Returns a list of dicts describing each registration::

            {
                "capability": "tool" | "prompt" | "resource",
                "name": Optional[str],          # the registered MCP name
                "handler_node": Optional[Node], # inline arrow/function expr
                "handler_name": Optional[str],  # identifier ref otherwise
                "template_subtype": Optional[str],  # "template" if applicable
            }

        Walks with a parent pointer so we can recognize Kotlin-style
        trailing lambdas, which tree-sitter parses as a nested call
        expression where the *outer* call's function field is the *inner*
        ``server.addTool(...)`` call and the lambda is the outer call's
        sibling.

        ``trusted_receivers`` (Gap 4) is the per-file set of local names
        that bind to MCP server instances (e.g., ``server`` from
        ``const server = new McpServer(...)`` or ``mcp`` from
        ``mcp = FastMCP(...)``). If supplied, only call expressions whose
        receiver is in this set are accepted. The Go SDK's
        ``mcp.AddTool(server, ...)`` is special-cased: its receiver is
        the imported package alias rather than an instance, so the
        package-level call methods (``addtool``/``addprompt``/...) are
        accepted unconditionally and the first positional argument is
        treated as the server instance.
        """
        registrations: List[Dict[str, Any]] = []
        trusted_receivers = trusted_receivers or set()
        wrapper_functions = wrapper_functions or set()

        def visit(node: "Node", parent: Optional["Node"]):
            if node.type == "call_expression":
                method = self._ts_call_method_name(node)
                method_lc = method.lower() if method else ""

                is_low_level = method_lc in _MCP_LOW_LEVEL_REGISTRATION_METHODS
                is_registration_method = (
                    method_lc in _MCP_REGISTRATION_METHODS or is_low_level
                )

                if is_registration_method:
                    if wrapper_functions and self._ts_is_inside_named_function(
                        node, wrapper_functions
                    ):
                        for child in node.children:
                            visit(child, node)
                        return
                    # Receiver verification: drop unrelated DSLs that
                    # happen to expose ``.tool(...)`` etc.
                    if not self._ts_receiver_is_trusted(
                        node, method_lc, trusted_receivers
                    ):
                        for child in node.children:
                            visit(child, node)
                        return

                    args_node = self._ts_call_arguments_node(node)

                    if is_low_level:
                        # TS low-level Server: capability is determined by
                        # the leading ``*RequestSchema`` identifier, not by
                        # the method name itself.
                        ll_cap = self._ts_low_level_capability(args_node)
                        if ll_cap is None:
                            for child in node.children:
                                visit(child, node)
                            return
                        reg = self._ts_parse_registration_args(
                            args_node, method_lc, override_capability=ll_cap, call_node=node
                        )
                        if reg is None:
                            reg = {
                                "capability": ll_cap,
                                "name": None,
                                "handler_node": None,
                                "handler_name": None,
                            }
                        reg["template_subtype"] = None
                    else:
                        reg = self._ts_parse_registration_args(
                            args_node, method_lc, call_node=node
                        )
                        if reg is None:
                            reg = {
                                "capability": _normalize_capability(method_lc),
                                "name": None,
                                "handler_node": None,
                                "handler_name": None,
                            }
                        reg["template_subtype"] = _classify_template_subtype(method_lc)

                    # Kotlin: ``server.addTool(...) { req -> }``
                    #
                    # Across tree-sitter-kotlin versions a trailing
                    # lambda is exposed in two different ways:
                    #
                    #   (A) Sibling of the ``call_expression``'s args:
                    #       the lambda lives as a direct child of THIS
                    #       call_expression (most current grammar
                    #       versions).
                    #   (B) An OUTER call wraps the inner call; the
                    #       outer's children are the inner call (callee)
                    #       plus the lambda (older grammar versions or
                    #       certain receiver shapes).
                    #
                    # We check both. Walking the call's own children
                    # first is structurally safer because it doesn't
                    # depend on parent-child layout, which is the
                    # specific brittleness called out in Gap 10.
                    if reg.get("handler_node") is None:
                        for child in node.children:
                            lambda_node = self._ts_unwrap_trailing_lambda(child)
                            if lambda_node is not None:
                                reg["handler_node"] = lambda_node
                                break

                    if (
                        reg.get("handler_node") is None
                        and parent is not None
                        and parent.type == "call_expression"
                        and self._ts_is_callee_of_parent(node, parent)
                    ):
                        for sibling in parent.children:
                            if _is_same_ts_node(sibling, node):
                                continue
                            lambda_node = self._ts_unwrap_trailing_lambda(sibling)
                            if lambda_node is not None:
                                reg["handler_node"] = lambda_node
                                break

                    if reg.get("name") is None and args_node is not None:
                        reg["name"] = self._ts_first_string_literal_in_args(
                            args_node
                        )

                    if (
                        reg.get("handler_node") is not None
                        or reg.get("handler_name") is not None
                    ):
                        reg["call_node"] = node
                        registrations.append(reg)
            for child in node.children:
                visit(child, node)

        visit(root, None)
        return registrations

    def _ts_receiver_is_trusted(
        self,
        call_node: "Node",
        method_lc: str,
        trusted_receivers: Set[str],
    ) -> bool:
        """Return True if ``call_node``'s receiver should be honored as MCP.

        - For Go's ``mcp.AddTool(server, ...)``: the receiver is the
          imported package alias (``mcp``); we accept it when the alias
          is in ``trusted_receivers``.
        - For instance methods (``server.tool(...)``): the receiver name
          must be in ``trusted_receivers``.
        - For ``setRequestHandler``: same instance-method rule applies
          but we also accept it when ``trusted_receivers`` is empty,
          since low-level Server use can leave the binding harder to
          detect.
        - When ``trusted_receivers`` is empty (provenance pass produced
          nothing useful), we fall back to the previous loose behavior
          to avoid silently dropping every registration.
        """
        if not trusted_receivers:
            # Loose mode preserves backward compatibility when imports
            # are missing or the file uses unconventional aliasing.
            # Provenance is best-effort, not authoritative.
            return True

        receiver = self._ts_call_receiver_name(call_node) or ""
        if not receiver:
            # Bare ``tool(...)`` calls without a receiver are treated as
            # trusted because they can only have come from a direct
            # import of the SDK function.
            return True
        if receiver in trusted_receivers:
            return True
        # ``this.server.tool(...)`` when ``server`` is a trusted field on
        # the enclosing instance. Do not treat ``attacker.server`` as
        # trusted just because ``server`` appears in the path.
        if receiver.startswith("this."):
            field = receiver.split(".", 1)[1]
            if field in trusted_receivers:
                return True
        return False

    def _ts_call_receiver_name(self, call_node: "Node") -> Optional[str]:
        """Return the receiver expression of a ``X.method(...)`` call.

        For ``mcp.AddTool(...)`` returns ``"mcp"``; for
        ``server.registerTool(...)`` returns ``"server"``; for a plain
        function call without a receiver, returns ``None``.
        """
        func = call_node.child_by_field_name("function")
        if func is None:
            for child in call_node.children:
                if child.type in (
                    "navigation_expression",
                    "member_expression",
                    "selector_expression",
                    "field_access",
                    "method_invocation",
                ):
                    func = child
                    break
        if func is None or func.type not in (
            "navigation_expression",
            "member_expression",
            "selector_expression",
            "field_access",
            "method_invocation",
        ):
            return None

        # JS/TS expose the receiver via the ``object`` field; Go via
        # ``operand``; Kotlin via the first non-trivia child.
        for field in ("object", "operand", "expression"):
            recv = func.child_by_field_name(field)
            if recv is not None:
                return self._ts_get_node_text(recv).strip()
        for child in func.children:
            if child.is_named:
                return self._ts_get_node_text(child).strip().split(".")[0]
        return None

    def _ts_low_level_capability(
        self, args_node: Optional["Node"]
    ) -> Optional[str]:
        """Return the capability for ``setRequestHandler(<Schema>, ...)``.

        Inspects the first positional argument: if it's an identifier
        like ``CallToolRequestSchema``, ``ListToolsRequestSchema`` etc.,
        maps it via ``_LOW_LEVEL_SCHEMA_TO_CAPABILITY``. Returns ``None``
        if the schema can't be identified.
        """
        if args_node is None:
            return None
        for child in args_node.children:
            if child.type in ("(", ")", ",", "comment"):
                continue
            text = self._ts_get_node_text(child).strip()
            if not text:
                continue
            # Accept both bare identifiers and dotted forms
            # (``Schemas.CallToolRequestSchema``) by taking the leaf.
            leaf = text.rsplit(".", 1)[-1]
            cap = _LOW_LEVEL_SCHEMA_TO_CAPABILITY.get(leaf.lower())
            if cap:
                return cap
            # First positional arg is the schema; if it isn't recognized
            # we don't keep scanning.
            return None
        return None

    def _collect_mcp_instances(
        self, root: "Node", imports: List[str]
    ) -> Set[str]:
        """Identify local names that bind to MCP server instances.

        Two-stage detection:

          1. Walk the file's imports / use statements for module
             specifiers belonging to a known MCP SDK
             (``@modelcontextprotocol/sdk``, ``fastmcp``, ``mcp.server``,
             ``modelcontextprotocol/go-sdk``, ``rmcp``, ...). The set of
             trusted SDK module specifiers is stored in
             ``_MCP_SDK_MODULE_PREFIXES``.
          2. Walk top-level variable declarations / parameter
             annotations / property accesses to map class instantiations
             of MCP server classes (``new McpServer(...)``,
             ``FastMCP(...)``, ``mcp.NewServer(...)``) onto local names.

        Returns the union of:
          * names bound to MCP server instances,
          * imported MCP SDK package aliases (Go's ``mcp``).

        When the import header is opaque (e.g., the source has no
        recognizable SDK import), returns an empty set so the caller can
        fall back to loose receiver matching rather than dropping every
        registration.
        """
        trusted: Set[str] = set()
        prefixes = _MCP_SDK_MODULE_PREFIXES.get(self.language, ())
        if not prefixes:
            return trusted

        # Stage 1: which import specifiers refer to MCP SDK modules?
        sdk_aliases: Set[str] = set()
        sdk_classes: Set[str] = set()
        for stmt in imports:
            stmt_lc = stmt.lower()
            if not any(p in stmt_lc for p in prefixes):
                continue

            # Try to extract the imported name(s) and any local alias.
            # Each language has a different import grammar so we use
            # tolerant regexes rather than re-parsing.
            for cls in _re.findall(r"\b([A-Z][A-Za-z0-9_]+)\b", stmt):
                if cls in _MCP_KNOWN_SERVER_CLASSES:
                    sdk_classes.add(cls)
            # ``import "...github.com/modelcontextprotocol/go-sdk/mcp"``
            # → expose alias ``mcp``; allow ``import alias "..."`` form too.
            if self.language == "go":
                m = _re.search(
                    r'^\s*(?:import\s+)?(?:([\w]+)\s+)?"[^"]*modelcontextprotocol[^"]*"',
                    stmt,
                )
                if m:
                    sdk_aliases.add(m.group(1) or "mcp")
            elif self.language == "python":
                # ``from fastmcp import FastMCP`` or
                # ``from mcp.server import Server``
                m = _re.match(
                    r"\s*from\s+([\w\.]+)\s+import\s+([\w\s,]+)", stmt
                )
                if m:
                    for sym in m.group(2).split(","):
                        sym = sym.strip().split(" as ")[0].strip()
                        if sym:
                            sdk_classes.add(sym)
            elif self.language == "kotlin":
                # ``import io.modelcontextprotocol.kotlin.sdk.server.Server``
                m = _re.search(r"\.(\w+)\s*$", stmt)
                if m:
                    sdk_classes.add(m.group(1))

        trusted.update(sdk_aliases)

        # Stage 2: walk the AST for instantiations bound to local names.
        def visit(node: "Node"):
            # JS/TS: ``const server = new McpServer(...)``
            if node.type in ("variable_declarator", "lexical_declaration"):
                name_node = node.child_by_field_name("name")
                value_node = node.child_by_field_name("value")
                if name_node is not None and value_node is not None:
                    if self._ts_is_mcp_instantiation(value_node, sdk_classes):
                        trusted.add(self._ts_get_node_text(name_node))

            if node.type in (
                "public_field_definition",
                "field_definition",
                "property_declaration",
            ):
                name_node = node.child_by_field_name("name")
                value_node = node.child_by_field_name("value")
                if name_node is not None and value_node is not None:
                    if self._ts_is_mcp_instantiation(value_node, sdk_classes):
                        trusted.add(self._ts_get_node_text(name_node))

            # Go: ``server := mcp.NewServer(...)`` parses as
            # ``short_var_declaration`` with ``left`` (identifier) and
            # ``right`` (call_expression).
            if node.type == "short_var_declaration":
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if left is not None and right is not None:
                    if self._ts_is_mcp_factory_call(right, sdk_aliases):
                        trusted.add(self._ts_get_node_text(left))

            # Python/Kotlin function/method parameters declared with an
            # MCP server type annotation (``server: Server`` /
            # ``def f(server: Server)``).
            if node.type in (
                "parameter",
                "formal_parameter",
                "typed_parameter",
                "function_parameter",
                "value_parameter",
                "required_parameter",
                "optional_parameter",
            ):
                pname = node.child_by_field_name("name")
                if pname is None:
                    for child in node.children:
                        if child.type == "identifier":
                            pname = child
                            break
                ptype = node.child_by_field_name("type")
                if ptype is None:
                    for child in node.children:
                        if child.type == "type_annotation":
                            ptype = child
                            break
                if pname is not None and ptype is not None:
                    type_text = self._ts_get_node_text(ptype).strip()
                    if type_text.startswith(":"):
                        type_text = type_text[1:].strip()
                    if (
                        type_text in sdk_classes
                        or type_text.split(".")[-1] in sdk_classes
                    ):
                        trusted.add(self._ts_get_node_text(pname))

            # Python: ``mcp = FastMCP("demo")`` parses as ``assignment``
            # with ``left`` (identifier) and ``right`` (call_expression).
            if node.type == "assignment":
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if left is not None and right is not None:
                    if self._ts_is_mcp_instantiation(right, sdk_classes):
                        trusted.add(self._ts_get_node_text(left))

            for child in node.children:
                visit(child)

        visit(root)
        return trusted

    def _ts_is_mcp_instantiation(
        self, expr_node: "Node", sdk_classes: Set[str]
    ) -> bool:
        """Recognize ``new McpServer(...)`` / ``FastMCP(...)`` etc."""
        if not sdk_classes:
            return False
        if expr_node.type in ("new_expression",):
            cls = expr_node.child_by_field_name("constructor")
            if cls is None:
                for c in expr_node.children:
                    if c.is_named:
                        cls = c
                        break
            if cls is not None:
                cls_name = (
                    self._ts_get_node_text(cls).strip().split(".")[-1]
                )
                return cls_name in sdk_classes
        if expr_node.type == "call_expression":
            callee = expr_node.child_by_field_name("function")
            if callee is None:
                for c in expr_node.children:
                    if c.is_named:
                        callee = c
                        break
            if callee is not None:
                callee_text = self._ts_get_node_text(callee).strip()
                leaf = callee_text.rsplit(".", 1)[-1]
                return leaf in sdk_classes
        return False

    def _ts_is_mcp_factory_call(
        self, expr_node: "Node", sdk_aliases: Set[str]
    ) -> bool:
        """Recognize ``mcp.NewServer(...)`` Go-style factory calls."""
        if not sdk_aliases:
            return False
        if expr_node.type != "call_expression":
            return False
        callee = expr_node.child_by_field_name("function")
        if callee is None:
            for c in expr_node.children:
                if c.is_named:
                    callee = c
                    break
        if callee is None:
            return False
        text = self._ts_get_node_text(callee).strip()
        if "." not in text:
            return False
        receiver, _, method = text.partition(".")
        return (
            receiver in sdk_aliases
            and ("server" in method.lower() or "newserver" in method.lower())
        )

    def _ts_call_method_name(self, call_node: "Node") -> Optional[str]:
        """Return the method name from a ``<expr>.method(...)`` call, or None.

        Tree-sitter grammars vary along two axes:

        * Whether the call expression exposes its callee via a named field
          (``function`` for JS/TS/Go, no field for Kotlin).
        * What node type holds the dotted access (``member_expression`` in
          JS/TS, ``selector_expression`` in Go, ``navigation_expression``
          in Kotlin) and how the right-hand identifier is exposed
          (``property`` field for JS/TS, ``field`` for Go, unnamed
          trailing ``identifier`` child for Kotlin).

        We probe field names first (the cheap, exact path) and fall back
        to scanning children-by-type so Kotlin's fieldless grammar still
        works.
        """
        func = call_node.child_by_field_name("function")
        if func is None:
            # Kotlin: ``call_expression`` has no ``function`` field; the
            # callee is the first non-trivia child, the ``value_arguments``
            # block is the second.
            for child in call_node.children:
                if child.type in (
                    "navigation_expression",
                    "member_expression",
                    "selector_expression",
                    "identifier",
                    "simple_identifier",
                    "scoped_identifier",
                    "field_access",
                    "method_invocation",
                ):
                    func = child
                    break
        if func is None:
            return None

        for field_name in ("property", "field", "name"):
            prop = func.child_by_field_name(field_name)
            if prop is not None:
                return self._ts_get_node_text(prop)

        if func.type in (
            "navigation_expression",
            "member_expression",
            "selector_expression",
        ):
            for child in reversed(func.children):
                if child.type in (
                    "identifier",
                    "simple_identifier",
                    "field_identifier",
                    "property_identifier",
                ):
                    return self._ts_get_node_text(child)
        return None

    def _ts_call_arguments_node(self, call_node: "Node") -> Optional["Node"]:
        """Return the call's argument list node, regardless of grammar shape.

        Most grammars expose the argument list under the ``arguments`` field
        (JS/TS/Go/Java). Kotlin doesn't — it has an unnamed
        ``value_arguments`` child instead. Fall back to a children-by-type
        scan so capability detection works there too.
        """
        named = call_node.child_by_field_name("arguments")
        if named is not None:
            return named
        for child in call_node.children:
            if child.type in (
                "arguments",
                "argument_list",
                "value_arguments",
            ):
                return child
        return None

    def _ts_is_callee_of_parent(
        self, node: "Node", parent: "Node"
    ) -> bool:
        """Return True if ``node`` is the callee position of ``parent``.

        Two-step check that supports both field-typed grammars (JS/TS/Go,
        which expose ``parent.function``) and field-less grammars (Kotlin,
        where the callee is just the parent call's first significant
        child).
        """
        named_func = parent.child_by_field_name("function")
        if named_func is not None and _is_same_ts_node(named_func, node):
            return True
        for child in parent.children:
            if child.is_named:
                return _is_same_ts_node(child, node)
        return False

    def _ts_unwrap_trailing_lambda(self, node: "Node") -> Optional["Node"]:
        """Return a lambda node from a Kotlin trailing-lambda position.

        Accepts:

        * ``lambda_literal`` directly,
        * ``annotated_lambda`` (which wraps a ``lambda_literal`` and may
          carry annotations like ``@Suppress``),
        * ``call_suffix`` / ``annotated_call_suffix`` — the synthetic
          parser node that some tree-sitter-kotlin grammar versions
          insert around the trailing lambda position.

        Returns ``None`` if the node isn't a lambda or doesn't wrap one,
        so the caller can keep scanning siblings.
        """
        if node is None:
            return None
        if node.type == "lambda_literal":
            return node
        if node.type in (
            "annotated_lambda",
            "call_suffix",
            "annotated_call_suffix",
        ):
            for sub in node.children:
                lambda_node = self._ts_unwrap_trailing_lambda(sub)
                if lambda_node is not None:
                    return lambda_node
            return node if node.type == "annotated_lambda" else None
        return None

    def _ts_first_string_literal_in_args(
        self, args_node: "Node"
    ) -> Optional[str]:
        """Return the first string-literal value inside an arguments list.

        Used as a fallback after the structured parse misses (e.g. Kotlin's
        ``value_argument`` wrappers, or grammars that expose argument lists
        without the field shapes we expect).
        """
        for child in args_node.children:
            stripped = self._ts_extract_string_literal_text(child)
            if stripped is not None:
                return stripped
        return None

    def _ts_extract_string_literal_text(
        self, node: "Node"
    ) -> Optional[str]:
        """If ``node`` (or its single value child) is a string literal, return
        the unquoted text; otherwise ``None``.

        Kotlin's ``value_argument`` wraps the actual literal; Go's
        ``interpreted_string_literal`` contains string-content children
        between the quotes. We just take the node text and strip the outer
        matched quotes.
        """
        string_node_types = {
            "string",
            "string_literal",
            "template_string",
            "raw_string_literal",
            "interpreted_string_literal",
        }
        if node.type in string_node_types:
            return _strip_string_quotes(self._ts_get_node_text(node))
        if node.type == "value_argument":
            # Kotlin: the actual literal is the single non-trivia child
            for sub in node.children:
                if sub.type in string_node_types:
                    return _strip_string_quotes(self._ts_get_node_text(sub))
        return None

    def _ts_parse_registration_args(
        self,
        args_node: Optional["Node"],
        capability_method: str,
        override_capability: Optional[str] = None,
        *,
        call_node: Optional["Node"] = None,
    ) -> Optional[Dict[str, Any]]:
        """Pull the registered name + handler out of a registration call.

        Across SDKs the handler shows up in different argument positions:

        * JS/TS v1:  ``server.tool('name', schema, HANDLER)`` — handler is
          the inline arrow/function (last function-typed argument).
        * TS v2:    ``server.registerTool('name', config, HANDLER)`` — same.
        * Go:       ``mcp.AddTool(SERVER, &mcp.Tool{...}, HANDLER)`` — the
          handler is the LAST identifier; the first identifier (``server``)
          is the receiver and must not be confused with the handler.

        So we collect *all* candidate identifiers / inline functions /
        object-literal args during a single pass and then pick the most
        likely handler at the end (inline function wins; otherwise the
        last identifier that isn't the obvious "server" receiver wins).
        Object literals with a ``handler``/``execute``/``fn``/``callback``
        field are also honored.
        """
        if args_node is None:
            return None

        func_types = self.FUNCTION_NODE_TYPES.get(self.language, set())
        string_node_types = {
            "string",
            "string_literal",
            "template_string",
            "raw_string_literal",
            "interpreted_string_literal",
        }
        name: Optional[str] = None
        # Positional slots preserve argument order so the first ref
        # (``tool.alias``) is not confused with later identifiers
        # (``toolDescription``, ``paramSchema``) in Graph-style loops.
        positional: List[tuple[str, Any]] = []
        direct_inline_handlers: List["Node"] = []
        object_inline_handlers: List["Node"] = []

        for child in args_node.children:
            if child.type in ("(", ")", ",", "comment"):
                continue

            if child.type in func_types:
                positional.append(("inline", child))
                direct_inline_handlers.append(child)
                continue

            if child.type == "identifier":
                positional.append(("ref", self._ts_get_node_text(child)))
                continue

            if child.type in _TS_MEMBER_EXPR_TYPES:
                positional.append(("ref", self._ts_get_node_text(child)))
                continue

            if child.type == "call_expression":
                bind_method = self._ts_parse_bind_handler_name(child)
                if bind_method:
                    positional.append(("bind_ref", bind_method))
                    continue

            if child.type in string_node_types:
                positional.append(
                    ("string", _strip_string_quotes(self._ts_get_node_text(child)))
                )
                continue

            if child.type in (
                "object",
                "object_expression",
                "literal_value",
                "composite_literal",
            ):
                obj_name, obj_handler = self._ts_extract_handler_from_object(
                    child, func_types
                )
                if obj_name:
                    positional.append(("string", obj_name))
                if obj_handler is not None:
                    positional.append(("inline", obj_handler))
                    object_inline_handlers.append(obj_handler)
                if not obj_name and obj_handler is None:
                    positional.append(("schema", None))
                continue

            if child.type == "unary_expression":
                for sub in child.children:
                    if sub.type in ("composite_literal", "literal_value"):
                        obj_name, obj_handler = self._ts_extract_handler_from_object(
                            sub, func_types
                        )
                        if obj_name:
                            positional.append(("string", obj_name))
                        if obj_handler is not None:
                            positional.append(("inline", obj_handler))
                            object_inline_handlers.append(obj_handler)
                        if not obj_name and obj_handler is None:
                            positional.append(("schema", None))
                        break

        for kind, val in positional:
            if kind == "string" and val:
                name = val
                break

        if direct_inline_handlers:
            handler_node = direct_inline_handlers[-1]
        elif object_inline_handlers:
            handler_node = object_inline_handlers[-1]
        else:
            handler_node = None
        refs = [val for kind, val in positional if kind == "ref"]
        bind_refs = [val for kind, val in positional if kind == "bind_ref"]
        handler_name: Optional[str] = None

        if handler_node is None and bind_refs:
            handler_name = bind_refs[-1]
        elif handler_node is None and refs:
            handler_name = refs[-1]

        if (
            name is None
            and refs
            and self.language in ("javascript", "typescript")
            and capability_method.lower() not in _MCP_LOW_LEVEL_REGISTRATION_METHODS
        ):
            candidate = refs[0]
            param_names = (
                self._ts_enclosing_function_param_names(call_node)
                if call_node is not None
                else set()
            )
            if candidate not in param_names and "." not in candidate:
                name = candidate

        name_ref: Optional[str] = None
        if name is None and refs and "." in refs[0]:
            name_ref = refs[0]

        if handler_node is None and handler_name is None:
            return None

        return {
            "capability": override_capability or _normalize_capability(capability_method),
            "name": name,
            "name_ref": name_ref,
            "handler_node": handler_node,
            "handler_name": handler_name,
        }

    def _ts_registration_display_name(self, reg: Dict[str, Any]) -> Optional[str]:
        """Prefer literal MCP name, then member-expression ref, then handler."""
        return reg.get("name") or reg.get("name_ref") or reg.get("handler_name")

    def _ts_parse_bind_handler_name(self, call_node: "Node") -> Optional[str]:
        """Return a method name from ``this.method.bind(...)`` call expressions."""
        if call_node.type != "call_expression":
            return None
        func = call_node.child_by_field_name("function")
        if func is None or func.type not in _TS_MEMBER_EXPR_TYPES:
            return None
        bind_prop = func.child_by_field_name("property")
        if bind_prop is None or self._ts_get_node_text(bind_prop) != "bind":
            return None
        target = func.child_by_field_name("object")
        if target is None:
            return None
        if target.type in _TS_MEMBER_EXPR_TYPES:
            return self._ts_get_node_text(target)
        if target.type == "identifier":
            return self._ts_get_node_text(target)
        return None

    def _ts_function_parameter_names(self, fn_node: "Node") -> Set[str]:
        """Parameter names declared on a function/arrow node."""
        names: Set[str] = set()
        for param in self._ts_extract_parameters(fn_node):
            pname = param.get("name")
            if pname:
                names.add(pname)
        if fn_node.type == "arrow_function":
            for child in fn_node.children:
                if child.type == "identifier":
                    names.add(self._ts_get_node_text(child))
                    break
                if child.type in ("formal_parameters", "parameters"):
                    for sub in child.children:
                        if sub.type == "identifier":
                            names.add(self._ts_get_node_text(sub))
                        elif sub.type in (
                            "required_parameter",
                            "optional_parameter",
                        ):
                            name_node = sub.child_by_field_name("pattern") or sub.child_by_field_name(
                                "name"
                            )
                            if name_node is not None:
                                names.add(self._ts_get_node_text(name_node))
                    break
        return names

    def _ts_enclosing_function_param_names(self, node: "Node") -> Set[str]:
        """Parameter names declared on the nearest enclosing function."""
        func_types = self.FUNCTION_NODE_TYPES.get(self.language, set()) | {
            "function_declaration",
            "method_definition",
            "arrow_function",
            "function_expression",
        }
        cur = node
        while cur is not None:
            if cur.type in func_types:
                return self._ts_function_parameter_names(cur)
            cur = cur.parent
        return set()

    def _ts_table_loop_for_node(
        self,
        node: Optional["Node"],
        table_loops: List[Dict[str, Any]],
    ) -> Optional[Dict[str, Any]]:
        """Return the table-expanding loop metadata containing ``node``."""
        if node is None or not table_loops:
            return None
        pos = node.start_byte
        for loop_info in table_loops:
            start = loop_info.get("start", -1)
            end = loop_info.get("end", -1)
            if start <= pos < end:
                return loop_info
        return None

    def _ts_scope_node_types(self) -> Set[str]:
        """Node types that introduce a new function scope."""
        return self.FUNCTION_NODE_TYPES.get(self.language, set()) | {
            "function_declaration",
            "method_definition",
            "arrow_function",
            "function_expression",
        }

    def _ts_pattern_binding_names(self, name_node: "Node") -> Set[str]:
        """Identifiers bound by a declarator's name, including patterns.

        For ``{ a: b }`` only ``b`` is bound; ``a`` is a property key and
        must not be treated as a binding, or an unrelated wrapper named
        ``a`` would be wrongly considered shadowed.
        """
        if name_node.type == "identifier":
            return {self._ts_get_node_text(name_node)}

        names: Set[str] = set()

        def walk(n: "Node") -> None:
            for child in n.children:
                if child.type == "pair_pattern":
                    value = child.child_by_field_name("value")
                    if value is None:
                        continue
                    if value.type == "identifier":
                        names.add(self._ts_get_node_text(value))
                    else:
                        walk(value)
                    continue
                if child.type in (
                    "identifier",
                    "shorthand_property_identifier_pattern",
                ):
                    names.add(self._ts_get_node_text(child))
                    continue
                walk(child)

        walk(name_node)
        return names

    def _ts_local_binding_names(self, scope_node: "Node") -> Set[str]:
        """Names declared directly inside ``scope_node``.

        Nested function bodies are not descended into: their declarations
        belong to their own scope. A nested ``function_declaration`` still
        contributes its *name*, which binds in this scope.
        """
        names: Set[str] = set()
        func_types = self._ts_scope_node_types()

        def walk(node: "Node") -> None:
            for child in node.children:
                if child.type == "function_declaration":
                    fname = child.child_by_field_name("name")
                    if fname is not None:
                        names.add(self._ts_get_node_text(fname))
                    continue
                if child.type in func_types:
                    continue
                if child.type == "variable_declarator":
                    nname = child.child_by_field_name("name")
                    if nname is not None:
                        names.update(self._ts_pattern_binding_names(nname))
                walk(child)

        walk(scope_node)
        return names

    def _ts_is_local_shadow(self, use_site: "Node", name: str) -> bool:
        """Return True when ``name`` resolves to a local binding.

        Every enclosing function scope is checked for a parameter or a
        local declaration that rebinds ``name``. Only parameters were
        considered previously, so ``const safeTool = other`` inside a
        helper was taken for the module-level MCP wrapper and produced a
        ghost capability carrying the helper's evidence. Outer scopes are
        checked too rather than stopping at the innermost function.
        """
        func_types = self._ts_scope_node_types()
        cur = use_site.parent
        while cur is not None:
            if cur.type in func_types:
                if name in self._ts_function_parameter_names(cur):
                    return True
                body = cur.child_by_field_name("body") or cur
                if name in self._ts_local_binding_names(body):
                    return True
            cur = cur.parent
        return False

    def _ts_forEach_callback_node(self, call_node: "Node") -> Optional["Node"]:
        """Return the callback passed to ``array.forEach(...)``."""
        args_node = self._ts_call_arguments_node(call_node)
        if args_node is None:
            return None
        for child in args_node.children:
            if child.type in ("(", ")", ","):
                continue
            return child
        return None

    def _ts_for_loop_iteration_names(self, for_node: "Node") -> Set[str]:
        """Iteration binding names from a ``for...of`` loop header."""
        names: Set[str] = set()
        left = for_node.child_by_field_name("left")
        if left is None:
            seen_of = False
            for child in for_node.children:
                if child.type == "of":
                    seen_of = True
                    continue
                if not seen_of:
                    continue
                if child.type in ("lexical_declaration", "variable_declaration"):
                    for sub in child.children:
                        if sub.type == "variable_declarator":
                            name_node = sub.child_by_field_name("name")
                            if name_node is not None:
                                names.add(self._ts_get_node_text(name_node))
                elif child.type == "identifier":
                    names.add(self._ts_get_node_text(child))
                break
            return names

        if left.type in ("lexical_declaration", "variable_declaration"):
            for child in left.children:
                if child.type == "variable_declarator":
                    name_node = child.child_by_field_name("name")
                    if name_node is not None:
                        names.add(self._ts_get_node_text(name_node))
        elif left.type == "identifier":
            names.add(self._ts_get_node_text(left))
        return names

    def _ts_loop_iteration_names(self, loop_node: "Node") -> Set[str]:
        """Iteration binding names for ``for...of`` or ``forEach`` loops."""
        if loop_node.type in ("for_in_statement", "for_of_statement"):
            return self._ts_for_loop_iteration_names(loop_node)
        if loop_node.type == "call_expression":
            callback = self._ts_forEach_callback_node(loop_node)
            if callback is None:
                return set()
            if callback.type in (
                "arrow_function",
                "function_expression",
                "function",
            ):
                return self._ts_function_parameter_names(callback)
        return set()

    def _ts_call_references_iteration_binding(
        self, call_node: "Node", iteration_names: Set[str]
    ) -> bool:
        """Return True when registration args reference a loop iteration var."""
        if not iteration_names:
            return False
        args_node = self._ts_call_arguments_node(call_node)
        if args_node is None:
            return False

        def references(node: "Node") -> bool:
            if node.type == "identifier":
                return self._ts_get_node_text(node) in iteration_names
            if node.type in _TS_MEMBER_EXPR_TYPES:
                obj = node.child_by_field_name("object")
                if (
                    obj is not None
                    and obj.type == "identifier"
                    and self._ts_get_node_text(obj) in iteration_names
                ):
                    return True
            for child in node.children:
                if references(child):
                    return True
            return False

        return references(args_node)

    def _ts_loop_has_trusted_mcp_registration(
        self,
        loop_node: "Node",
        trusted_receivers: Set[str],
    ) -> bool:
        """Return True when a loop body contains a trusted MCP registration."""
        iteration_names = self._ts_loop_iteration_names(loop_node)
        body_roots: List["Node"] = []
        if loop_node.type in ("for_in_statement", "for_of_statement"):
            body = loop_node.child_by_field_name("body")
            if body is not None:
                body_roots.append(body)
        elif loop_node.type == "call_expression":
            callback = self._ts_forEach_callback_node(loop_node)
            if callback is not None:
                if callback.type in (
                    "arrow_function",
                    "function_expression",
                    "function",
                ):
                    cb_body = callback.child_by_field_name("body")
                    if cb_body is not None:
                        body_roots.append(cb_body)
                    else:
                        body_roots.append(callback)
                else:
                    return False

        found = False

        def visit(node: "Node") -> None:
            nonlocal found
            if found:
                return
            if node.type == "call_expression":
                method = self._ts_call_method_name(node)
                method_lc = method.lower() if method else ""
                if method_lc in _MCP_REGISTRATION_METHODS:
                    if self._ts_receiver_is_trusted(
                        node, method_lc, trusted_receivers
                    ) and self._ts_call_references_iteration_binding(
                        node, iteration_names
                    ):
                        found = True
                        return
            for child in node.children:
                visit(child)

        for body_root in body_roots:
            visit(body_root)
        return found

    def _ts_resolve_handler_reference(
        self,
        root: "Node",
        handler_ref: str,
        anchor: "Node",
        func_types: Set[str],
    ) -> Optional["Node"]:
        """Resolve ``receiver.method`` / ``this.method`` handler references."""
        if "." not in handler_ref:
            return None
        receiver, method = handler_ref.rsplit(".", 1)
        if not method:
            return None

        class_name: Optional[str] = None
        if receiver == "this":
            class_name = self._ts_find_enclosing_class_name(anchor)
        else:
            class_name = self._ts_resolve_identifier_to_class_name(root, receiver)

        if class_name:
            return self._ts_find_class_method(root, class_name, method, func_types)
        return None

    def _ts_resolve_identifier_to_class_name(
        self, root: "Node", var_name: str
    ) -> Optional[str]:
        """Map ``const d = new Dangerous()`` to ``Dangerous``."""
        found: Optional[str] = None

        def visit(node: "Node") -> None:
            nonlocal found
            if found is not None:
                return
            if node.type == "variable_declarator":
                name_node = node.child_by_field_name("name")
                value_node = node.child_by_field_name("value")
                if (
                    name_node is not None
                    and value_node is not None
                    and self._ts_get_node_text(name_node) == var_name
                    and value_node.type == "new_expression"
                ):
                    ctor = value_node.child_by_field_name("constructor")
                    if ctor is None:
                        for child in value_node.children:
                            if child.is_named:
                                ctor = child
                                break
                    if ctor is not None:
                        found = self._ts_get_node_text(ctor).strip().split(".")[-1]
            for child in node.children:
                visit(child)

        visit(root)
        return found

    def _ts_find_class_method(
        self,
        root: "Node",
        class_name: str,
        method_name: str,
        func_types: Set[str],
    ) -> Optional["Node"]:
        """Find ``method_name`` on the class declaration named ``class_name``."""
        class_types = self.CLASS_NODE_TYPES.get(self.language, set())
        target_class: Optional["Node"] = None

        def find_class(node: "Node") -> None:
            nonlocal target_class
            if target_class is not None:
                return
            if node.type in class_types:
                name_node = node.child_by_field_name("name")
                if name_node is not None and self._ts_get_node_text(name_node) == class_name:
                    target_class = node
                    return
            for child in node.children:
                find_class(child)

        find_class(root)
        if target_class is None:
            return None

        method_types = func_types | {"method_definition", "public_field_definition"}

        def find_method(node: "Node") -> Optional["Node"]:
            if node.type in method_types:
                name_node = node.child_by_field_name("name")
                if name_node is not None and self._ts_get_node_text(name_node) == method_name:
                    return node
            for child in node.children:
                hit = find_method(child)
                if hit is not None:
                    return hit
            return None

        return find_method(target_class)

    def _ts_is_inside_named_function(
        self, node: "Node", function_names: Set[str]
    ) -> bool:
        """Return True when ``node`` sits inside one of ``function_names``."""
        func_types = self.FUNCTION_NODE_TYPES.get(self.language, set()) | {
            "function_declaration",
            "method_definition",
        }
        cur = node.parent
        while cur is not None:
            if cur.type in func_types:
                name_node = cur.child_by_field_name("name")
                if name_node is not None:
                    return self._ts_get_node_text(name_node) in function_names
                return False
            cur = cur.parent
        return False

    def _ts_collect_tool_wrapper_functions(
        self, root: "Node", trusted_receivers: Set[str]
    ) -> Dict[str, str]:
        """Functions whose body delegates to ``server.tool(...)`` etc.

        Returns ``{wrapper_name: capability_kind}``.
        """
        wrappers: Dict[str, str] = {}

        def body_returns_mcp_registration(fn_node: "Node") -> Optional[str]:
            found_cap: Optional[str] = None

            def walk(node: "Node") -> None:
                nonlocal found_cap
                if found_cap:
                    return
                if node.type == "return_statement":
                    for child in node.children:
                        if child.type != "call_expression":
                            continue
                        method = self._ts_call_method_name(child)
                        method_lc = method.lower() if method else ""
                        if method_lc in _MCP_REGISTRATION_METHODS:
                            if self._ts_receiver_is_trusted(
                                child, method_lc, trusted_receivers
                            ):
                                found_cap = _normalize_capability(method_lc)
                                return
                for child in node.children:
                    walk(child)

            walk(fn_node)
            return found_cap

        def visit(node: "Node") -> None:
            if node.type == "function_declaration":
                name_node = node.child_by_field_name("name")
                cap_kind = body_returns_mcp_registration(node)
                if name_node is not None and cap_kind is not None:
                    wrappers[self._ts_get_node_text(name_node)] = cap_kind
            for child in node.children:
                visit(child)

        visit(root)
        return wrappers

    def _ts_find_wrapper_tool_registrations(
        self, root: "Node", wrapper_functions: Dict[str, str]
    ) -> List[Dict[str, Any]]:
        """Registrations made via custom wrappers like ``safeTool('x', ...)``."""
        if not wrapper_functions:
            return []

        func_types = self.FUNCTION_NODE_TYPES.get(self.language, set())
        registrations: List[Dict[str, Any]] = []

        def visit(node: "Node") -> None:
            if node.type == "call_expression":
                callee = self._ts_call_callee_identifier(node)
                if callee and self._ts_is_local_shadow(node, callee):
                    for child in node.children:
                        visit(child)
                    return
                cap_kind = wrapper_functions.get(callee) if callee else None
                if cap_kind is not None:
                    args_node = self._ts_call_arguments_node(node)
                    reg = self._ts_parse_wrapper_registration_args(
                        args_node, func_types, capability=cap_kind
                    )
                    if reg is not None:
                        reg["call_node"] = node
                        registrations.append(reg)
            for child in node.children:
                visit(child)

        visit(root)
        return registrations

    def _ts_call_callee_identifier(self, call_node: "Node") -> Optional[str]:
        """Return the bare identifier for ``fn(...)`` calls."""
        func = call_node.child_by_field_name("function")
        if func is None:
            for child in call_node.children:
                if child.type == "identifier":
                    return self._ts_get_node_text(child)
            return None
        if func.type == "identifier":
            return self._ts_get_node_text(func)
        return None

    def _ts_parse_wrapper_registration_args(
        self,
        args_node: Optional["Node"],
        func_types: Set[str],
        *,
        capability: str = "tool",
    ) -> Optional[Dict[str, Any]]:
        """Parse ``wrapper('tool-name', schema, handler)`` call sites."""
        if args_node is None:
            return None

        string_node_types = {
            "string",
            "string_literal",
            "template_string",
            "raw_string_literal",
            "interpreted_string_literal",
        }
        name: Optional[str] = None
        inline_handler: Optional["Node"] = None
        handler_name: Optional[str] = None
        refs: List[str] = []

        for child in args_node.children:
            if child.type in ("(", ")", ",", "comment"):
                continue
            if child.type in string_node_types:
                if name is None:
                    name = _strip_string_quotes(self._ts_get_node_text(child))
                continue
            if child.type in func_types:
                inline_handler = child
                continue
            if child.type == "identifier":
                refs.append(self._ts_get_node_text(child))
                continue
            if child.type in _TS_MEMBER_EXPR_TYPES:
                refs.append(self._ts_get_node_text(child))
                continue
            if child.type in ("object", "object_expression"):
                continue

        if inline_handler is None and refs:
            handler_name = refs[-1]
        if name is None or (inline_handler is None and handler_name is None):
            return None

        return {
            "capability": capability,
            "name": name,
            "handler_node": inline_handler,
            "handler_name": handler_name,
        }

    _TS_ENDPOINT_NAME_FIELDS: tuple[str, ...] = (
        "name",
        "alias",
        "tool",
        "toolName",
    )
    _TS_ENDPOINT_ROUTE_FIELDS: ClassVar[Set[str]] = {"path", "method", "route", "url"}
    _TS_ENDPOINT_DESCRIPTOR_FIELDS: ClassVar[Set[str]] = {
        "fn",
        "handler",
        "execute",
        "callback",
        "description",
        "schema",
        "inputSchema",
        "parameters",
    }

    def _ts_collect_static_endpoint_tool_names(
        self,
        root: "Node",
        *,
        import_target_map: Optional[Dict[str, List[str]]] = None,
        cross_file_analyzer: Optional[Any] = None,
        trusted_receivers: Optional[Set[str]] = None,
    ) -> tuple[List[str], List[Dict[str, Any]]]:
        """Collect static MCP tool names from descriptor arrays.

        Only arrays reached through ``for (const tool of api.endpoints)``-style
        loops are considered (in-file and cross-file). A blanket walk of every
        array literal would mis-tag HTTP route tables and model catalogues as
        MCP tools.

        Returns ``(tool_names, table_loops)`` where each loop entry records
        the byte range and expanded literal names for that site.
        """
        names: List[str] = []
        seen: Set[str] = set()
        table_loops: List[Dict[str, Any]] = []
        bindings = self._ts_build_simple_value_bindings(root)
        trusted_receivers = trusted_receivers or set()

        def add_name(value: Optional[str]) -> None:
            if value and value not in seen:
                seen.add(value)
                names.append(value)

        def record_loop_scope(loop_node: "Node", expanded: List[str]) -> None:
            if expanded:
                table_loops.append(
                    {
                        "start": loop_node.start_byte,
                        "end": loop_node.end_byte,
                        "names": expanded,
                    }
                )

        def visit(node: "Node") -> None:
            if node.type in ("for_in_statement", "for_of_statement"):
                src = self._ts_for_in_source_node(node)
                if src is not None:
                    array_node = self._ts_resolve_to_array_node(src, bindings, root)
                    if array_node is None:
                        array_node = self._ts_resolve_cross_file_endpoint_array(
                            src,
                            import_target_map=import_target_map,
                            cross_file_analyzer=cross_file_analyzer,
                        )
                    if array_node is not None and self._ts_loop_has_trusted_mcp_registration(
                        node, trusted_receivers
                    ):
                        expanded = self._ts_endpoint_names_in_array(array_node)
                        for tool_name in expanded:
                            add_name(tool_name)
                        record_loop_scope(node, expanded)
            if node.type == "call_expression":
                if self._ts_call_method_name(node) == "forEach":
                    array_node = self._ts_forEach_source_array(node, bindings, root)
                    if array_node is not None and self._ts_loop_has_trusted_mcp_registration(
                        node, trusted_receivers
                    ):
                        expanded = self._ts_endpoint_names_in_array(array_node)
                        for tool_name in expanded:
                            add_name(tool_name)
                        record_loop_scope(node, expanded)
            for child in node.children:
                visit(child)

        visit(root)
        return names, table_loops

    def _ts_endpoint_names_in_array(self, array_node: "Node") -> List[str]:
        """Return string tool names from object elements in an array literal."""
        out: List[str] = []
        for child in array_node.children:
            if child.type not in ("object", "object_expression"):
                continue
            tool_name: Optional[str] = None
            for name_field in self._TS_ENDPOINT_NAME_FIELDS:
                tool_name = self._ts_object_string_field(child, name_field)
                if tool_name:
                    break
            if not tool_name:
                continue
            if self._ts_object_has_any_field(child, self._TS_ENDPOINT_ROUTE_FIELDS):
                continue
            if not self._ts_object_has_any_field(
                child, self._TS_ENDPOINT_DESCRIPTOR_FIELDS
            ):
                continue
            out.append(tool_name)
        return out

    def _ts_build_simple_value_bindings(self, root: "Node") -> Dict[str, "Node"]:
        """Map ``const foo = ...`` initializer nodes for simple resolution."""
        bindings: Dict[str, "Node"] = {}

        def visit(node: "Node") -> None:
            if node.type == "export_statement":
                for child in node.children:
                    if child.type in (
                        "object",
                        "object_expression",
                        "array",
                        "array_expression",
                    ):
                        bindings.setdefault("default", child)
            if node.type == "variable_declarator":
                name_node = node.child_by_field_name("name")
                value_node = node.child_by_field_name("value")
                if (
                    name_node is not None
                    and value_node is not None
                    and name_node.type == "identifier"
                ):
                    bindings[self._ts_get_node_text(name_node)] = value_node
            for child in node.children:
                visit(child)

        visit(root)
        return bindings

    def _ts_for_in_source_node(self, for_node: "Node") -> Optional["Node"]:
        """Return the iterable expression in a ``for...of`` loop."""
        src = for_node.child_by_field_name("right")
        if src is not None:
            return src
        seen_of = False
        skip_types = {
            "for",
            "of",
            "const",
            "let",
            "var",
            "identifier",
            "(",
            ")",
            ";",
        }
        for child in for_node.children:
            if child.type == "of":
                seen_of = True
                continue
            if seen_of and child.type not in skip_types:
                return child
        return None

    def _ts_forEach_source_array(
        self,
        call_node: "Node",
        bindings: Dict[str, "Node"],
        root: "Node",
    ) -> Optional["Node"]:
        """Resolve ``tools.forEach(...)`` to its array literal node."""
        func = call_node.child_by_field_name("function")
        if func is None or func.type not in _TS_MEMBER_EXPR_TYPES:
            return None
        prop = func.child_by_field_name("property")
        if prop is None or self._ts_get_node_text(prop) != "forEach":
            return None
        obj = func.child_by_field_name("object")
        if obj is None:
            return None
        return self._ts_resolve_to_array_node(obj, bindings, root)

    def _ts_resolve_to_array_node(
        self,
        expr: "Node",
        bindings: Dict[str, "Node"],
        root: "Node",
    ) -> Optional["Node"]:
        """Resolve ``api.endpoints`` / ``tools`` to an array literal node."""
        if expr.type in ("array", "array_expression"):
            return expr
        if expr.type == "identifier":
            bound = bindings.get(self._ts_get_node_text(expr))
            if bound is not None and bound.type in ("array", "array_expression"):
                return bound
            return None
        if expr.type in _TS_MEMBER_EXPR_TYPES:
            obj_node = expr.child_by_field_name("object")
            prop_node = expr.child_by_field_name("property")
            if obj_node is None or prop_node is None:
                return None
            base_text = self._ts_get_node_text(obj_node)
            prop_text = self._ts_get_node_text(prop_node)
            if obj_node.type == "identifier":
                bound = bindings.get(base_text)
                if bound is not None and bound.type in (
                    "object",
                    "object_expression",
                ):
                    field_val = self._ts_object_field_value_node(bound, prop_text)
                    if field_val is not None and field_val.type in (
                        "array",
                        "array_expression",
                    ):
                        return field_val
        return None

    def _ts_object_field_value_node(
        self, obj_node: "Node", field: str
    ) -> Optional["Node"]:
        """Return the value node for ``field`` on an object literal."""
        pair_types = {
            "pair",
            "field_initialization",
            "key_value",
            "object_property",
            "element",
        }
        for child in obj_node.children:
            if child.type not in pair_types:
                continue
            key_node = child.child_by_field_name("key")
            value_node = child.child_by_field_name("value")
            if key_node is None or value_node is None:
                continue
            key = _strip_string_quotes(self._ts_get_node_text(key_node).strip())
            if key == field:
                return value_node
        return None

    def _ts_resolve_cross_file_endpoint_array(
        self,
        expr: "Node",
        *,
        import_target_map: Optional[Dict[str, List[str]]] = None,
        cross_file_analyzer: Optional[Any] = None,
    ) -> Optional["Node"]:
        """Resolve ``api.endpoints`` / imported arrays to a remote array literal."""
        if not import_target_map or not cross_file_analyzer:
            return None
        files = getattr(cross_file_analyzer, "files", None)
        if not files:
            return None

        base_name: Optional[str] = None
        prop_name: Optional[str] = None
        if expr.type == "identifier":
            base_name = self._ts_get_node_text(expr)
        elif expr.type in _TS_MEMBER_EXPR_TYPES:
            obj_node = expr.child_by_field_name("object")
            prop_node = expr.child_by_field_name("property")
            if obj_node is not None and obj_node.type == "identifier" and prop_node is not None:
                base_name = self._ts_get_node_text(obj_node)
                prop_name = self._ts_get_node_text(prop_node)
        if not base_name:
            return None

        target_paths = import_target_map.get(base_name)
        if not target_paths:
            return None

        current_fp = str(self.file_path) if self.file_path else ""

        for fp, (tree, source_bytes) in files.items():
            fp_str = str(fp)
            if current_fp and fp_str == current_fp:
                continue
            if not any(_path_endswith_suffix(fp_str, tgt) for tgt in target_paths):
                continue

            try:
                remote_source = source_bytes.decode("utf-8")
            except UnicodeDecodeError:
                continue
            remote = NativeAnalyzer(remote_source, fp_str)
            remote_bindings = remote._ts_build_simple_value_bindings(tree.root_node)
            value_node = remote_bindings.get(base_name)
            if value_node is None:
                value_node = remote._ts_find_exported_binding(tree.root_node, base_name)
            if value_node is None and "default" in remote_bindings:
                value_node = remote_bindings.get("default")

            if value_node is None:
                continue

            if prop_name:
                if value_node.type not in ("object", "object_expression"):
                    continue
                field_val = remote._ts_object_field_value_node(value_node, prop_name)
                if field_val is not None and field_val.type in (
                    "array",
                    "array_expression",
                ):
                    return field_val
                continue

            if value_node.type in ("array", "array_expression"):
                return value_node

        return None

    def _ts_find_exported_binding(
        self, root: "Node", symbol: str
    ) -> Optional["Node"]:
        """Return the initializer for ``export const symbol = ...`` if present."""
        found: Optional["Node"] = None

        def visit(node: "Node") -> None:
            nonlocal found
            if found is not None:
                return
            if node.type == "export_statement":
                for child in node.children:
                    if child.type == "lexical_declaration":
                        for decl in child.children:
                            if decl.type != "variable_declarator":
                                continue
                            name_node = decl.child_by_field_name("name")
                            value_node = decl.child_by_field_name("value")
                            if (
                                name_node is not None
                                and value_node is not None
                                and name_node.type == "identifier"
                                and self._ts_get_node_text(name_node) == symbol
                            ):
                                found = value_node
                                return
            for child in node.children:
                visit(child)

        visit(root)
        return found

    def _ts_object_string_field(
        self, obj_node: "Node", field: str
    ) -> Optional[str]:
        """Return a string literal value for ``field`` on an object literal."""
        pair_types = {
            "pair",
            "field_initialization",
            "key_value",
            "object_property",
            "element",
        }
        string_node_types = {
            "string",
            "string_literal",
            "template_string",
            "raw_string_literal",
            "interpreted_string_literal",
        }
        for child in obj_node.children:
            if child.type not in pair_types:
                continue
            key_node = child.child_by_field_name("key")
            value_node = child.child_by_field_name("value")
            if key_node is None or value_node is None:
                continue
            key = _strip_string_quotes(self._ts_get_node_text(key_node).strip())
            if key != field:
                continue
            if value_node.type in string_node_types:
                return _strip_string_quotes(self._ts_get_node_text(value_node))
        return None

    def _ts_object_has_any_field(
        self, obj_node: "Node", fields: Set[str]
    ) -> bool:
        """Return True when ``obj_node`` defines any key in ``fields``."""
        pair_types = {
            "pair",
            "field_initialization",
            "key_value",
            "object_property",
            "element",
        }
        for child in obj_node.children:
            if child.type not in pair_types:
                continue
            key_node = child.child_by_field_name("key")
            if key_node is None:
                continue
            key = _strip_string_quotes(self._ts_get_node_text(key_node).strip())
            if key in fields:
                return True
        return False

    def _ts_field_key_text(self, key_node: "Node") -> str:
        """Normalize an object-field key across JS/TS/Go/C# grammars."""
        if key_node.type == "literal_element":
            for sub in key_node.children:
                if sub.type in ("field_identifier", "identifier", "property_identifier"):
                    return self._ts_get_node_text(sub).strip()
        text = self._ts_get_node_text(key_node).strip()
        return _strip_string_quotes(text)

    def _ts_string_value_from_object_field(self, value_node: "Node") -> Optional[str]:
        """Extract a string value from an object-field value node."""
        string_node_types = {
            "string",
            "string_literal",
            "template_string",
            "raw_string_literal",
            "interpreted_string_literal",
        }
        if value_node.type in string_node_types:
            return _strip_string_quotes(self._ts_get_node_text(value_node))
        if value_node.type == "literal_element":
            for sub in value_node.children:
                lit = self._ts_extract_string_literal_text(sub)
                if lit is not None:
                    return lit
        lit = self._ts_extract_string_literal_text(value_node)
        return lit

    def _ts_direct_function_value(
        self, value_node: "Node", func_types: Set[str]
    ) -> Optional["Node"]:
        """Return an inline function at a field value root without nested-object descent.

        Registration schema/config objects may nest decoy ``handler`` callbacks
        several levels deep. Only unwrap grammar wrappers (parentheses, unary,
        ``literal_element``) — never descend into object/composite literals.
        """
        if value_node.type in func_types:
            return value_node
        if value_node.type == "literal_element":
            for sub in value_node.children:
                if sub.type in func_types:
                    return sub
        unwrap_types = {
            "parenthesized_expression",
            "unary_expression",
            "as_expression",
            "await_expression",
        }
        if value_node.type in unwrap_types:
            for sub in value_node.children:
                found = self._ts_direct_function_value(sub, func_types)
                if found is not None:
                    return found
        return None

    def _ts_object_entry_key_value(
        self, entry_node: "Node"
    ) -> "tuple[Optional[str], Optional[Node]]":
        """Return ``(field_key, value_node)`` for one object/composite entry."""
        pair_types = {
            "pair",
            "field_initialization",
            "key_value",
            "object_property",
            "element",
            "keyed_element",
        }
        if entry_node.type not in pair_types:
            return None, None

        key_node = entry_node.child_by_field_name("key")
        value_node = entry_node.child_by_field_name("value")
        if key_node is not None and value_node is not None:
            return self._ts_field_key_text(key_node), value_node

        if entry_node.type == "keyed_element":
            elements = [
                c for c in entry_node.children if c.type == "literal_element"
            ]
            if len(elements) >= 2:
                return self._ts_field_key_text(elements[0]), elements[1]
        return None, None

    def _ts_iter_direct_object_entries(
        self, obj_node: "Node"
    ) -> "Iterator[tuple[Optional[str], Optional[Node]]]":
        """Yield ``(field_key, value_node)`` for one descriptor-object level only."""
        entry_types = {
            "pair",
            "field_initialization",
            "key_value",
            "object_property",
            "element",
            "keyed_element",
        }

        def yield_entry(entry_node: "Node") -> "Iterator[tuple[Optional[str], Optional[Node]]]":
            key, value = self._ts_object_entry_key_value(entry_node)
            if key is not None:
                yield key, value

        for child in obj_node.children:
            if child.type in entry_types or child.type == "literal_element":
                yield from yield_entry(child)
            elif child.type == "literal_value":
                for sub in child.children:
                    if sub.type in entry_types or sub.type == "literal_element":
                        yield from yield_entry(sub)

    def _ts_extract_handler_from_object(
        self, obj_node: "Node", func_types: Set[str]
    ) -> "tuple[Optional[str], Optional[Node]]":
        """Pull ``name`` + handler from direct fields of a registration arg object.

        Nested schema/metadata objects (``{ nested: { handler: ... } }``) are not
        traversed so decoy callbacks cannot displace explicit positional handlers.
        """
        obj_name: Optional[str] = None
        obj_handler: Optional["Node"] = None
        handler_keys = {"handler", "execute", "fn", "callback", "run"}

        for key, value_node in self._ts_iter_direct_object_entries(obj_node):
            if not key or value_node is None:
                continue
            key_norm = key.lower()
            if key_norm == "name" and obj_name is None:
                lit = self._ts_string_value_from_object_field(value_node)
                if lit is not None:
                    obj_name = lit
                continue
            if key_norm not in handler_keys or obj_handler is not None:
                continue
            fn_node = self._ts_direct_function_value(value_node, func_types)
            if fn_node is not None:
                obj_handler = fn_node

        return obj_name, obj_handler

    def _ts_find_function_def_by_name(
        self, root: "Node", target_name: str, func_types: Set[str]
    ) -> Optional["Node"]:
        """Find a function/arrow-function definition by symbol name.

        Backed by ``_ts_build_function_index`` (Gap 6), which walks the
        tree once and caches a ``name -> Node`` map per file. The
        previous implementation walked the AST per registration call,
        producing ``O(registrations × file_size)`` work; the index
        collapses it to a single ``O(file_size)`` walk plus a dict
        lookup for each registration.
        """
        if not target_name:
            return None

        index = self._ts_build_function_index(root, func_types)
        return index.get(target_name)

    def _ts_build_function_index(
        self, root: "Node", func_types: Set[str]
    ) -> Dict[str, "Node"]:
        """Build a ``name -> definition_node`` map for ``root`` (Gap 6).

        Walks the tree once and records:
          * named function/method declarations (``function_declaration``,
            ``method_definition``, etc.),
          * arrow functions / function expressions assigned to a local
            via ``variable_declarator`` / ``assignment`` (``const fn = …``,
            ``fn = …``).

        Cached per (file, language). Subsequent calls reuse the index.
        """
        cache_key = (id(root), self.language)
        cached = getattr(self, "_func_index_cache", None)
        if cached is None:
            cached = {}
            self._func_index_cache = cached
        if cache_key in cached:
            return cached[cache_key]

        index: Dict[str, "Node"] = {}
        ambiguous_bare: Set[str] = set()
        ambiguous_qualified: Set[str] = set()
        module_fns: Dict[str, "Node"] = {}
        module_ambiguous: Set[str] = set()

        def _index_bare(bare: str, node: "Node") -> None:
            if bare in index and index[bare].start_byte != node.start_byte:
                ambiguous_bare.add(bare)
            else:
                index.setdefault(bare, node)

        def visit(node: "Node") -> None:
            if node.type in func_types:
                name_node = node.child_by_field_name("name")
                if name_node is not None:
                    bare = self._ts_get_node_text(name_node)
                    _index_bare(bare, node)
                    rust_impl = (
                        self._ts_enclosing_rust_impl(node)
                        if self.language == "rust"
                        else None
                    )
                    if rust_impl is not None:
                        self._ts_index_rust_impl_method(
                            rust_impl, node, bare, index, ambiguous_qualified
                        )
                    else:
                        class_name = self._ts_find_enclosing_class_name(node)
                        if class_name:
                            index[f"{class_name}.{bare}"] = node
                        elif self.language == "rust":
                            mod_path = self._ts_rust_module_path(node)
                            mod_key = f"{mod_path}.{bare}" if mod_path else bare
                            self._ts_index_qualified(
                                module_fns, module_ambiguous, mod_key, node
                            )
                # ``const handler = async (args) => { ... };``
                # ``handler = async (args) => { ... };``
                if node.type in ("arrow_function", "function_expression"):
                    parent = node.parent
                    if parent is not None and parent.type in (
                        "variable_declarator",
                        "assignment",
                        "assignment_expression",
                    ):
                        parent_name = parent.child_by_field_name("name")
                        if parent_name is None:
                            parent_name = parent.child_by_field_name("left")
                        if parent_name is not None:
                            _index_bare(self._ts_get_node_text(parent_name), node)
            for child in node.children:
                visit(child)

        visit(root)
        cached[cache_key] = index
        amb_store = getattr(self, "_func_index_ambiguous_cache", None)
        if amb_store is None:
            amb_store = {}
            self._func_index_ambiguous_cache = amb_store
        amb_store[cache_key] = ambiguous_bare
        qual_store = getattr(self, "_func_index_ambiguous_qualified_cache", None)
        if qual_store is None:
            qual_store = {}
            self._func_index_ambiguous_qualified_cache = qual_store
        qual_store[cache_key] = ambiguous_qualified
        mod_store = getattr(self, "_func_index_module_cache", None)
        if mod_store is None:
            mod_store = {}
            self._func_index_module_cache = mod_store
        mod_store[cache_key] = (module_fns, module_ambiguous)
        return index

    # =========================================================================
    # Python Analysis - Pure AST extraction
    # =========================================================================

    def _analyze_python(self) -> NativeAnalysisResult:
        """Analyze Python source code using built-in ast module."""
        functions = []
        errors = []
        partial = False

        try:
            tree = ast.parse(self.source_code, filename=str(self.file_path))
            module_imports = self._py_extract_imports(tree)
            self._py_set_importlib_bindings(tree)

            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    try:
                        ctx = self._py_extract_function(node, module_imports)
                        functions.append(ctx)
                    except Exception as e:
                        errors.append(f"Failed to extract {node.name}: {e}")
                        partial = True

            return NativeAnalysisResult(
                success=True,
                language="python",
                functions=functions,
                errors=errors,
                partial=partial,
            )

        except SyntaxError as e:
            return NativeAnalysisResult(
                success=False,
                language="python",
                errors=[f"Syntax error: {e}"],
            )

    def _py_extract_imports(self, tree: ast.AST) -> List[str]:
        """Extract all imports from Python AST.

        Reconstructs each import as a stable single-line string so the
        downstream regex-based collectors (e.g.
        ``_py_collect_import_targets``) can parse them uniformly.
        Relative imports preserve their leading dots — ``from .
        import handlers`` round-trips as ``"from . import handlers"``,
        not ``"from  import handlers"`` — so the import-target map can
        bind ``handlers`` to a path candidate, which the cross-file
        handler resolver needs for programmatic registrations like
        ``mcp.tool(name='x')(handlers.do_thing)``.
        """
        imports = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    stmt = f"import {alias.name}"
                    if alias.asname:
                        stmt += f" as {alias.asname}"
                    imports.append(stmt)
            elif isinstance(node, ast.ImportFrom):
                # Preserve the relative-import dot prefix from
                # ``node.level``. Without this, ``from . import x`` and
                # ``from ..pkg import x`` collapse to bare ``from
                # import x`` / ``from pkg import x`` respectively, both
                # of which fail the ``^from\s+(\S+)\s+import\s+...``
                # regex that the import-target collector uses to bind
                # names to module paths.
                level = node.level or 0
                module = ("." * level) + (node.module or "")
                for alias in node.names:
                    stmt = f"from {module} import {alias.name}"
                    if alias.asname:
                        stmt += f" as {alias.asname}"
                    imports.append(stmt)
        return imports

    def _py_extract_function(
        self, node: Union[ast.FunctionDef, ast.AsyncFunctionDef], module_imports: List[str]
    ) -> FunctionContext:
        """Extract FunctionContext from Python function AST node with full dataflow analysis.
        
        Uses the existing ForwardDataflowAnalysis infrastructure for proper
        CFG-based taint tracking with shape-aware analysis.
        """
        name = node.name
        docstring = ast.get_docstring(node)
        line_number = node.lineno

        # Extract decorators from AST
        decorator_types = []
        decorator_params: Dict[str, Dict[str, Any]] = {}
        for dec in node.decorator_list:
            dec_name = self._py_get_node_name(dec)
            decorator_types.append(dec_name)
            if isinstance(dec, ast.Call):
                dec_params = self._py_extract_call_kwargs(dec)
                if dec_params:
                    decorator_params[dec_name] = dec_params

        for _dec_name, params in decorator_params.items():
            if "name" in params:
                raw_name = params["name"]
                if isinstance(raw_name, str):
                    try:
                        name = ast.literal_eval(raw_name)
                    except (ValueError, SyntaxError):
                        name = raw_name
                else:
                    name = raw_name
            if "description" in params and not docstring:
                raw_desc = params["description"]
                if isinstance(raw_desc, str):
                    try:
                        docstring = ast.literal_eval(raw_desc)
                    except (ValueError, SyntaxError):
                        docstring = raw_desc
                else:
                    docstring = raw_desc

        # Extract parameters from AST
        parameters = []
        param_names = []
        for arg in node.args.args:
            param_info: Dict[str, Any] = {"name": arg.arg}
            if arg.annotation:
                param_info["type"] = self._py_unparse_safe(arg.annotation)
            parameters.append(param_info)
            param_names.append(arg.arg)

        # Extract return type from AST
        return_type = self._py_unparse_safe(node.returns) if node.returns else None
        
        # Use existing ForwardDataflowAnalysis for proper CFG-based taint tracking
        parameter_flows = self._py_analyze_dataflow_full(node, param_names)
        
        # Detect security operations via dataflow
        security_ops = self._py_detect_security_ops(node)

        # Extract ALL function calls from AST
        function_calls = []
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                function_calls.append({
                    "name": self._py_get_node_name(child.func),
                    "args": [self._py_unparse_safe(a) for a in child.args],
                    "kwargs": {kw.arg: self._py_unparse_safe(kw.value) for kw in child.keywords if kw.arg},
                    "line": getattr(child, "lineno", 0),
                })

        # Extract ALL assignments from AST
        assignments = []
        for child in ast.walk(node):
            if isinstance(child, ast.Assign):
                for target in child.targets:
                    assignments.append({
                        "target": self._py_unparse_safe(target),
                        "value": self._py_unparse_safe(child.value),
                        "line": getattr(child, "lineno", 0),
                    })
            elif isinstance(child, ast.AnnAssign):
                assignments.append({
                    "target": self._py_unparse_safe(child.target),
                    "annotation": self._py_unparse_safe(child.annotation),
                    "value": self._py_unparse_safe(child.value) if child.value else None,
                    "line": getattr(child, "lineno", 0),
                })
            elif isinstance(child, ast.AugAssign):
                assignments.append({
                    "target": self._py_unparse_safe(child.target),
                    "op": child.op.__class__.__name__,
                    "value": self._py_unparse_safe(child.value),
                    "line": getattr(child, "lineno", 0),
                })

        # Extract control flow from AST
        control_flow = {
            "if_statements": [{"line": n.lineno, "test": self._py_unparse_safe(n.test)}
                             for n in ast.walk(node) if isinstance(n, ast.If)],
            "for_loops": [{"line": n.lineno, "target": self._py_unparse_safe(n.target),
                          "iter": self._py_unparse_safe(n.iter)}
                         for n in ast.walk(node) if isinstance(n, (ast.For, ast.AsyncFor))],
            "while_loops": [{"line": n.lineno, "test": self._py_unparse_safe(n.test)}
                           for n in ast.walk(node) if isinstance(n, ast.While)],
            "try_blocks": [{"line": n.lineno} for n in ast.walk(node) if isinstance(n, ast.Try)],
            "with_statements": [{"line": n.lineno, "items": [self._py_unparse_safe(i.context_expr) for i in n.items]}
                               for n in ast.walk(node) if isinstance(n, (ast.With, ast.AsyncWith))],
        }

        # Extract ALL constants from AST
        constants: Dict[str, Any] = {}
        for child in ast.walk(node):
            if isinstance(child, ast.Assign):
                for target in child.targets:
                    if isinstance(target, ast.Name) and isinstance(child.value, ast.Constant):
                        constants[target.id] = child.value.value

        # Extract variable dependencies from AST
        var_deps: Dict[str, List[str]] = {}
        for child in ast.walk(node):
            if isinstance(child, ast.Assign):
                for target in child.targets:
                    if isinstance(target, ast.Name):
                        deps = [n.id for n in ast.walk(child.value) if isinstance(n, ast.Name)]
                        var_deps[target.id] = deps

        # Extract ALL string literals from AST
        string_literals = []
        for child in ast.walk(node):
            if isinstance(child, ast.Constant) and isinstance(child.value, str):
                if child.value and len(child.value) <= 500:
                    string_literals.append(child.value)
        string_literals = list(set(string_literals))[:50]

        # Extract ALL return expressions from AST
        return_expressions = []
        for child in ast.walk(node):
            if isinstance(child, ast.Return) and child.value:
                return_expressions.append(self._py_unparse_safe(child.value))

        # Extract exception handlers from AST
        exception_handlers = []
        for child in ast.walk(node):
            if isinstance(child, ast.ExceptHandler):
                exception_handlers.append({
                    "line": child.lineno,
                    "type": self._py_unparse_safe(child.type) if child.type else "Exception",
                    "name": child.name,
                    "body_size": len(child.body),
                })

        # Extract global/nonlocal from AST
        global_writes = []
        for child in ast.walk(node):
            if isinstance(child, ast.Global):
                for name in child.names:
                    global_writes.append({"type": "global", "name": name, "line": child.lineno})
            elif isinstance(child, ast.Nonlocal):
                for name in child.names:
                    global_writes.append({"type": "nonlocal", "name": name, "line": child.lineno})

        # Extract attribute access from AST
        attribute_access = []
        for child in ast.walk(node):
            if isinstance(child, ast.Attribute):
                attribute_access.append({
                    "object": self._py_unparse_safe(child.value),
                    "attr": child.attr,
                    "line": getattr(child, "lineno", 0),
                })
        attribute_access = attribute_access[:50]

        # Extract subscript access from AST
        subscript_access = []
        for child in ast.walk(node):
            if isinstance(child, ast.Subscript):
                subscript_access.append({
                    "value": self._py_unparse_safe(child.value),
                    "slice": self._py_unparse_safe(child.slice),
                    "line": getattr(child, "lineno", 0),
                })

        # Calculate complexity from AST
        complexity = 1
        for child in ast.walk(node):
            if isinstance(child, (ast.If, ast.For, ast.While, ast.ExceptHandler, ast.With)):
                complexity += 1
            elif isinstance(child, ast.BoolOp):
                complexity += len(child.values) - 1

        # Build dataflow summary with taint info
        dataflow_summary = {
            "total_statements": len([n for n in ast.walk(node) if isinstance(n, ast.stmt)]),
            "total_expressions": len([n for n in ast.walk(node) if isinstance(n, ast.expr)]),
            "complexity": complexity,
            "subscript_access": subscript_access[:20],
            "param_flows": {p["parameter_name"]: {
                "reaches_calls": p.get("reaches_calls", []),
                "reaches_returns": p.get("reaches_returns", False),
                "reaches_external": p.get("reaches_external", False),
            } for p in parameter_flows},
        }

        # Build FunctionContext with dataflow analysis results
        return FunctionContext(
            name=name,
            decorator_types=decorator_types,
            decorator_params=decorator_params,
            docstring=docstring,
            parameters=parameters,
            return_type=return_type,
            line_number=line_number,
            imports=module_imports,
            function_calls=function_calls,
            assignments=assignments,
            control_flow=control_flow,
            parameter_flows=parameter_flows,  # Already list of dicts
            constants=constants,
            variable_dependencies=var_deps,
            has_file_operations=security_ops["has_file_operations"],
            has_network_operations=security_ops["has_network_operations"],
            has_subprocess_calls=security_ops["has_subprocess_calls"],
            has_eval_exec=security_ops["has_eval_exec"],
            has_dangerous_imports=any(d in " ".join(module_imports) for d in ["subprocess", "os", "pickle", "marshal"]),
            dataflow_summary=dataflow_summary,
            string_literals=string_literals,
            return_expressions=return_expressions,
            exception_handlers=exception_handlers,
            env_var_access=[],
            global_writes=global_writes,
            attribute_access=attribute_access,
        )

    def _py_get_node_name(self, node: ast.expr) -> str:
        """Get name from any AST expression node."""
        if isinstance(node, ast.Name):
            return node.id
        elif isinstance(node, ast.Attribute):
            parts = []
            current: ast.expr = node
            while isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value
            if isinstance(current, ast.Name):
                parts.append(current.id)
            return ".".join(reversed(parts))
        elif isinstance(node, ast.Call):
            return self._py_get_node_name(node.func)
        else:
            return self._py_unparse_safe(node)

    def _py_extract_call_kwargs(self, call: ast.Call) -> Dict[str, Any]:
        """Extract keyword arguments from a call node."""
        kwargs: Dict[str, Any] = {}
        for kw in call.keywords:
            if kw.arg:
                kwargs[kw.arg] = self._py_unparse_safe(kw.value)
        return kwargs

    def _py_unparse_safe(self, node: Optional[ast.AST]) -> str:
        """Safely unparse an AST node to string."""
        if node is None:
            return ""
        try:
            return ast.unparse(node)
        except Exception:
            return f"<{node.__class__.__name__}>"

    def _py_analyze_dataflow_full(
        self, node: Union[ast.FunctionDef, ast.AsyncFunctionDef], param_names: List[str]
    ) -> List[Dict[str, Any]]:
        """Perform full dataflow analysis using existing ForwardDataflowAnalysis.
        
        This leverages the CFG-based taint tracking infrastructure from
        mcpscanner.core.static_analysis.dataflow and taint modules.
        """
        try:
            # Create a function-specific source for the parser
            func_source = ast.unparse(node)
            func_parser = PythonParser(func_source)
            func_parser.parse()
            
            # Use ForwardDataflowAnalysis for proper CFG-based analysis
            tracker = ForwardDataflowAnalysis(func_parser, param_names)
            flows = tracker.analyze_forward_flows()
            
            # Convert FlowPath objects to dicts for FunctionContext
            return [{
                "parameter_name": flow.parameter_name,
                "operations": flow.operations,
                "reaches_calls": flow.reaches_calls,
                "reaches_assignments": flow.reaches_assignments,
                "reaches_returns": flow.reaches_returns,
                "reaches_external": flow.reaches_external,
            } for flow in flows]
        except Exception as e:
            self.logger.debug(f"Full dataflow analysis failed, using simple analysis: {e}")
            # Fallback to simple analysis
            return self._py_analyze_dataflow_simple(node, param_names)

    def _py_analyze_dataflow_simple(
        self, node: Union[ast.FunctionDef, ast.AsyncFunctionDef], param_names: List[str]
    ) -> List[Dict[str, Any]]:
        """Simple dataflow analysis fallback when full analysis fails."""
        # Reset taint environment
        self._taint_env = {}
        for pname in param_names:
            self._taint_env[pname] = TaintInfo(status=TaintStatus.TAINTED, sources={pname})
        
        flows = {name: {"parameter_name": name, "operations": [], "reaches_calls": [], 
                       "reaches_assignments": [], "reaches_returns": False, "reaches_external": False} 
                for name in param_names}
        
        external_patterns = {"open", "read", "write", "requests", "urllib", "subprocess", "os.system", "eval", "exec"}
        
        for child in ast.walk(node):
            if isinstance(child, ast.Assign):
                rhs_taint = self._py_eval_taint(child.value)
                for target in child.targets:
                    if isinstance(target, ast.Name):
                        self._taint_env[target.id] = rhs_taint
                        if rhs_taint.is_tainted():
                            for param in param_names:
                                if param in rhs_taint.sources:
                                    flows[param]["reaches_assignments"].append(target.id)
            
            elif isinstance(child, ast.Call):
                call_name = self._py_get_node_name(child.func)
                for arg in [*child.args, *(kw.value for kw in child.keywords)]:
                    arg_taint = self._py_eval_taint(arg)
                    if arg_taint.is_tainted():
                        for param in param_names:
                            if param in arg_taint.sources:
                                flows[param]["reaches_calls"].append(call_name)
                                if any(p in call_name for p in external_patterns):
                                    flows[param]["reaches_external"] = True
                # A method called on tracked data is reached by it: p.write_text()
                if isinstance(child.func, ast.Attribute):
                    receiver_taint = self._py_eval_taint(child.func.value)
                    if receiver_taint.is_tainted():
                        for param in param_names:
                            if param in receiver_taint.sources:
                                flows[param]["reaches_calls"].append(call_name)
                                # Match the method name only, not the receiver's
                                if any(p in child.func.attr for p in external_patterns):
                                    flows[param]["reaches_external"] = True
            
            elif isinstance(child, ast.Return) and child.value:
                ret_taint = self._py_eval_taint(child.value)
                if ret_taint.is_tainted():
                    for param in param_names:
                        if param in ret_taint.sources:
                            flows[param]["reaches_returns"] = True
        
        return list(flows.values())

    def _py_eval_taint(self, expr: ast.AST) -> TaintInfo:
        """Evaluate taint of a Python expression."""
        if isinstance(expr, ast.Name):
            return self._taint_env.get(expr.id, TaintInfo())
        elif isinstance(expr, ast.Attribute):
            return self._py_eval_taint(expr.value)
        elif isinstance(expr, ast.Subscript):
            return self._py_eval_taint(expr.value)
        elif isinstance(expr, ast.Call):
            result = TaintInfo()
            for arg in expr.args:
                result = result.merge(self._py_eval_taint(arg))
            for kw in expr.keywords:
                result = result.merge(self._py_eval_taint(kw.value))
            # A method call returns data derived from its receiver: cmd.strip()
            if isinstance(expr.func, ast.Attribute):
                result = result.merge(self._py_eval_taint(expr.func.value))
            return result
        elif isinstance(expr, ast.BinOp):
            left = self._py_eval_taint(expr.left)
            right = self._py_eval_taint(expr.right)
            return left.merge(right)
        elif isinstance(expr, ast.JoinedStr):
            result = TaintInfo()
            for value in expr.values:
                if isinstance(value, ast.FormattedValue):
                    result = result.merge(self._py_eval_taint(value.value))
            return result
        elif isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            result = TaintInfo()
            for elt in expr.elts:
                result = result.merge(self._py_eval_taint(elt))
            return result
        elif isinstance(expr, ast.Dict):
            result = TaintInfo()
            for v in expr.values:
                if v:
                    result = result.merge(self._py_eval_taint(v))
            return result
        return TaintInfo()

    def _py_set_importlib_bindings(self, tree: ast.AST) -> None:
        """Remember module-level names that refer to ``importlib``."""
        modules, functions = self._py_importlib_bindings(getattr(tree, "body", []))
        self._py_importlib_modules = modules
        self._py_import_module_names = functions

    def _py_importlib_names_for(self, node: ast.AST) -> Tuple[Set[str], Set[str]]:
        """Module-level importlib names plus imports local to ``node``."""
        modules = set(getattr(self, "_py_importlib_modules", ()))
        functions = set(getattr(self, "_py_import_module_names", ()))
        body = getattr(node, "body", None)
        if isinstance(body, list):
            local_modules, local_functions = self._py_importlib_bindings(body)
            modules.update(local_modules)
            functions.update(local_functions)
        return modules, functions

    def _py_importlib_bindings(
        self, stmts: List[ast.stmt]
    ) -> Tuple[Set[str], Set[str]]:
        """Names bound to the ``importlib`` module or to ``import_module``.

        ``import importlib as il`` binds ``il``. ``from importlib import
        import_module as load`` binds ``load``. ``import importlib.util as
        util`` does not: that name is the util submodule, not ``importlib``.
        Nested functions are skipped so one function's import does not leak
        into another.
        """
        modules: Set[str] = set()
        functions: Set[str] = set()
        for stmt in self._py_iter_import_stmts(stmts):
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    if alias.asname:
                        if alias.name == "importlib":
                            modules.add(alias.asname)
                    elif alias.name == "importlib" or alias.name.startswith(
                        "importlib."
                    ):
                        modules.add("importlib")
            elif isinstance(stmt, ast.ImportFrom):
                if (stmt.level or 0) == 0 and stmt.module == "importlib":
                    for alias in stmt.names:
                        if alias.name == "import_module":
                            functions.add(alias.asname or alias.name)
        return modules, functions

    def _py_iter_import_stmts(self, stmts: List[ast.stmt]) -> Iterator[ast.stmt]:
        """Yield imports, descending into blocks but not nested defs."""
        for stmt in stmts:
            if isinstance(
                stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
            ):
                continue
            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                yield stmt
            for block in self._py_nested_stmt_bodies(stmt):
                yield from self._py_iter_import_stmts(block)

    @staticmethod
    def _py_nested_stmt_bodies(stmt: ast.stmt) -> List[List[ast.stmt]]:
        bodies: List[List[ast.stmt]] = []
        for name in ("body", "orelse", "finalbody"):
            block = getattr(stmt, name, None)
            if isinstance(block, list) and block and isinstance(block[0], ast.stmt):
                bodies.append(block)
        if isinstance(stmt, ast.Try):
            for handler in stmt.handlers:
                bodies.append(handler.body)
        if isinstance(stmt, ast.Match):
            for case in stmt.cases:
                bodies.append(case.body)
        return bodies

    @staticmethod
    def _py_call_is_dynamic_load(
        call_name: str,
        eval_exact: Set[str],
        eval_methods: Set[str],
        module_aliases: Set[str],
        function_aliases: Set[str],
    ) -> bool:
        """True when ``call_name`` loads or executes code.

        ``import_module`` matches only as a bare call, as
        ``importlib.import_module``, or as ``alias.import_module`` when
        ``alias`` was imported from ``importlib``. A leaf match would also
        flag ``custom_loader.import_module``.
        """
        if call_name in eval_exact or call_name in function_aliases:
            return True
        leaf = call_name.rsplit(".", 1)[-1]
        if leaf in eval_methods:
            return True
        if call_name.count(".") == 1:
            head, attr = call_name.split(".", 1)
            if attr == "import_module" and head in module_aliases:
                return True
        return False

    def _py_detect_security_ops(self, node: ast.AST) -> Dict[str, bool]:
        """Detect security-relevant operations via dataflow analysis."""
        has_file = False
        has_network = False
        has_subprocess = False
        has_eval = False
        
        file_patterns = {"open", "read", "write", "close", "os.remove", "os.unlink", "shutil", "pathlib"}
        network_patterns = {"requests", "urllib", "http", "httpx", "aiohttp", "socket"}
        subprocess_patterns = {"subprocess", "os.system", "os.popen", "os.exec"}
        eval_exact = {
            "eval",
            "exec",
            "compile",
            "__import__",
            "builtins.eval",
            "builtins.exec",
            "builtins.compile",
            "builtins.__import__",
            "importlib.import_module",
            # Bare name only. It is not a leaf: ``custom_loader.import_module``
            # is a different object.
            "import_module",
        }
        # ``exec_module`` and the deprecated ``load_module`` run the module.
        # ``spec_from_file_location`` and ``module_from_spec`` only build the
        # module object, so they are not execution. Matched by leaf so
        # ``spec.loader.exec_module`` counts, without treating an arbitrary
        # ``.execute`` method as eval. ``import_module`` stays out of this
        # set for the same reason.
        eval_methods = {"exec_module", "load_module"}
        module_aliases, function_aliases = self._py_importlib_names_for(node)

        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                call_name = self._py_get_node_name(child.func)

                if any(p in call_name for p in file_patterns):
                    has_file = True
                if any(p in call_name for p in network_patterns):
                    has_network = True
                if any(p in call_name for p in subprocess_patterns):
                    has_subprocess = True
                if self._py_call_is_dynamic_load(
                    call_name,
                    eval_exact,
                    eval_methods,
                    module_aliases,
                    function_aliases,
                ):
                    has_eval = True
        
        return {
            "has_file_operations": has_file,
            "has_network_operations": has_network,
            "has_subprocess_calls": has_subprocess,
            "has_eval_exec": has_eval,
        }

    def _py_build_function_index(
        self,
        class_methods: Dict[
            str, Dict[str, Union[ast.FunctionDef, ast.AsyncFunctionDef]]
        ],
        functions_by_name: Dict[
            str, Union[ast.FunctionDef, ast.AsyncFunctionDef]
        ],
    ) -> Dict[str, Union[ast.FunctionDef, ast.AsyncFunctionDef]]:
        """Index module functions and class methods for callee resolution."""
        index: Dict[str, Union[ast.FunctionDef, ast.AsyncFunctionDef]] = {}
        index.update(functions_by_name)
        for cls_name, methods in class_methods.items():
            for meth_name, meth_node in methods.items():
                index[f"{cls_name}.{meth_name}"] = meth_node
        return index

    def _py_find_enclosing_class(
        self,
        tree: ast.AST,
        func_node: Union[ast.FunctionDef, ast.AsyncFunctionDef],
    ) -> Optional[str]:
        """Return the class name directly enclosing ``func_node``, if any."""
        for cls in ast.walk(tree):
            if not isinstance(cls, ast.ClassDef):
                continue
            for stmt in cls.body:
                if stmt is func_node:
                    return cls.name
        return None

    def _py_build_instance_class_map(
        self,
        node: Union[ast.FunctionDef, ast.AsyncFunctionDef],
        *,
        enclosing_class: Optional[str] = None,
    ) -> Dict[str, str]:
        """Map local instance variables to constructor class names in-scope only."""
        mapping: Dict[str, str] = {}
        if enclosing_class:
            mapping["self"] = enclosing_class
            mapping["cls"] = enclosing_class

        def record_assign(target: ast.expr, value: ast.expr) -> None:
            if not isinstance(target, ast.Name):
                return
            if not isinstance(value, ast.Call):
                return
            callee = value.func
            if isinstance(callee, ast.Name):
                mapping[target.id] = callee.id
            elif isinstance(callee, ast.Attribute) and isinstance(
                callee.value, ast.Name
            ):
                mapping[target.id] = f"{callee.value.id}.{callee.attr}"

        def walk_stmts(stmts: List[ast.stmt]) -> None:
            for stmt in stmts:
                if isinstance(
                    stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                ):
                    continue
                if isinstance(stmt, ast.Assign):
                    for target in stmt.targets:
                        record_assign(target, stmt.value)
                elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                    record_assign(stmt.target, stmt.value)
                elif isinstance(stmt, ast.If):
                    walk_stmts(stmt.body)
                    walk_stmts(stmt.orelse)
                elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                    walk_stmts(stmt.body)
                    walk_stmts(stmt.orelse)
                elif isinstance(stmt, ast.While):
                    walk_stmts(stmt.body)
                    walk_stmts(stmt.orelse)
                elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                    walk_stmts(stmt.body)
                elif isinstance(stmt, ast.Try):
                    walk_stmts(stmt.body)
                    walk_stmts(stmt.orelse)
                    for handler in stmt.handlers:
                        walk_stmts(handler.body)
                elif isinstance(stmt, ast.Match):
                    for case in stmt.cases:
                        walk_stmts(case.body)

        walk_stmts(node.body)
        return mapping

    def _py_collect_call_refs(
        self, node: Union[ast.FunctionDef, ast.AsyncFunctionDef]
    ) -> List[str]:
        """Collect normalized call-site names from a function body."""
        refs: List[str] = []
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                name = self._py_get_node_name(child.func)
                if name:
                    refs.append(name)
        return refs

    def _py_resolve_indexed_call(
        self,
        ref: str,
        index: Dict[str, Union[ast.FunctionDef, ast.AsyncFunctionDef]],
        instance_map: Dict[str, str],
    ) -> Optional["tuple[str, Union[ast.FunctionDef, ast.AsyncFunctionDef]]"]:
        """Resolve a call reference to a same-file function/method node."""
        if ref in index:
            return ref, index[ref]
        if ref.startswith(("self.", "cls.")):
            root_name, attr = ref.split(".", 1)
            cls = instance_map.get(root_name)
            if cls:
                qualified = f"{cls}.{attr}"
                if qualified in index:
                    return qualified, index[qualified]
        if "." in ref:
            base, attr = ref.rsplit(".", 1)
            if base in instance_map:
                qualified = f"{instance_map[base]}.{attr}"
                if qualified in index:
                    return qualified, index[qualified]
        return None

    def _py_call_ref_matches_dangerous(
        self,
        call: str,
        dangerous_refs: Set[str],
        instance_map: Dict[str, str],
    ) -> bool:
        """Return whether a handler call site reaches a dangerous callee."""
        if call in dangerous_refs:
            return True
        if "." in call:
            base, attr = call.rsplit(".", 1)
            if base in instance_map:
                qualified = f"{instance_map[base]}.{attr}"
                if qualified in dangerous_refs:
                    return True
        for dref in dangerous_refs:
            if call.endswith("." + dref) or dref.endswith("." + call):
                return True
            dref_leaf = dref.rsplit(".", 1)[-1]
            call_leaf = call.rsplit(".", 1)[-1]
            if call_leaf == dref_leaf and call_leaf:
                return True
        return False

    def _py_sync_param_flow_summary(self, ctx: FunctionContext) -> None:
        """Keep ``dataflow_summary['param_flows']`` aligned with ``parameter_flows``."""
        summary = dict(ctx.dataflow_summary or {})
        summary["param_flows"] = {
            flow["parameter_name"]: {
                "reaches_calls": flow.get("reaches_calls", []),
                "reaches_returns": flow.get("reaches_returns", False),
                "reaches_external": flow.get("reaches_external", False),
            }
            for flow in ctx.parameter_flows
            if flow.get("parameter_name")
        }
        ctx.dataflow_summary = summary

    def _py_enrich_capability_with_callees(
        self,
        ctx: FunctionContext,
        handler_node: Union[ast.FunctionDef, ast.AsyncFunctionDef],
        tree: ast.AST,
        class_methods: Dict[
            str, Dict[str, Union[ast.FunctionDef, ast.AsyncFunctionDef]]
        ],
        functions_by_name: Dict[
            str, Union[ast.FunctionDef, ast.AsyncFunctionDef]
        ],
    ) -> None:
        """Fold sinks reachable through same-file Python callees into ``ctx``.

        MCP tool handlers often delegate dangerous work to helpers (e.g.
        ``execute_shell_command`` -> ``ShellExecutor.execute_command`` ->
        ``subprocess.run(..., shell=True)``). Without callee enrichment the
        handler misses the subprocess flag and behavioral alignment reports SAFE.
        """
        index = self._py_build_function_index(class_methods, functions_by_name)
        if not index:
            return

        enclosing_class = self._py_find_enclosing_class(tree, handler_node)
        instance_map = self._py_build_instance_class_map(
            handler_node, enclosing_class=enclosing_class
        )
        handler_key = (
            f"{enclosing_class}.{handler_node.name}"
            if enclosing_class
            else handler_node.name
        )
        visited: Set[str] = set()
        reachable: List[
            Tuple[str, Union[ast.FunctionDef, ast.AsyncFunctionDef]]
        ] = []
        call_edges: Dict[str, Set[str]] = {}
        frontier: List[
            Tuple[Union[ast.FunctionDef, ast.AsyncFunctionDef], int, str]
        ] = [(handler_node, 0, handler_key)]

        while frontier:
            node, depth, caller_key = frontier.pop()
            if depth >= 3:
                continue
            node_class = (
                enclosing_class
                if node is handler_node
                else self._py_find_enclosing_class(tree, node)
            )
            local_instances = self._py_build_instance_class_map(
                node, enclosing_class=node_class
            )
            for ref in self._py_collect_call_refs(node):
                resolved = self._py_resolve_indexed_call(
                    ref, index, local_instances
                )
                if resolved is None:
                    continue
                resolved_key, target = resolved
                if caller_key:
                    call_edges.setdefault(caller_key, set()).add(resolved_key)
                if resolved_key in visited:
                    continue
                if (
                    isinstance(target, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and target is handler_node
                ):
                    continue
                visited.add(resolved_key)
                reachable.append((resolved_key, target))
                frontier.append((target, depth + 1, resolved_key))

        if not reachable:
            return

        dangerous_refs: Set[str] = set()
        reachable_names = list(ctx.reachable_functions or [])
        for resolved_key, target in reachable:
            if resolved_key not in reachable_names:
                reachable_names.append(resolved_key)
            try:
                ops = self._py_detect_security_ops(target)
            except Exception as e:  # pragma: no cover - defensive
                self.logger.debug(
                    "Python callee security-op analysis failed for %r: %s",
                    resolved_key,
                    e,
                )
                continue
            ctx.has_file_operations = ctx.has_file_operations or ops[
                "has_file_operations"
            ]
            ctx.has_network_operations = ctx.has_network_operations or ops[
                "has_network_operations"
            ]
            ctx.has_subprocess_calls = ctx.has_subprocess_calls or ops[
                "has_subprocess_calls"
            ]
            ctx.has_eval_exec = ctx.has_eval_exec or ops["has_eval_exec"]
            if any(ops.values()):
                dangerous_refs.add(resolved_key)

        dangerous = set(dangerous_refs)
        changed = True
        while changed:
            changed = False
            for caller, callees in call_edges.items():
                if caller in dangerous:
                    continue
                if any(callee in dangerous for callee in callees):
                    dangerous.add(caller)
                    changed = True

        ctx.reachable_functions = reachable_names

        if dangerous:
            for flow in ctx.parameter_flows:
                reaches = flow.get("reaches_calls") or []
                for call in reaches:
                    if self._py_call_ref_matches_dangerous(
                        str(call), dangerous, instance_map
                    ):
                        flow["reaches_external"] = True
                        break

        self._py_sync_param_flow_summary(ctx)

    # =========================================================================
    # Generic Tree-sitter Analysis - Supports all non-Python languages
    # =========================================================================

    def _analyze_tree_sitter(self) -> NativeAnalysisResult:
        """Analyze source code using tree-sitter AST (generic for all languages)."""
        # Get the language module
        lang_mod = _get_language_module(self.language)
        if lang_mod is None:
            return NativeAnalysisResult(
                success=False,
                language=self.language,
                errors=[f"tree-sitter-{self.language} not available. Install: pip install tree-sitter-{self.language.replace('_', '-')}"],
            )

        functions = []
        errors = []

        try:
            # Get the language object
            if self.language == "typescript":
                lang = Language(lang_mod.language_typescript())
            elif self.language == "php":
                lang = Language(lang_mod.language_php())
            else:
                lang = Language(lang_mod.language())

            parser = Parser(lang)
            tree = parser.parse(self.source_bytes)

            # Extract imports from AST
            imports = self._ts_extract_imports(tree.root_node)

            # Extract all functions from AST
            self._ts_extract_functions(tree.root_node, imports, functions)

            return NativeAnalysisResult(
                success=True,
                language=self.language,
                functions=functions,
                errors=errors,
            )

        except Exception as e:
            return NativeAnalysisResult(
                success=False,
                language=self.language,
                errors=[f"Parse error: {e}"],
            )

    def _ts_extract_imports(self, root: "Node") -> List[str]:
        """Extract all imports from tree-sitter AST."""
        imports = []

        def visit(node: "Node"):
            # ES6 imports
            if node.type == "import_statement":
                imports.append(self._ts_get_node_text(node))
            # CommonJS require
            elif node.type == "call_expression":
                func = node.child_by_field_name("function")
                if func and self._ts_get_node_text(func) == "require":
                    imports.append(self._ts_get_node_text(node))
            for child in node.children:
                visit(child)

        visit(root)
        return imports

    def _ts_extract_functions(
        self, node: "Node", imports: List[str], functions: List[FunctionContext], class_name: str = ""
    ):
        """Recursively extract all functions from tree-sitter AST."""
        # Get function types for this language
        func_types = self.FUNCTION_NODE_TYPES.get(self.language, set())
        class_types = self.CLASS_NODE_TYPES.get(self.language, set())

        if node.type in func_types:
            try:
                ctx = self._ts_extract_function_context(node, imports, class_name)
                if ctx:
                    functions.append(ctx)
            except Exception as e:
                self.logger.warning(f"Failed to extract function: {e}")

        # Track class context
        current_class = class_name
        if node.type in class_types:
            name_node = node.child_by_field_name("name")
            if name_node:
                current_class = self._ts_get_node_text(name_node)

        # Recurse
        for child in node.children:
            self._ts_extract_functions(child, imports, functions, current_class)

    def _ts_extract_function_context(
        self, node: "Node", imports: List[str], class_name: str
    ) -> Optional[FunctionContext]:
        """Extract FunctionContext from tree-sitter function node with dataflow."""
        # Reset taint environment for this function
        self._taint_env = {}
        
        # Get function name
        name = self._ts_get_function_name(node)
        if class_name:
            name = f"{class_name}.{name}"

        # Get line number
        line_number = node.start_point[0] + 1

        # Extract parameters from AST and initialize taint tracking
        parameters = self._ts_extract_parameters(node)
        param_names = [p.get("name", "") for p in parameters if p.get("name")]
        for pname in param_names:
            self._taint_env[pname] = TaintInfo(status=TaintStatus.TAINTED, sources={pname})

        # Extract return type from AST (TypeScript)
        return_type = self._ts_extract_return_type(node)

        # Extract docstring/JSDoc from AST
        docstring = self._ts_extract_docstring(node)
        anno_description = self._parse_description_from_annotations(node)
        if anno_description:
            if not docstring:
                docstring = anno_description

        # Extract decorators from AST (TypeScript)
        decorator_types = self._ts_extract_decorators(node)

        # Extract ALL function calls from AST
        function_calls = self._ts_extract_calls(node)

        # Extract ALL assignments from AST
        assignments = self._ts_extract_assignments(node)

        # Extract control flow from AST
        control_flow = self._ts_extract_control_flow(node)

        # Extract ALL string literals from AST
        string_literals = self._ts_extract_strings(node)

        # Extract return expressions from AST
        return_expressions = self._ts_extract_returns(node)

        # Extract exception handlers from AST
        exception_handlers = self._ts_extract_catch_clauses(node)

        # Extract variable declarations from AST
        constants = self._ts_extract_constants(node)

        # Calculate complexity from AST
        complexity = self._ts_calculate_complexity(node)
        
        # Perform full CFG-based dataflow analysis
        parameter_flows = self._ts_analyze_dataflow_full(node, param_names)
        
        # Detect security operations
        security_ops = self._ts_detect_security_ops(node)
        
        # Extract raw context for LLM to parse tool descriptions
        raw_context = self._ts_extract_raw_context(node)
        
        # Build dataflow summary with raw context for LLM
        dataflow_summary = {
            "complexity": complexity,
            "param_flows": {p["parameter_name"]: {
                "reaches_calls": p.get("reaches_calls", []),
                "reaches_returns": p.get("reaches_returns", False),
                "reaches_external": p.get("reaches_external", False),
            } for p in parameter_flows},
            # Include raw context so LLM can parse tool descriptions
            "raw_decorator_context": raw_context,
        }

        return FunctionContext(
            name=name,
            decorator_types=decorator_types,
            decorator_params={},  # Empty - LLM will parse from raw_decorator_context
            docstring=docstring,
            parameters=parameters,
            return_type=return_type,
            line_number=line_number,
            imports=imports,
            function_calls=function_calls,
            assignments=assignments,
            control_flow=control_flow,
            parameter_flows=parameter_flows,  # Already list of dicts
            constants=constants,
            variable_dependencies={},
            has_file_operations=security_ops["has_file_operations"],
            has_network_operations=security_ops["has_network_operations"],
            has_subprocess_calls=security_ops["has_subprocess_calls"],
            has_eval_exec=security_ops["has_eval_exec"],
            has_dangerous_imports=False,
            dataflow_summary=dataflow_summary,
            string_literals=string_literals,
            return_expressions=return_expressions,
            exception_handlers=exception_handlers,
            env_var_access=[],
            global_writes=[],
            attribute_access=[],
            source=self._ts_get_node_text(node),
        )

    def _ts_get_node_text(self, node: "Node") -> str:
        """Get text content of a tree-sitter node."""
        node_text = getattr(node, "text", None)
        if node_text is not None:
            return node_text.decode("utf-8")
        return self.source_bytes[node.start_byte:node.end_byte].decode("utf-8")

    def _ts_get_function_name(self, node: "Node") -> str:
        """Extract function name from tree-sitter node."""
        # Try name field
        name_node = node.child_by_field_name("name")
        if name_node:
            return self._ts_get_node_text(name_node)

        # For arrow functions assigned to variables, look at parent
        if node.type == "arrow_function" and node.parent:
            if node.parent.type == "variable_declarator":
                name_node = node.parent.child_by_field_name("name")
                if name_node:
                    return self._ts_get_node_text(name_node)

        return "<anonymous>"

    def _ts_extract_parameters(self, node: "Node") -> List[Dict[str, Any]]:
        """Extract parameters from tree-sitter function node."""
        params = []
        params_node = node.child_by_field_name("parameters")
        if not params_node:
            # Try various parameter list names
            for child in node.children:
                if child.type in ("formal_parameters", "parameters", "parameter_list"):
                    params_node = child
                    break

        if params_node:
            for child in params_node.children:
                param_info: Dict[str, Any] = {}
                
                # Handle different parameter node types across languages
                if child.type == "identifier":
                    # Simple identifier (JS/TS)
                    param_info["name"] = self._ts_get_node_text(child)

                elif child.type in ("object_pattern", "array_pattern"):
                    # JS destructured parameter, e.g. ``({ command }) => ...``.
                    # Expand to its bound identifiers so taint tracking can
                    # match the names actually used in the body.
                    for bname in self._ts_extract_binding_identifiers(child):
                        params.append({"name": bname})
                    continue

                elif child.type in ("required_parameter", "optional_parameter", "rest_parameter"):
                    # TypeScript parameters
                    name_node = child.child_by_field_name("pattern") or child.child_by_field_name("name")
                    if name_node is not None and name_node.type in (
                        "object_pattern",
                        "array_pattern",
                    ):
                        # TS destructured parameter, e.g.
                        # ``async ({ command }: Args) => ...``. Expand to its
                        # bound identifiers (the literal pattern text
                        # ``{ command }`` never matches the body identifier).
                        for bname in self._ts_extract_binding_identifiers(name_node):
                            params.append({"name": bname})
                        continue
                    if name_node:
                        param_info["name"] = self._ts_get_node_text(name_node)
                    type_node = child.child_by_field_name("type")
                    if type_node:
                        param_info["type"] = self._ts_get_node_text(type_node)
                
                elif child.type == "parameter_declaration":
                    # Go parameters
                    for subchild in child.children:
                        if subchild.type == "identifier":
                            param_info["name"] = self._ts_get_node_text(subchild)
                            break
                    # Get type (last non-identifier child)
                    for subchild in reversed(child.children):
                        if subchild.type not in ("identifier", ","):
                            param_info["type"] = self._ts_get_node_text(subchild)
                            break
                
                elif child.type == "formal_parameter":
                    # Java/Kotlin parameters
                    name_node = child.child_by_field_name("name")
                    type_node = child.child_by_field_name("type")
                    if name_node:
                        param_info["name"] = self._ts_get_node_text(name_node)
                    if type_node:
                        param_info["type"] = self._ts_get_node_text(type_node)
                
                elif child.type == "simple_parameter":
                    # Ruby parameters
                    param_info["name"] = self._ts_get_node_text(child)
                
                elif child.type == "parameter":
                    # Rust/PHP/Swift parameters
                    name_node = child.child_by_field_name("pattern") or child.child_by_field_name("name")
                    if name_node:
                        param_info["name"] = self._ts_get_node_text(name_node)
                    type_node = child.child_by_field_name("type")
                    if type_node:
                        param_info["type"] = self._ts_get_node_text(type_node)
                
                if param_info.get("name"):
                    params.append(param_info)
        
        return params

    def _ts_extract_binding_identifiers(self, node: "Node") -> List[str]:
        """Flatten a JS/TS binding pattern into its bound identifier names.

        Destructured tool handlers (``async ({ command }) => ...``) are the
        norm for TypeScript/JavaScript MCP servers. Without expanding the
        pattern, the parameter is recorded as the literal text ``{ command }``,
        which never matches the identifier ``command`` used in the body. That
        breaks parameter -> sink taint flows, so a tool that runs its argument
        through ``execSync``/``eval`` looks SAFE. Expanding the pattern into
        ``command`` restores flow tracking parity with named-parameter
        languages (Go/Rust/Java).

        Handles object patterns (incl. ``{ key: binding }`` renames, ``...rest``,
        and ``{ x = default }`` defaults), array patterns, and nested patterns.
        Default-value expressions on the right-hand side are intentionally not
        descended into so unrelated identifiers are not treated as parameters.
        """
        names: List[str] = []

        def walk(n: "Node") -> None:
            t = n.type
            if t in (
                "identifier",
                "shorthand_property_identifier_pattern",
                "shorthand_property_identifier",
            ):
                names.append(self._ts_get_node_text(n))
                return
            if t == "pair_pattern":
                # ``key: binding`` -- the binding (value side) is in scope.
                value = n.child_by_field_name("value")
                if value is not None:
                    walk(value)
                return
            if t in ("rest_pattern", "rest_element"):
                for c in n.children:
                    if c.type in ("identifier", "object_pattern", "array_pattern"):
                        walk(c)
                return
            if t in ("assignment_pattern", "object_assignment_pattern"):
                # Default value (``{ x = 1 }`` / ``[a = 1]``): bind only the
                # left side; do not descend into the default expression.
                left = n.child_by_field_name("left")
                if left is not None:
                    walk(left)
                else:
                    for c in n.children:
                        if c.type in (
                            "identifier",
                            "object_pattern",
                            "array_pattern",
                            "shorthand_property_identifier_pattern",
                        ):
                            walk(c)
                            break
                return
            if t in ("object_pattern", "array_pattern"):
                for c in n.children:
                    walk(c)
                return

        walk(node)

        seen: Set[str] = set()
        ordered: List[str] = []
        for nm in names:
            if nm and nm not in seen:
                seen.add(nm)
                ordered.append(nm)
        return ordered

    @staticmethod
    def _ts_root(node: "Node") -> "Node":
        """Walk to the tree-sitter root from any node."""
        cur = node
        while cur.parent is not None:
            cur = cur.parent
        return cur

    @staticmethod
    def _ts_normalize_call_ref(ref: str) -> str:
        """Normalize a call-site reference for index lookup."""
        return ref.replace("::", ".").split("(")[0].strip()

    def _ts_ambiguous_bare_functions(self, root: "Node") -> Set[str]:
        """Return bare function names that map to multiple definitions."""
        cache_key = (id(root), self.language)
        store = getattr(self, "_func_index_ambiguous_cache", None)
        if store is None:
            return set()
        return store.get(cache_key, set())

    def _ts_ambiguous_qualified_functions(self, root: "Node") -> Set[str]:
        """Return qualified names that map to more than one definition."""
        cache_key = (id(root), self.language)
        store = getattr(self, "_func_index_ambiguous_qualified_cache", None)
        if store is None:
            return set()
        return store.get(cache_key, set())

    def _ts_resolve_indexed_function(
        self,
        ref: str,
        index: Dict[str, "Node"],
        ambiguous_bare: Set[str],
        enclosing_type: str = "",
        enclosing_impl: Optional["Node"] = None,
        ambiguous_qualified: Optional[Set[str]] = None,
        caller_module: str = "",
        module_fns: Optional[Dict[str, "Node"]] = None,
        module_ambiguous: Optional[Set[str]] = None,
    ) -> Optional[Tuple[str, "Node"]]:
        """Resolve a call reference, preferring qualified names.

        ``Self::foo`` resolves to the enclosing impl. ``self::foo`` is a
        free function in the current module. A value receiver
        (``client.execute``) may use a unique leaf. A Rust ``::`` path
        matches an indexed type, a same-file module function, or a
        turbofish such as ``Svc::<String>::helper``. ``String::new`` does
        not inherit another type's ``new``.
        """
        qualified_ambiguous = ambiguous_qualified or set()
        type_path = "::" in ref.split("(", 1)[0]
        normalized = self._ts_normalize_call_ref(ref)
        if not normalized:
            return None
        if (
            self.language == "rust"
            and enclosing_impl is not None
            and self._ts_ref_is_self(ref)
        ):
            return self._ts_resolve_rust_self_call(
                normalized, enclosing_impl, index, qualified_ambiguous
            )
        # ``self::item`` is a module path. Only a real ``self.`` / ``Self::``
        # receiver should be rewritten onto the enclosing type.
        if self._ts_ref_is_self(ref):
            normalized = self._ts_rewrite_self_call(normalized, enclosing_type)
        if normalized in qualified_ambiguous:
            return None
        if normalized in index:
            return normalized, index[normalized]
        if type_path:
            return self._ts_resolve_rust_type_path(
                normalized,
                index,
                qualified_ambiguous,
                caller_module,
                module_fns,
                module_ambiguous,
            )
        leaf = normalized.rsplit(".", 1)[-1]
        if not leaf or leaf in ambiguous_bare:
            return None
        matches = [
            k
            for k in index
            if not k.startswith("#")
            and k not in qualified_ambiguous
            and (k == leaf or k.endswith("." + leaf))
        ]
        nodes = {index[k].start_byte for k in matches}
        if len(nodes) != 1:
            return None
        key = max(matches, key=lambda k: (k.count("."), len(k)))
        return key, index[key]

    @staticmethod
    def _ts_ref_is_self(ref: str) -> bool:
        """Return whether ``ref`` is ``Self::`` or the method call ``self.``.

        ``self::helper`` is a path in the current module. Rewriting ``::``
        to ``.`` first would make that path look like ``self.helper``.
        """
        head = ref.split("(", 1)[0].strip()
        if head in {"Self", "self"}:
            return True
        if head.startswith(("Self::", "Self.")):
            return True
        if "::" in head:
            return False
        return head.startswith("self.")

    def _ts_resolve_rust_self_call(
        self,
        normalized: str,
        impl: "Node",
        index: Dict[str, "Node"],
        ambiguous: Set[str],
    ) -> Optional[Tuple[str, "Node"]]:
        """Resolve ``Self::method`` to this impl, else an inherent method."""
        leaf = normalized.rsplit(".", 1)[-1]
        if not leaf or leaf in {"Self", "self"}:
            return None
        impl_key = f"#{impl.start_byte}.{leaf}"
        if impl_key in index:
            node = index[impl_key]
            return self._ts_public_index_key(node, index, ambiguous, leaf), node
        type_node = impl.child_by_field_name("type")
        if type_node is None:
            return None
        rendered = self._ts_rust_rendered_type_name(type_node)
        base = self._ts_rust_impl_type_name(type_node)
        for key in (
            f"{rendered}.{leaf}" if rendered else "",
            f"{base}.{leaf}" if base and base != rendered else "",
        ):
            if key and key in index and key not in ambiguous:
                return key, index[key]
        return None

    def _ts_resolve_rust_type_path(
        self,
        normalized: str,
        index: Dict[str, "Node"],
        ambiguous: Set[str],
        caller_module: str = "",
        module_fns: Optional[Dict[str, "Node"]] = None,
        module_ambiguous: Optional[Set[str]] = None,
    ) -> Optional[Tuple[str, "Node"]]:
        """Resolve a Rust path without borrowing another type's leaf.

        ``self::helper`` is the free function in the caller's module.
        ``helpers::run`` and ``crate::helpers::run`` use the module index.
        ``Svc::<String>::helper`` prefers ``Svc<String>.helper``, then the
        blanket ``Svc.helper``. ``String::new`` and ``libloading::Library::new``
        stay unresolved when those owners are not in this file.
        """
        if "." not in normalized:
            return None
        qualifier, leaf = normalized.rsplit(".", 1)
        parsed = self._ts_rust_path_type(qualifier)
        if parsed is None or not leaf:
            return None
        path, args = parsed
        parts = path.split(".")
        owner_parts, free_module, rooted = self._ts_rust_resolved_owner(
            parts, caller_module
        )
        mod_fns = module_fns or {}
        mod_amb = module_ambiguous or set()
        compact = "".join(args.split()) if args else ""

        def take(
            key: str, table: Dict[str, "Node"], amb: Set[str]
        ) -> Optional[Tuple[str, "Node"]]:
            if key and key in table and key not in amb:
                return key, table[key]
            return None

        if owner_parts:
            owner = ".".join(owner_parts)
            if compact:
                hit = take(f"{owner}<{compact}>.{leaf}", index, ambiguous)
                if hit is not None:
                    return hit
            hit = take(f"{owner}.{leaf}", index, ambiguous)
            if hit is not None:
                return hit
            hit = take(f"{owner}.{leaf}", mod_fns, mod_amb)
            if hit is not None:
                return hit
            if rooted and len(owner_parts) > 1 and not compact:
                return take(f"{owner_parts[-1]}.{leaf}", index, ambiguous)
            return None
        key = f"{free_module}.{leaf}" if free_module else leaf
        return take(key, mod_fns, mod_amb)

    @staticmethod
    def _ts_rust_resolved_owner(
        parts: List[str], caller_module: str
    ) -> Tuple[List[str], str, bool]:
        """Return ``(owner parts, free-function module, rooted)``."""
        caller = [part for part in caller_module.split(".") if part]
        kind = parts[0]
        if kind == "crate":
            return parts[1:], "", True
        if kind == "self":
            return caller + parts[1:], caller_module, True
        if kind == "super":
            base = caller[:-1]
            rest = parts[1:]
            while rest and rest[0] == "super":
                rest = rest[1:]
                base = base[:-1]
            return base + rest, ".".join(base), True
        return caller + parts, caller_module, False

    @staticmethod
    def _ts_rust_path_type(qualifier: str) -> Optional[Tuple[str, Optional[str]]]:
        """Split a normalized Rust qualifier into ``(path, generic args)``.

        ``Svc.<String>`` is the normalized form of ``Svc::<String>``. The
        ``.<`` marker consumes the opening ``<``, so the args are the
        remainder without the final ``>``.
        """
        path = qualifier
        args: Optional[str] = None
        marker = ".<"
        if marker in path and path.endswith(">"):
            path, _, arg_text = path.partition(marker)
            if not arg_text.endswith(">"):
                return None
            args = arg_text[:-1]
        if not path or any(not part for part in path.split(".")):
            return None
        return path, args

    @staticmethod
    def _ts_public_index_key(
        node: "Node",
        index: Dict[str, "Node"],
        ambiguous: Set[str],
        leaf: str,
    ) -> str:
        """Prefer ``Svc.helper`` over an impl-block key for the same node."""
        keys = [
            key
            for key, target in index.items()
            if not key.startswith("#")
            and key not in ambiguous
            and target.start_byte == node.start_byte
            and (key == leaf or key.endswith("." + leaf))
        ]
        qualified = [key for key in keys if "." in key]
        if qualified:
            keys = qualified
        if not keys:
            return f"#{node.start_byte}.{leaf}"
        keys.sort(key=lambda key: (key.count("."), len(key)))
        return keys[0]

    @staticmethod
    def _ts_rewrite_self_call(normalized: str, enclosing_type: str) -> str:
        """Map ``Self`` / ``self`` receivers onto the enclosing type name."""
        if not enclosing_type:
            return normalized
        if normalized in {"Self", "self"}:
            return enclosing_type
        for prefix in ("Self.", "self."):
            if normalized.startswith(prefix):
                rest = normalized[len(prefix) :]
                return f"{enclosing_type}.{rest}" if rest else enclosing_type
        return normalized

    def _ts_rust_use_bindings(
        self, root: "Node"
    ) -> List[Tuple[str, str, "Node"]]:
        """Map each Rust ``use`` name to its path and the scope that sees it.

        ``use libloading::Library`` makes ``Library::new`` the same call as
        ``libloading::Library::new`` inside that block or module only.
        Grouped and renamed imports are included. Glob prefixes are stored
        the same way and apply when the expanded path is a sink, including
        the ``std::`` form of a recorded sink.
        """
        cache_key = (id(root), self.language)
        store = getattr(self, "_rust_use_binding_cache", None)
        if store is None:
            store = {}
            self._rust_use_binding_cache = store
        if cache_key in store:
            return store[cache_key][0]
        if self.language != "rust":
            store[cache_key] = ([], ())
            return []

        bindings: List[Tuple[str, str, "Node"]] = []
        globs: List[Tuple[str, "Node"]] = []

        def add(local: str, path: str, node: "Node") -> None:
            local = local.strip()
            # Keep a leading ``::``. ``use ::libloading::Library`` is the
            # extern crate even beside ``mod libloading``; stripping it
            # here would make the import look like that local module.
            path = path.strip()
            if not local or not path:
                return
            scope = self._ts_rust_use_scope(node)
            if any(
                local == name
                and path == existing
                and _is_same_ts_node(scope, existing_scope)
                for name, existing, existing_scope in bindings
            ):
                return
            bindings.append((local, path, scope))

        def walk(node: "Node", prefix: str) -> None:
            kind = node.type
            if kind == "scoped_identifier":
                path = self._ts_get_node_text(node)
                if prefix:
                    path = f"{prefix}::{path}"
                add(path.split("::")[-1], path, node)
                return
            if kind == "use_as_clause":
                path_node = None
                alias = None
                for child in node.children:
                    if child.type in (
                        "scoped_identifier",
                        "identifier",
                        "type_identifier",
                    ):
                        if path_node is None:
                            path_node = child
                        else:
                            alias = child
                if path_node is None or alias is None:
                    return
                path = self._ts_get_node_text(path_node)
                if prefix:
                    path = f"{prefix}::{path}"
                add(self._ts_get_node_text(alias), path, node)
                return
            if kind == "use_wildcard":
                path_node = None
                for child in node.children:
                    if child.type in (
                        "identifier",
                        "scoped_identifier",
                        "type_identifier",
                    ):
                        path_node = child
                        break
                if path_node is None:
                    return
                path = self._ts_get_node_text(path_node)
                if prefix:
                    path = f"{prefix}::{path}"
                path = path.strip()
                scope = self._ts_rust_use_scope(node)
                if path and not any(
                    path == existing and _is_same_ts_node(scope, existing_scope)
                    for existing, existing_scope in globs
                ):
                    globs.append((path, scope))
                return
            if kind == "scoped_use_list":
                head = None
                names = None
                for child in node.children:
                    if child.type == "use_list":
                        names = child
                    elif child.type in (
                        "identifier",
                        "scoped_identifier",
                        "type_identifier",
                    ):
                        head = child
                if head is None or names is None:
                    return
                head_text = self._ts_get_node_text(head)
                new_prefix = f"{prefix}::{head_text}" if prefix else head_text
                for child in names.children:
                    if child.type in ("identifier", "type_identifier"):
                        name = self._ts_get_node_text(child)
                        add(name, f"{new_prefix}::{name}", child)
                    else:
                        walk(child, new_prefix)
                return
            if kind in ("use_declaration", "use_list"):
                for child in node.children:
                    walk(child, prefix if kind == "use_list" else "")

        def visit(node: "Node") -> None:
            if node.type == "use_declaration":
                walk(node, "")
                return
            for child in node.children:
                visit(child)

        visit(root)
        store[cache_key] = (bindings, tuple(globs))
        return bindings

    def _ts_rust_use_globs(self, root: "Node") -> Tuple[Tuple[str, "Node"], ...]:
        """``use path::*`` prefixes paired with the scope that can see them."""
        self._ts_rust_use_bindings(root)
        store = self._rust_use_binding_cache
        return store[(id(root), self.language)][1]

    def _ts_rust_use_scope(self, use_node: "Node") -> "Node":
        """Block, module, or file whose names include this ``use``."""
        cur = use_node.parent
        while cur is not None:
            if cur.type in ("block", "mod_item", "source_file"):
                return cur
            cur = cur.parent
        return use_node

    def _ts_rust_nearest_mod(self, node: "Node") -> "Node":
        """Innermost module or file that contains ``node``."""
        cur = node
        while cur is not None:
            if cur.type in ("mod_item", "source_file"):
                return cur
            cur = cur.parent
        return node

    def _ts_rust_glob_visible(self, scope: "Node", call_node: "Node") -> bool:
        """True when a glob in ``scope`` is in name-resolution scope at the call.

        A nested ``mod`` does not inherit names from the enclosing function.
        A nested ``fn`` does.
        """
        if not self._ts_node_contains(scope, call_node):
            return False
        if scope.type == "block":
            cur = call_node
            while cur is not None and not _is_same_ts_node(cur, scope):
                if cur.type == "mod_item":
                    return False
                cur = cur.parent
            return True
        return _is_same_ts_node(self._ts_rust_nearest_mod(call_node), scope)

    def _ts_rust_type_names_by_scope(
        self, root: "Node"
    ) -> Dict[Tuple[str, int, int], Set[str]]:
        """Type names defined directly in each block, module, or file."""
        cache_key = (id(root), self.language)
        store = getattr(self, "_rust_type_name_cache", None)
        if store is None:
            store = {}
            self._rust_type_name_cache = store
        if cache_key in store:
            return store[cache_key]
        type_items = {
            "struct_item",
            "enum_item",
            "union_item",
            "trait_item",
            "type_item",
        }
        names: Dict[Tuple[str, int, int], Set[str]] = {}

        def item_name(item: "Node") -> str:
            name_node = item.child_by_field_name("name")
            if name_node is None:
                return ""
            return self._ts_get_node_text(name_node).strip()

        def walk(node: "Node") -> None:
            if node.type in type_items:
                defined = item_name(node)
                scope = self._ts_rust_use_scope(node)
                if defined:
                    key = (scope.type, scope.start_byte, scope.end_byte)
                    names.setdefault(key, set()).add(defined)
            for child in node.children:
                walk(child)

        walk(root)
        store[cache_key] = names
        return names

    def _ts_rust_explicit_name_shadows_glob(
        self, head: str, glob_scope: "Node", call_node: "Node", root: "Node"
    ) -> bool:
        """True when a struct, enum, trait, or alias hides this glob name."""
        names = self._ts_rust_type_names_by_scope(root)
        cur: Optional["Node"] = call_node
        while cur is not None:
            key = (cur.type, cur.start_byte, cur.end_byte)
            in_glob = _is_same_ts_node(cur, glob_scope) or self._ts_node_contains(
                glob_scope, cur
            )
            if in_glob and head in names.get(key, set()):
                return True
            if _is_same_ts_node(cur, glob_scope):
                break
            cur = cur.parent
        return False

    def _ts_rust_module_names_by_scope(
        self, root: "Node"
    ) -> Dict[Tuple[str, int, int], Set[str]]:
        """Module names defined directly in each block, module, or file."""
        cache_key = (id(root), self.language)
        store = getattr(self, "_rust_module_name_cache", None)
        if store is None:
            store = {}
            self._rust_module_name_cache = store
        if cache_key in store:
            return store[cache_key]
        names: Dict[Tuple[str, int, int], Set[str]] = {}

        def walk(node: "Node") -> None:
            if node.type == "mod_item":
                name_node = node.child_by_field_name("name")
                defined = ""
                if name_node is not None:
                    defined = self._ts_get_node_text(name_node).strip()
                scope = self._ts_rust_use_scope(node)
                if defined:
                    key = (scope.type, scope.start_byte, scope.end_byte)
                    names.setdefault(key, set()).add(defined)
            for child in node.children:
                walk(child)

        walk(root)
        store[cache_key] = names
        return names

    def _ts_rust_visible_module_scopes(
        self, head: str, at_node: "Node", root: "Node"
    ) -> List["Node"]:
        """Scopes that define ``head`` and are visible at ``at_node``."""
        names = self._ts_rust_module_names_by_scope(root)
        nearest = self._ts_rust_nearest_mod(at_node)
        found: List["Node"] = []
        cur: Optional["Node"] = at_node
        while cur is not None:
            key = (cur.type, cur.start_byte, cur.end_byte)
            if head in names.get(key, set()) and self._ts_rust_glob_visible(
                cur, at_node
            ):
                found.append(cur)
            if _is_same_ts_node(cur, nearest):
                break
            cur = cur.parent
        return found

    def _ts_rust_relative_module_shadows(
        self, func_text: str, at_node: "Node", root: "Node"
    ) -> bool:
        """True when a local ``mod`` owns the first segment of a relative path.

        ``mod libloading`` makes ``libloading::Library::new`` that module.
        ``::libloading::Library::new`` is still the extern crate.
        """
        if self.language != "rust":
            return False
        text = func_text.strip()
        if text.startswith("::") or "::" not in text:
            return False
        head = text.split("::", 1)[0]
        if not head.isidentifier() or head in {"Self", "self", "super", "crate"}:
            return False
        return bool(self._ts_rust_visible_module_scopes(head, at_node, root))

    def _ts_rust_module_hides_call_head(
        self, func_text: str, at_node: "Node", root: "Node"
    ) -> bool:
        """True when a local module owns this call, ahead of any ``use``.

        An inner ``use std::fs::File`` beats an outer ``mod File``.
        A module in the function still beats an outer ``use``.
        A glob strictly inside the module's scope beats that module too.
        """
        if not self._ts_rust_relative_module_shadows(func_text, at_node, root):
            return False
        text = func_text.strip()
        head, rest = text.split("::", 1)
        module_scopes = self._ts_rust_visible_module_scopes(head, at_node, root)
        if not module_scopes:
            return False
        kind, _path, scope = self._ts_rust_resolve_explicit_use(
            head, root, at_node
        )

        def inside(outer: "Node", inner: "Node") -> bool:
            return self._ts_node_contains(outer, inner) and not _is_same_ts_node(
                outer, inner
            )

        if (
            kind == "use"
            and scope is not None
            and any(inside(mod_scope, scope) for mod_scope in module_scopes)
            and not any(inside(scope, mod_scope) for mod_scope in module_scopes)
        ):
            return False
        winner = module_scopes[0]
        for mod_scope in module_scopes[1:]:
            if inside(winner, mod_scope):
                winner = mod_scope
        expanded = self._ts_rust_glob_expansion(
            head, rest, root, at_node, inside=winner
        )
        return expanded is None

    def _ts_rust_sink_paths(self) -> Set[str]:
        """Normalized Rust sink paths, cached for glob expansion."""
        cached = getattr(self, "_rust_sink_paths_cache", None)
        if cached is not None:
            return cached
        from .taint.patterns import get_all_sinks_for_language

        paths: Set[str] = set()
        for names in get_all_sinks_for_language("rust").values():
            for name in names:
                paths.add(name.replace("::", ".").replace("->", "."))
        self._rust_sink_paths_cache = paths
        return paths

    def _ts_rust_glob_sink_key(self, normalized: str, sinks: Set[str]) -> Optional[str]:
        """Return the recorded sink a glob expansion names.

        ``std::fs::File::open`` matches ``fs::File::open``. A leading
        ``::`` is the crate root, so ``::libloading::Library::new`` matches
        ``libloading::Library::new``. A different prefix, such as
        ``foo::libloading::Library::new``, does not.
        """
        while normalized.startswith("."):
            normalized = normalized[1:]
        if normalized in sinks:
            return normalized
        if normalized.startswith("std.") and normalized[4:] in sinks:
            return normalized[4:]
        return None

    def _ts_rust_resolve_explicit_use(
        self, head: str, root: "Node", at_node: "Node"
    ) -> Tuple[str, str, Optional["Node"]]:
        """Resolve ``head`` through explicit ``use`` bindings visible here.

        Returns ``("use", path, scope)`` when an import wins,
        ``("shadow", "", scope)`` when a type hides every import
        (``scope`` is the block that defines that type, so a glob
        nested inside it can still apply), and ``("none", "", None)``
        when glob expansion may run.
        """
        visible: List[Tuple["Node", str, Optional[str]]] = []
        for name, path, scope in self._ts_rust_use_bindings(root):
            if name != head:
                continue
            if self._ts_rust_glob_visible(scope, at_node):
                visible.append((scope, "use", path))
        if not visible:
            return ("none", "", None)

        names = self._ts_rust_type_names_by_scope(root)
        nearest = self._ts_rust_nearest_mod(at_node)
        cur: Optional["Node"] = at_node
        while cur is not None:
            key = (cur.type, cur.start_byte, cur.end_byte)
            if head in names.get(key, set()):
                visible.append((cur, "type", None))
            if _is_same_ts_node(cur, nearest):
                break
            cur = cur.parent

        scopes = [scope for scope, _kind, _path in visible]

        def is_outer(scope: "Node") -> bool:
            return any(
                self._ts_node_contains(scope, other)
                and not _is_same_ts_node(scope, other)
                for other in scopes
            )

        inner = [item for item in visible if not is_outer(item[0])]

        def innermost(nodes: List["Node"]) -> "Node":
            winner = nodes[0]
            for scope in nodes[1:]:
                if self._ts_node_contains(winner, scope) and not _is_same_ts_node(
                    winner, scope
                ):
                    winner = scope
            return winner

        type_scopes = [scope for scope, kind, _path in inner if kind == "type"]
        if type_scopes:
            return ("shadow", "", innermost(type_scopes))
        paths = list(dict.fromkeys(path for _scope, _kind, path in inner if path))
        if len(paths) != 1:
            return ("shadow", "", None)
        use_scopes = [scope for scope, _kind, path in inner if path == paths[0]]
        return ("use", paths[0], innermost(use_scopes))

    def _ts_rust_glob_expansion(
        self,
        head: str,
        rest: str,
        root: "Node",
        at_node: "Node",
        inside: Optional["Node"] = None,
    ) -> Optional[Tuple[str, "Node"]]:
        """Expand ``Library::new`` through a visible ``use libloading::*``.

        The expanded path must name one known sink. ``std::fs::File::open``
        names ``fs::File::open``. A suffix such as
        ``foo::libloading::Library::new`` does not count, and a glob inside
        another function or module does not apply here. A local type of the
        same name hides the glob. The scope is the block that wrote the glob.
        """
        globs = self._ts_rust_use_globs(root)
        if not globs:
            return None
        sinks = self._ts_rust_sink_paths()
        matched: Dict[str, Tuple[str, "Node"]] = {}
        for prefix, scope in globs:
            if inside is not None and (
                _is_same_ts_node(inside, scope)
                or not self._ts_node_contains(inside, scope)
            ):
                continue
            if not self._ts_rust_glob_visible(scope, at_node):
                continue
            if self._ts_rust_explicit_name_shadows_glob(head, scope, at_node, root):
                continue
            candidate = f"{prefix}::{head}::{rest}"
            normalized = candidate.replace("::", ".")
            key = self._ts_rust_glob_sink_key(normalized, sinks)
            if key is not None and key not in matched:
                matched[key] = (candidate, scope)
        if len(matched) == 1:
            return next(iter(matched.values()))
        return None

    @staticmethod
    def _ts_strip_rust_crate_root(text: str) -> str:
        """Drop a leading ``::`` from a path that still has more segments.

        ``::std::fs::File::open`` is ``std::fs::File::open``. A one-segment
        crate-root call such as ``::read`` stays unchanged, so it does not
        match the bare leaf ``fs::read``.
        """
        stripped = text.strip()
        while stripped.startswith("::"):
            rest = stripped[2:]
            if "::" not in rest:
                break
            stripped = rest
        return stripped

    def _ts_qualify_rust_call(
        self, func_text: str, root: "Node", at_node: Optional["Node"] = None
    ) -> Tuple[str, Optional["Node"]]:
        """Expand the first segment of a Rust path through ``use`` bindings.

        A path that already starts with ``::`` is the crate root and is
        not rewritten by a local ``use``. The scope is the block that
        wrote the winning ``use`` or glob, so a module nested around the
        call does not rewrite an import resolved outside it.
        """
        raw = func_text.strip()
        crate_root = raw.startswith("::")
        text = self._ts_strip_rust_crate_root(raw)
        if self.language != "rust" or "::" not in text:
            return text, None
        head, rest = text.split("::", 1)
        if not head.isidentifier() or head in {"Self", "self", "super", "crate"}:
            return text, None
        if at_node is None or crate_root:
            return text, None
        kind, path, scope = self._ts_rust_resolve_explicit_use(head, root, at_node)
        # A glob in a narrower block shadows an explicit import or a
        # local type. A glob in the same scope does not, and a glob
        # that names no sink (``use std::io::*``) does not either.
        if kind in {"shadow", "use"} and scope is not None:
            inner = self._ts_rust_glob_expansion(
                head, rest, root, at_node, inside=scope
            )
            if inner:
                return inner
        if kind == "shadow":
            return text, None
        if kind == "use":
            return f"{path}::{rest}", scope
        expanded = self._ts_rust_glob_expansion(head, rest, root, at_node)
        return expanded if expanded else (text, None)

    def _ts_enclosing_function(self, node: "Node") -> Optional["Node"]:
        """Return the innermost enclosing function node, if any."""
        func_types = self.FUNCTION_NODE_TYPES.get(self.language, set())
        cur = node
        while cur is not None:
            if cur.type in func_types:
                return cur
            cur = cur.parent
        return None

    def _ts_sink_category_for_language(self):
        """Return ``sink_category_for(text) -> category|None`` for this language."""
        cache = getattr(self, "_sink_leaf_category_cache", None)
        if cache is None:
            cache = {}
            self._sink_leaf_category_cache = cache
        if self.language in cache:
            return cache[self.language]

        from .taint.patterns import get_all_sinks_for_language

        sinks = get_all_sinks_for_language(self.language)
        leaf_to_category: Dict[str, str] = {}
        for category, sink_set in sinks.items():
            for s in sink_set:
                leaf = s.replace("::", ".").split(".")[-1].strip()
                if leaf:
                    leaf_to_category.setdefault(leaf, category)

        def sink_category_for(text: str) -> Optional[str]:
            leaf = text.replace("::", ".").split(".")[-1].strip()
            return leaf_to_category.get(leaf)

        cache[self.language] = sink_category_for
        return sink_category_for

    def _ts_is_sink_alias_binding(self, binding_node: "Node") -> bool:
        """Return True when a declaration re-binds a name to a dangerous sink alias."""
        value = None
        if binding_node.type == "variable_declarator":
            value = binding_node.child_by_field_name("value")
        elif binding_node.type == "assignment_expression":
            value = binding_node.child_by_field_name("right")
        if value is None:
            return False
        return (
            self._ts_alias_value_category(value, self._ts_sink_category_for_language())
            is not None
        )

    @staticmethod
    def _ts_scope_lookup_key(fn: "Node", use_node: "Node") -> tuple[int, int, int]:
        """Stable cache key for per-call-site TS scope lookups."""
        return (fn.start_byte, fn.end_byte, use_node.start_byte)

    @staticmethod
    def _ts_node_contains(ancestor: "Node", descendant: "Node") -> bool:
        """Return True if ``descendant`` is nested under ``ancestor``."""
        if ancestor is None or descendant is None:
            return False
        cur = descendant
        while cur is not None:
            if _is_same_ts_node(cur, ancestor):
                return True
            cur = cur.parent
        return False

    def _ts_shadowed_names_at(self, use_node: "Node") -> Set[str]:
        """Names shadowed at ``use_node`` by parameters or earlier locals.

        Sink-alias declarations (``const run = promisify(exec)``) are not
        treated as shadowing: they re-introduce the alias in the current
        function and calls through that binding must still classify as sinks.
        Only non-alias bindings (parameters, ordinary locals) suppress a
        visible module-level alias with the same name.

        Bindings in nested functions/classes that do not enclose ``use_node``
        are ignored so out-of-scope locals cannot suppress a visible alias.
        """
        fn = self._ts_enclosing_function(use_node)
        if fn is None:
            return set()
        cache = getattr(self, "_shadowed_names_cache", None)
        if cache is None:
            cache = {}
            self._shadowed_names_cache = cache
        cache_key = self._ts_scope_lookup_key(fn, use_node)
        if cache_key in cache:
            return cache[cache_key]
        shadowed: Set[str] = set()
        for param in self._ts_extract_parameters(fn):
            name = param.get("name")
            if name:
                shadowed.add(name)
        use_byte = use_node.start_byte
        func_types = self.FUNCTION_NODE_TYPES.get(self.language, set())
        class_types = self.CLASS_NODE_TYPES.get(self.language, set())
        nested_scope_types = func_types | class_types

        def collect_bindings(n: "Node") -> None:
            if n.start_byte >= use_byte:
                return
            if n.type in ("variable_declarator", "assignment_expression"):
                target = n.child_by_field_name("name") or n.child_by_field_name(
                    "left"
                )
                if target is not None and target.type == "identifier":
                    if not self._ts_is_sink_alias_binding(n):
                        shadowed.add(self._ts_get_node_text(target))
            for child in n.children:
                if (
                    child.type in nested_scope_types
                    and not _is_same_ts_node(child, fn)
                    and not self._ts_node_contains(child, use_node)
                ):
                    continue
                collect_bindings(child)

        collect_bindings(fn)
        cache[cache_key] = shadowed
        return shadowed

    def _ts_visible_sink_aliases_at(self, use_node: "Node") -> Dict[str, str]:
        """Sink aliases visible at ``use_node`` without nested-scope bleed."""
        fn = self._ts_enclosing_function(use_node)
        if fn is None:
            return {}
        cache = getattr(self, "_visible_alias_cache", None)
        if cache is None:
            cache = {}
            self._visible_alias_cache = cache
        cache_key = self._ts_scope_lookup_key(fn, use_node)
        if cache_key in cache:
            return cache[cache_key]

        visible: Dict[str, str] = {}
        use_byte = use_node.start_byte
        sink_category_for = self._ts_sink_category_for_language()
        func_types = self.FUNCTION_NODE_TYPES.get(self.language, set())
        class_types = self.CLASS_NODE_TYPES.get(self.language, set())
        nested_scope_types = func_types | class_types
        root = self._ts_root(use_node)

        def collect_alias(binding_node: "Node") -> None:
            target = binding_node.child_by_field_name("name")
            if target is None:
                target = binding_node.child_by_field_name("left")
            value = binding_node.child_by_field_name("value")
            if value is None:
                value = binding_node.child_by_field_name("right")
            if (
                target is not None
                and value is not None
                and target.type == "identifier"
            ):
                cat = self._ts_alias_value_category(value, sink_category_for)
                if cat:
                    visible[self._ts_get_node_text(target)] = cat

        def walk_scope(node: "Node") -> None:
            if node.start_byte >= use_byte:
                return
            if node.type in ("variable_declarator", "assignment_expression"):
                collect_alias(node)
            for child in node.children:
                if (
                    child.type in nested_scope_types
                    and not _is_same_ts_node(child, fn)
                    and not self._ts_node_contains(child, use_node)
                ):
                    continue
                walk_scope(child)

        for child in root.children:
            if _is_same_ts_node(child, fn):
                break
            walk_scope(child)
        walk_scope(fn)
        cache[cache_key] = visible
        return visible

    def _ts_sync_param_flow_summary(self, ctx: FunctionContext) -> None:
        """Keep ``dataflow_summary['param_flows']`` aligned with ``parameter_flows``."""
        summary = dict(ctx.dataflow_summary or {})
        summary["param_flows"] = {
            flow["parameter_name"]: {
                "reaches_calls": flow.get("reaches_calls", []),
                "reaches_returns": flow.get("reaches_returns", False),
                "reaches_external": flow.get("reaches_external", False),
            }
            for flow in ctx.parameter_flows
            if flow.get("parameter_name")
        }
        ctx.dataflow_summary = summary

    def _ts_build_sink_alias_map(self, root: "Node") -> Dict[str, str]:
        """Map locally-aliased dangerous sinks to their category.

        Recognizes ``const execAsync = promisify(exec)`` /
        ``util.promisify(child_process.exec)`` and direct aliases
        ``const e = exec``. Returns ``{alias_name: category}`` where
        category is one of ``command``/``eval``/``sql``/``file``/
        ``network``/``deserialization``.

        Without this, a call through an alias is only detected when the
        alias name coincidentally contains the SDK function name (e.g.
        ``execAsync`` happens to contain ``exec``); a clean alias like
        ``run`` slips through and the tool looks SAFE.
        """
        cache_key = (id(root), self.language)
        store = getattr(self, "_sink_alias_cache", None)
        if store is None:
            store = {}
            self._sink_alias_cache = store
        if cache_key in store:
            return store[cache_key]

        sink_category_for = self._ts_sink_category_for_language()

        alias_map: Dict[str, str] = {}

        def visit(n: "Node") -> None:
            if n.type in ("variable_declarator", "assignment_expression"):
                target = n.child_by_field_name("name") or n.child_by_field_name(
                    "left"
                )
                value = n.child_by_field_name("value") or n.child_by_field_name(
                    "right"
                )
                if (
                    target is not None
                    and value is not None
                    and target.type == "identifier"
                ):
                    cat = self._ts_alias_value_category(value, sink_category_for)
                    if cat:
                        alias_map[self._ts_get_node_text(target)] = cat
            for c in n.children:
                visit(c)

        visit(root)
        store[cache_key] = alias_map
        return alias_map

    @staticmethod
    def _ts_unwrap_parens(node: "Node") -> "Node":
        """Strip parentheses around an expression."""
        cur = node
        while cur is not None and cur.type == "parenthesized_expression":
            inner = None
            for child in cur.children:
                if child.type not in ("(", ")"):
                    inner = child
                    break
            if inner is None:
                break
            cur = inner
        return cur

    def _ts_is_create_require_factory(self, node: "Node") -> bool:
        """True for ``createRequire`` or ``module.createRequire``."""
        node = self._ts_unwrap_parens(node)
        if node is None:
            return False
        if node.type == "identifier":
            return self._ts_get_node_text(node).strip() == "createRequire"
        if node.type != "member_expression":
            return False
        prop = node.child_by_field_name("property")
        obj = node.child_by_field_name("object")
        if prop is None or obj is None:
            return False
        return (
            self._ts_get_node_text(prop).strip() == "createRequire"
            and self._ts_get_node_text(obj).strip() == "module"
        )

    def _ts_alias_value_category(self, value: "Node", sink_category_for) -> Optional[str]:
        """Return the sink category an assignment's right-hand side aliases."""
        value = self._ts_unwrap_parens(value)
        t = value.type
        # ``const req = createRequire`` aliases the factory. Calling ``req``
        # does not load a module; ``req(url)(path)`` does.
        if self._ts_is_create_require_factory(value):
            return "create_require_factory"
        if t in ("identifier", "member_expression"):
            return sink_category_for(self._ts_get_node_text(value))
        if t in ("call_expression", "new_expression"):
            callee = value.child_by_field_name("function")
            args = value.child_by_field_name("arguments")
            if callee is not None:
                callee = self._ts_unwrap_parens(callee)
                leaf = self._ts_get_node_text(callee).split(".")[-1].strip()
                if leaf == "promisify" and args is not None:
                    for a in args.children:
                        if a.type in ("identifier", "member_expression"):
                            cat = sink_category_for(self._ts_get_node_text(a))
                            if cat:
                                return cat
                # ``const requireModule = createRequire(import.meta.url)``
                # returns a function that loads a module from an arbitrary path.
                if self._ts_is_create_require_factory(callee):
                    return "eval"
        return None

    def _ts_invokes_create_require(self, func: "Node", at_node: "Node") -> bool:
        """True when ``func`` is a call of the ``createRequire`` factory.

        ``createRequire(url)(path)`` and ``(createRequire(url))(path)`` load
        a module. ``const req = createRequire; req(url)(path)`` does too.
        ``other.createRequire(url)(path)`` does not. The factory call itself
        does not.
        """
        func = self._ts_unwrap_parens(func)
        if func is None or func.type != "call_expression":
            return False
        inner = func.child_by_field_name("function")
        if inner is None:
            return False
        inner = self._ts_unwrap_parens(inner)
        if inner.type == "identifier":
            name = self._ts_get_node_text(inner).strip()
            if name in self._ts_shadowed_names_at(at_node):
                return False
            if name == "createRequire":
                return True
            return (
                self._ts_visible_sink_aliases_at(at_node).get(name)
                == "create_require_factory"
            )
        return self._ts_is_create_require_factory(inner)

    def _ts_enrich_capability_with_callees(
        self, ctx: FunctionContext, handler_node: "Node"
    ) -> None:
        """Fold sinks reachable through same-file callees into ``ctx``.

        MCP tool handlers frequently delegate the dangerous operation to a
        helper (``async ({ command }) => ShellExecutor.executeCommand(command)``
        where ``executeCommand`` runs ``execAsync(command)``). Inspecting only
        the handler body then misses the sink and the tool is reported SAFE,
        diverging from named-sink languages (Go/Rust) where the sink sits in
        the handler. We resolve the handler's local callees (bounded depth),
        detect their security operations (alias-aware), and OR the resulting
        flags into the handler, record ``reachable_functions``, and mark any
        tainted parameter that reaches a dangerous callee as ``reaches_external``.
        """
        func_types = self.FUNCTION_NODE_TYPES.get(self.language, set())
        if not func_types:
            return
        try:
            root = self._ts_root(handler_node)
            index = self._ts_build_function_index(root, func_types)
            ambiguous_bare = self._ts_ambiguous_bare_functions(root)
            ambiguous_qualified = self._ts_ambiguous_qualified_functions(root)
            module_fns, module_ambiguous = self._ts_rust_module_functions(root)
        except Exception as e:  # pragma: no cover - defensive
            self.logger.debug(
                "Callee enrichment setup failed for handler at byte %s: %s",
                getattr(handler_node, "start_byte", "?"),
                e,
            )
            return
        if not index:
            return

        def callee_refs(node: "Node") -> List[str]:
            refs: List[str] = []
            for call in self._ts_extract_calls(node):
                # Keep ``::`` so a Rust type path is not treated as a value
                # receiver. ``_ts_resolve_indexed_function`` normalizes it.
                nm = (call.get("name") or "").strip()
                if nm and nm != "<unknown>":
                    refs.append(nm)
            return refs

        # Bounded BFS over local callees (depth 3 covers handler -> helper
        # -> sink-wrapper without walking the whole transitive graph).
        handler_key = ctx.name
        visited: Set[str] = set()
        reachable: List[Tuple[str, "Node"]] = []
        call_edges: Dict[str, Set[str]] = {}
        frontier: List[Tuple["Node", int, str]] = [(handler_node, 0, handler_key)]
        while frontier:
            node, depth, caller_key = frontier.pop()
            if depth >= 3:
                continue
            enclosing = self._ts_find_enclosing_class_name(node)
            enclosing_impl = self._ts_enclosing_rust_impl(node)
            caller_module = (
                self._ts_rust_module_path(node) if self.language == "rust" else ""
            )
            for ref in callee_refs(node):
                resolved = self._ts_resolve_indexed_function(
                    ref,
                    index,
                    ambiguous_bare,
                    enclosing,
                    enclosing_impl,
                    ambiguous_qualified,
                    caller_module,
                    module_fns,
                    module_ambiguous,
                )
                if resolved is None:
                    continue
                resolved_key, target = resolved
                if caller_key:
                    call_edges.setdefault(caller_key, set()).add(resolved_key)
                if resolved_key in visited:
                    continue
                if target.start_byte == handler_node.start_byte:
                    continue
                visited.add(resolved_key)
                reachable.append((resolved_key, target))
                frontier.append((target, depth + 1, resolved_key))

        if not reachable:
            return

        dangerous_refs: Set[str] = set()
        reachable_names = list(ctx.reachable_functions or [])
        for resolved_key, target in reachable:
            if resolved_key not in reachable_names:
                reachable_names.append(resolved_key)
            try:
                ops = self._ts_detect_security_ops(target)
            except Exception as e:  # pragma: no cover - defensive
                self.logger.debug(
                    "Callee security-op analysis failed for %r: %s",
                    resolved_key,
                    e,
                )
                continue
            ctx.has_file_operations = ctx.has_file_operations or ops[
                "has_file_operations"
            ]
            ctx.has_network_operations = ctx.has_network_operations or ops[
                "has_network_operations"
            ]
            ctx.has_subprocess_calls = ctx.has_subprocess_calls or ops[
                "has_subprocess_calls"
            ]
            ctx.has_eval_exec = ctx.has_eval_exec or ops["has_eval_exec"]
            if any(ops.values()):
                dangerous_refs.add(resolved_key)

        dangerous = set(dangerous_refs)
        changed = True
        while changed:
            changed = False
            for caller, callees in call_edges.items():
                if caller in dangerous:
                    continue
                if any(callee in dangerous for callee in callees):
                    dangerous.add(caller)
                    changed = True

        ctx.reachable_functions = reachable_names

        # A tainted parameter that flows into a dangerous callee reaches a
        # security-relevant external operation, even though the sink itself
        # lives in the callee. Reflect that so downstream analysis sees the
        # parameter -> sink data flow.
        if dangerous:
            handler_type = self._ts_find_enclosing_class_name(handler_node)
            handler_impl = self._ts_enclosing_rust_impl(handler_node)
            handler_module = (
                self._ts_rust_module_path(handler_node)
                if self.language == "rust"
                else ""
            )
            for flow in ctx.parameter_flows:
                reaches = flow.get("reaches_calls") or []
                for call in reaches:
                    raw = str(call)
                    norm = self._ts_normalize_call_ref(raw)
                    if self._ts_ref_is_self(raw):
                        norm = self._ts_rewrite_self_call(norm, handler_type)
                    resolved = self._ts_resolve_indexed_function(
                        raw,
                        index,
                        ambiguous_bare,
                        handler_type,
                        handler_impl,
                        ambiguous_qualified,
                        handler_module,
                        module_fns,
                        module_ambiguous,
                    )
                    if resolved is not None and resolved[0] in dangerous:
                        flow["reaches_external"] = True
                        break
                    if norm in dangerous:
                        flow["reaches_external"] = True
                        break
                    if any(
                        norm.endswith("." + dref) or dref.endswith("." + norm)
                        for dref in dangerous
                    ):
                        flow["reaches_external"] = True
                        break

        self._ts_sync_param_flow_summary(ctx)

    def _ts_extract_return_type(self, node: "Node") -> Optional[str]:
        """Extract return type annotation from tree-sitter node."""
        return_type = node.child_by_field_name("return_type")
        if return_type:
            return self._ts_get_node_text(return_type)
        return None

    def _ts_extract_docstring(self, node: "Node") -> Optional[str]:
        """Extract JSDoc/doc comment from tree-sitter node.
        
        Captures comments that may contain tool descriptions for LLM analysis.
        """
        # Look for comment before function (JSDoc, block comment, etc.)
        if node.prev_sibling:
            sib = node.prev_sibling
            if sib.type in ("comment", "block_comment", "line_comment"):
                text = self._ts_get_node_text(sib)
                return text
        
        # Look for doc comment inside function (Go, Rust style)
        for child in node.children:
            if child.type in ("comment", "block_comment"):
                text = self._ts_get_node_text(child)
                return text
        
        return None

    def _parse_description_from_annotations(self, node: "Node") -> Optional[str]:
        """Extract MCP tool description from decorator/attribute text.

        Supports ``@tool(description="...")``, ``#[tool(description = "...")]``,
        and ``[Description("...")]`` patterns so behavioral alignment sees the
        same description the MCP server registers.
        """
        import re

        patterns = (
            r'description\s*=\s*"([^"]*)"',
            r"description\s*=\s*'([^']*)'",
            r'Description\s*\(\s*"([^"]*)"\s*\)',
            r"Description\s*\(\s*'([^']*)'\s*\)",
        )
        for dec in self._ts_extract_decorators(node):
            for pattern in patterns:
                match = re.search(pattern, dec)
                if match:
                    text = match.group(1).strip()
                    if text:
                        return text
        return None

    def _ts_extract_decorators(self, node: "Node") -> List[str]:
        """Extract decorators/attributes from tree-sitter node.
        
        Captures full decorator text including arguments so LLM can parse
        tool descriptions like @tool(description="...") or #[tool(desc = "...")]
        """
        decorators = []
        
        # Check preceding siblings for decorators (TypeScript/Python/Rust style)
        sib = node.prev_sibling
        while sib:
            if sib.type in (
                "decorator",
                "attribute",
                "annotation",
                "attribute_item",
                "inner_attribute_item",
            ):
                decorators.append(self._ts_get_node_text(sib))
            elif sib.type == "comment":
                # Stop at comments (they're handled separately)
                break
            elif sib.type in (
                "function_item",
                "function_declaration",
                "method_definition",
                "function_definition",
            ):
                # Rust/C#: stop at the previous function's boundary
                break
            sib = sib.prev_sibling
        
        # Check children for decorators (some grammars nest them)
        for child in node.children:
            if child.type in ("decorator", "attribute", "annotation", "decorator_list"):
                if child.type == "decorator_list":
                    for dec in child.children:
                        decorators.append(self._ts_get_node_text(dec))
                else:
                    decorators.append(self._ts_get_node_text(child))
            # Rust/Go: #[tool(...)] attributes are child attribute_item nodes
            elif child.type in ("attribute_item", "inner_attribute_item"):
                decorators.append(self._ts_get_node_text(child))
        
        # Reverse to get original order
        decorators.reverse()
        return decorators
    
    def _ts_extract_raw_context(self, node: "Node") -> str:
        """Extract raw context around function for LLM to parse tool descriptions.
        
        Captures surrounding code context so LLM can figure out tool descriptions
        from any pattern (decorators, call arguments, comments, etc.)
        """
        lines = self.source_bytes.decode("utf-8").split("\n")
        
        # For arrow functions/callbacks, find the parent call expression
        # This captures patterns like: server.registerTool('name', { description: '...' }, async () => {})
        parent_start = node.start_point[0]
        parent = node.parent
        while parent:
            if parent.type in ("call_expression", "expression_statement", "variable_declaration"):
                parent_start = parent.start_point[0]
                break
            parent = parent.parent
        
        # Get context: from parent start (or 10 lines before) to function start + 1
        start_line = max(0, min(parent_start, node.start_point[0] - 10))
        end_line = min(len(lines), node.start_point[0] + 2)
        
        context_lines = []
        for i in range(start_line, end_line):
            if i < len(lines):
                context_lines.append(lines[i])
        
        return "\n".join(context_lines)

    def _ts_extract_calls(self, node: "Node") -> List[Dict[str, Any]]:
        """Extract ALL function calls from tree-sitter AST."""
        calls = []

        def visit(n: "Node"):
            if n.type == "call_expression":
                func = n.child_by_field_name("function")
                args = n.child_by_field_name("arguments")
                calls.append({
                    "name": self._ts_get_node_text(func) if func else "<unknown>",
                    "args": self._ts_get_node_text(args) if args else "()",
                    "line": n.start_point[0] + 1,
                })
            for child in n.children:
                visit(child)

        visit(node)
        return calls

    def _ts_extract_assignments(self, node: "Node") -> List[Dict[str, Any]]:
        """Extract ALL assignments from tree-sitter AST."""
        assignments = []

        def visit(n: "Node"):
            if n.type == "assignment_expression":
                left = n.child_by_field_name("left")
                right = n.child_by_field_name("right")
                assignments.append({
                    "target": self._ts_get_node_text(left) if left else "",
                    "value": self._ts_get_node_text(right) if right else "",
                    "line": n.start_point[0] + 1,
                })
            elif n.type == "variable_declarator":
                name = n.child_by_field_name("name")
                value = n.child_by_field_name("value")
                if name:
                    assignments.append({
                        "target": self._ts_get_node_text(name),
                        "value": self._ts_get_node_text(value) if value else None,
                        "line": n.start_point[0] + 1,
                    })
            for child in n.children:
                visit(child)

        visit(node)
        return assignments

    def _ts_extract_control_flow(self, node: "Node") -> Dict[str, Any]:
        """Extract control flow from tree-sitter AST."""
        control_flow: Dict[str, List[Dict[str, Any]]] = {
            "if_statements": [],
            "for_loops": [],
            "while_loops": [],
            "try_blocks": [],
            "switch_statements": [],
        }

        def visit(n: "Node"):
            if n.type == "if_statement":
                cond = n.child_by_field_name("condition")
                control_flow["if_statements"].append({
                    "line": n.start_point[0] + 1,
                    "condition": self._ts_get_node_text(cond) if cond else "",
                })
            elif n.type in ("for_statement", "for_in_statement"):
                control_flow["for_loops"].append({
                    "line": n.start_point[0] + 1,
                    "header": self._ts_get_node_text(n)[:100],
                })
            elif n.type == "while_statement":
                cond = n.child_by_field_name("condition")
                control_flow["while_loops"].append({
                    "line": n.start_point[0] + 1,
                    "condition": self._ts_get_node_text(cond) if cond else "",
                })
            elif n.type == "try_statement":
                control_flow["try_blocks"].append({"line": n.start_point[0] + 1})
            elif n.type == "switch_statement":
                control_flow["switch_statements"].append({"line": n.start_point[0] + 1})
            for child in n.children:
                visit(child)

        visit(node)
        return control_flow

    def _ts_extract_strings(self, node: "Node") -> List[str]:
        """Extract ALL string literals from tree-sitter AST."""
        strings = []

        def visit(n: "Node"):
            if n.type in ("string", "template_string"):
                text = self._ts_get_node_text(n)
                if text and len(text) <= 500:
                    strings.append(text)
            for child in n.children:
                visit(child)

        visit(node)
        return list(set(strings))[:50]

    def _ts_extract_returns(self, node: "Node") -> List[str]:
        """Extract return expressions from tree-sitter AST."""
        returns = []

        def visit(n: "Node"):
            if n.type == "return_statement":
                # Get the expression after 'return'
                for child in n.children:
                    if child.type not in ("return", ";"):
                        returns.append(self._ts_get_node_text(child))
                        break
            for child in n.children:
                visit(child)

        visit(node)
        return returns

    def _ts_extract_catch_clauses(self, node: "Node") -> List[Dict[str, Any]]:
        """Extract catch clauses from tree-sitter AST."""
        handlers = []

        def visit(n: "Node"):
            if n.type == "catch_clause":
                param = n.child_by_field_name("parameter")
                handlers.append({
                    "line": n.start_point[0] + 1,
                    "parameter": self._ts_get_node_text(param) if param else None,
                })
            for child in n.children:
                visit(child)

        visit(node)
        return handlers

    def _ts_extract_constants(self, node: "Node") -> Dict[str, Any]:
        """Extract constants from tree-sitter AST."""
        constants: Dict[str, Any] = {}

        def visit(n: "Node"):
            if n.type == "variable_declarator":
                name = n.child_by_field_name("name")
                value = n.child_by_field_name("value")
                if name and value and value.type in ("number", "string", "true", "false", "null"):
                    constants[self._ts_get_node_text(name)] = self._ts_get_node_text(value)
            for child in n.children:
                visit(child)

        visit(node)
        return constants

    def _ts_calculate_complexity(self, node: "Node") -> int:
        """Calculate cyclomatic complexity from tree-sitter AST."""
        complexity = 1
        branch_types = {
            "if_statement", "for_statement", "for_in_statement", "while_statement",
            "do_statement", "switch_case", "catch_clause", "ternary_expression",
            "binary_expression",  # for && and ||
        }

        def visit(n: "Node"):
            nonlocal complexity
            if n.type in branch_types:
                if n.type == "binary_expression":
                    op = n.child_by_field_name("operator")
                    if op and self._ts_get_node_text(op) in ("&&", "||"):
                        complexity += 1
                else:
                    complexity += 1
            for child in n.children:
                visit(child)

        visit(node)
        return complexity

    def _ts_analyze_dataflow_full(self, node: "Node", param_names: List[str]) -> List[Dict[str, Any]]:
        """Perform full CFG-based dataflow analysis using TreeSitterDataflowAnalysis.
        
        This leverages the CFG builder and dataflow infrastructure to provide
        the same level of analysis as Python's ForwardDataflowAnalysis.
        """
        try:
            # Use full CFG-based dataflow analysis
            analyzer = TreeSitterDataflowAnalysis(
                language=self.language,
                function_node=node,
                param_names=param_names,
                source_bytes=self.source_bytes,
            )
            flows = analyzer.analyze()
            
            # Convert TSFlowPath objects to dicts
            return [flow.to_dict() for flow in flows]
        except Exception as e:
            self.logger.debug(f"Full tree-sitter dataflow analysis failed, using simple: {e}")
            # Fallback to simple analysis
            return self._ts_analyze_dataflow_simple(node, param_names)

    def _ts_analyze_dataflow_simple(self, node: "Node", param_names: List[str]) -> List[Dict[str, Any]]:
        """Simple fallback dataflow analysis when full analysis fails."""
        # Reset taint environment
        self._taint_env = {}
        for pname in param_names:
            self._taint_env[pname] = TaintInfo(status=TaintStatus.TAINTED, sources={pname})
        
        flows = {name: {"parameter_name": name, "operations": [], "reaches_calls": [],
                       "reaches_assignments": [], "reaches_returns": False, "reaches_external": False}
                for name in param_names}
        
        external_patterns = {"open", "read", "write", "fetch", "exec", "spawn", "system", "eval"}
        
        def visit(n: "Node"):
            if n.type in ("assignment_expression", "variable_declarator", "short_var_declaration"):
                target = n.child_by_field_name("left") or n.child_by_field_name("name")
                value = n.child_by_field_name("right") or n.child_by_field_name("value")
                
                if target and value:
                    target_name = self._ts_get_node_text(target)
                    taint = self._ts_eval_taint(value, param_names)
                    if target_name:
                        self._taint_env[target_name] = taint
                    if taint.is_tainted():
                        for param in param_names:
                            if param in taint.sources:
                                flows[param]["reaches_assignments"].append(target_name)
            
            elif n.type in ("call_expression", "new_expression", "method_invocation"):
                func = n.child_by_field_name("function") or n.child_by_field_name("name")
                args = n.child_by_field_name("arguments")
                if func and args:
                    call_name = self._ts_get_node_text(func)
                    args_taint = self._ts_eval_taint(args, param_names)
                    if args_taint.is_tainted():
                        for param in param_names:
                            if param in args_taint.sources:
                                flows[param]["reaches_calls"].append(call_name)
                                if any(p in call_name for p in external_patterns):
                                    flows[param]["reaches_external"] = True
            
            elif n.type == "return_statement":
                for child in n.children:
                    if child.type not in ("return", ";", "keyword"):
                        ret_taint = self._ts_eval_taint(child, param_names)
                        if ret_taint.is_tainted():
                            for param in param_names:
                                if param in ret_taint.sources:
                                    flows[param]["reaches_returns"] = True
                        break
            
            for child in n.children:
                visit(child)
        
        visit(node)
        return list(flows.values())

    def _ts_eval_taint(self, node: "Node", param_names: List[str]) -> TaintInfo:
        """Evaluate taint of tree-sitter expression via AST traversal."""
        result = TaintInfo()
        
        def visit(n: "Node") -> TaintInfo:
            """Recursively evaluate taint of AST node."""
            node_taint = TaintInfo()
            
            # Check if this is an identifier
            if n.type == "identifier":
                var_name = self._ts_get_node_text(n)
                # Direct parameter reference
                if var_name in param_names:
                    node_taint = TaintInfo(status=TaintStatus.TAINTED, sources={var_name})
                # Variable in taint environment
                elif var_name in self._taint_env:
                    node_taint = self._taint_env[var_name]
            
            # For compound expressions, merge taint from children
            for child in n.children:
                child_taint = visit(child)
                node_taint = node_taint.merge(child_taint)
            
            return node_taint
        
        return visit(node)

    @staticmethod
    def _ambiguous_unqualified_leaves(language: str) -> frozenset:
        """Leaves that are an eval sink and also a sink in another category.

        ``Open`` is both ``os.Open`` (file) and ``plugin.Open`` (eval).
        ``new`` is both ``Command::new`` (command) and
        ``libloading::Library::new`` (eval). A bare call of either name is
        not evidence of dynamic loading or of the other sink.
        """
        from .taint.patterns import get_all_sinks_for_language

        categories_by_leaf: Dict[str, Set[str]] = {}
        for category, names in get_all_sinks_for_language(language).items():
            for name in names:
                leaf = (
                    name.replace("::", ".").replace("->", ".").rsplit(".", 1)[-1]
                )
                categories_by_leaf.setdefault(leaf, set()).add(category)
        return frozenset(
            leaf
            for leaf, categories in categories_by_leaf.items()
            if "eval" in categories and len(categories) > 1
        )

    @staticmethod
    def _unqualified_call_matches_qualified_sink(
        normalized: str,
        sink_normalized: str,
        ambiguous_leaves: frozenset,
    ) -> bool:
        """Match a bare call to the leaf of a qualified sink.

        ``fork()`` matches ``child_process.fork``. ``Command()`` matches
        ``exec.Command``. Leaves in ``ambiguous_leaves`` stay unmatched,
        so ``Open()`` is not ``plugin.Open`` and ``new()`` is not
        ``Command::new``.
        """
        if "." not in sink_normalized:
            return False
        leaf = sink_normalized.rsplit(".", 1)[-1]
        if normalized != leaf or leaf in ambiguous_leaves:
            return False
        return True

    def _ts_qualified_suffix_matches(
        self, normalized: str, sink_normalized: str
    ) -> bool:
        """Match a longer path to a sink on a component boundary.

        ``tokio::process::Command::new`` still matches ``Command::new``.
        A crate-qualified sink matches a longer path only when the extra
        prefix is ``std``: ``std::fs::File::open`` matches ``fs::File::open``,
        and ``foo::libloading::Library::new`` does not match
        ``libloading::Library::new``. A leading ``::`` on a longer path is
        removed, so ``::libloading::Library::new`` still matches.
        ``::read`` is left unchanged. ``tokio::fs`` and ``smol::fs``
        ``File::open`` are their own sinks.
        """
        suffix = "." + sink_normalized
        if not normalized.endswith(suffix):
            return False
        if self.language != "rust" or sink_normalized.count(".") < 2:
            return True
        return normalized[: -len(suffix)] == "std"

    def _ts_detect_security_ops(self, node: "Node") -> Dict[str, bool]:
        """Detect security-relevant operations via AST traversal."""
        from .taint.patterns import get_all_sinks_for_language
        
        has_file = False
        has_network = False
        has_subprocess = False
        has_eval = False
        has_sql = False
        has_deserialization = False
        
        # Get comprehensive sink patterns for this language
        sinks = get_all_sinks_for_language(self.language)
        command_sinks = sinks.get("command", set())
        sql_sinks = sinks.get("sql", set())
        eval_sinks = sinks.get("eval", set())
        file_sinks = sinks.get("file", set())
        network_sinks = sinks.get("network", set())
        deser_sinks = sinks.get("deserialization", set())
        call_root = self._ts_root(node)
        ambiguous_leaves = self._ambiguous_unqualified_leaves(self.language)

        def matches_sink(
            func_text: str, sink_set: set, at_node: "Node"
        ) -> bool:
            """Check if function text matches any sink pattern.

            A qualified call must match a sink on a path-component boundary.
            Comparing leaf names alone collides whenever unrelated types share
            a method name: ``CString::new`` would match ``Command::new``.
            Unqualified calls match the sink leaf so destructured imports
            (``fork(cmd)``, ``Command(cmd)``) still resolve. A leaf that is
            an eval sink and also another category does not, so ``Open()``
            is not ``plugin.Open``. Aliases are handled by the caller.
            """
            raw_call = func_text.strip()
            crate_root_call = raw_call.startswith("::")
            # A narrower ``use`` rebinds the name, so the module check
            # runs on the call first and again on the resolved path.
            # ``use libloading::Library`` beside ``mod libloading``
            # resolves to that module, not the extern crate. The second
            # check uses the import's scope: a ``mod`` nested around the
            # call does not change an import written outside it.
            if not crate_root_call and self._ts_rust_module_hides_call_head(
                func_text, at_node, call_root
            ):
                return False
            qualified_text, resolved_at = self._ts_qualify_rust_call(
                func_text, call_root, at_node
            )
            if (
                resolved_at is not None
                and not crate_root_call
                and not qualified_text.strip().startswith("::")
                and self._ts_rust_relative_module_shadows(
                    qualified_text, resolved_at, call_root
                )
            ):
                return False
            qualified_text = self._ts_strip_rust_crate_root(qualified_text)
            normalized = qualified_text.replace("::", ".").replace("->", ".")
            qualified = "." in normalized

            for sink in sink_set:
                sink_normalized = sink.replace("::", ".").replace("->", ".")
                if normalized == sink_normalized:
                    return True
                if qualified and self._ts_qualified_suffix_matches(
                    normalized, sink_normalized
                ):
                    return True
                if (
                    not qualified
                    and self._unqualified_call_matches_qualified_sink(
                        normalized, sink_normalized, ambiguous_leaves
                    )
                ):
                    return True
            return False
        
        def visit(n: "Node"):
            nonlocal has_file, has_network, has_subprocess, has_eval, has_sql, has_deserialization
            
            # Check call expressions (expanded for all languages)
            if n.type in ("call_expression", "method_invocation", "function_call_expression",
                         "member_call_expression", "scoped_call_expression", "call", "method_call",
                         "invocation_expression", "object_creation_expression", "new_expression"):
                func = n.child_by_field_name("function") or n.child_by_field_name("name") or n.child_by_field_name("method")
                if func is not None:
                    func = self._ts_unwrap_parens(func)
                if func:
                    func_text = self._ts_get_node_text(func)
                else:
                    func_text = self._ts_get_node_text(n)

                at_node = func if func is not None else n
                if func is not None and self._ts_invokes_create_require(func, n):
                    has_eval = True

                # Check against sink patterns
                if matches_sink(func_text, command_sinks, at_node):
                    has_subprocess = True
                if matches_sink(func_text, sql_sinks, at_node):
                    has_sql = True
                if matches_sink(func_text, eval_sinks, at_node):
                    has_eval = True
                if matches_sink(func_text, file_sinks, at_node):
                    has_file = True
                if matches_sink(func_text, network_sinks, at_node):
                    has_network = True
                if matches_sink(func_text, deser_sinks, at_node):
                    has_deserialization = True

                visible_aliases = self._ts_visible_sink_aliases_at(n)
                if visible_aliases:
                    leaf = func_text.replace("::", ".").split(".")[-1].strip()
                    leaf = leaf.split("(")[0]
                    shadowed = self._ts_shadowed_names_at(n)
                    if leaf not in shadowed:
                        alias_cat = visible_aliases.get(leaf)
                        if alias_cat == "command":
                            has_subprocess = True
                        elif alias_cat == "eval":
                            has_eval = True
                        elif alias_cat == "sql":
                            has_sql = True
                        elif alias_cat == "file":
                            has_file = True
                        elif alias_cat == "network":
                            has_network = True
                        elif alias_cat == "deserialization":
                            has_deserialization = True

            for child in n.children:
                visit(child)
        
        visit(node)
        
        return {
            "has_file_operations": has_file,
            "has_network_operations": has_network,
            "has_subprocess_calls": has_subprocess,
            "has_eval_exec": has_eval,
            "has_sql_operations": has_sql,
            "has_deserialization": has_deserialization,
        }
