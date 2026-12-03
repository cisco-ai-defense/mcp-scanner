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

"""Pull the natural-language text out of an MCP tool's JSON Schema.

Everything in ``inputSchema`` / ``outputSchema`` is serialised into the model's
context, so a parameter ``description``, ``title``, ``enum`` value or ``default``
can carry an instruction just as well as the tool description can. YARA rules that
are written against prose need that text as plain strings, not as a JSON-encoded
blob in which newlines and non-ASCII characters have been rewritten as ``\\n`` and
``\\uXXXX``.
"""

from typing import Any, Dict, List, NamedTuple, Optional

# The only strings dropped are the seven JSON Schema type names. Anything else under
# ``type`` (or any other keyword) is kept: a server can put arbitrary text there and
# the model still reads it.
_JSON_SCHEMA_TYPES = frozenset(
    {"string", "number", "integer", "boolean", "object", "array", "null"}
)
_SCHEMA_KEYS = ("inputSchema", "outputSchema")

# The walk is iterative, so nesting depth is not a limit. A hostile server can still
# send an enormous schema, so the walk is bounded by node count and by the total
# size of the text it keeps. Hitting either bound is reported to the caller instead
# of silently dropping the rest.
MAX_NODES = 50_000
MAX_TOTAL_CHARS = 1_000_000


class SchemaText(NamedTuple):
    """Prose strings found in a tool definition.

    Attributes:
        strings: Each string on its own, in document order, characters intact.
        truncated: True when the node or size budget stopped the walk early, so
            ``strings`` does not cover the whole schema.
    """

    strings: List[str]
    truncated: bool


def _is_json_schema_type_name(value: Any) -> bool:
    return isinstance(value, str) and value in _JSON_SCHEMA_TYPES


def _children(node: Any) -> List[Any]:
    """Return the values to visit below a dict or list node, in document order."""
    if isinstance(node, dict):
        out: List[Any] = []
        for key, value in node.items():
            if key == "type" and _is_json_schema_type_name(value):
                continue
            if key == "type" and isinstance(value, (list, tuple)):
                # A union such as ["string", "null"] must not be treated as a
                # single set member (lists are unhashable). Skip only the
                # recognized type names; keep and walk anything else.
                out.extend(v for v in value if not _is_json_schema_type_name(v))
                continue
            out.append(value)
        return out
    return list(node)


def _roots(tool_data: Dict[str, Any]) -> List[Any]:
    """The parts of a tool definition that reach the model as text.

    ``title`` and ``annotations.title`` are what a client displays for the tool, so
    they are scanned along with the input and output schemas. ``description`` is
    scanned separately by the caller.
    """
    roots: List[Any] = [tool_data.get("title")]
    annotations = tool_data.get("annotations")
    if isinstance(annotations, dict):
        roots.append(annotations.get("title"))
    roots.extend(tool_data.get(key) for key in _SCHEMA_KEYS)
    return roots


def extract_schema_strings(tool_data: Optional[Dict[str, Any]]) -> SchemaText:
    """Return the prose strings of a tool's title and input/output schema.

    Args:
        tool_data: The tool definition as a dict (``title``, ``annotations``,
            ``inputSchema`` / ``outputSchema`` keys, as produced by
            ``Tool.model_dump(by_alias=True)``).

    Returns:
        A :class:`SchemaText`. Each string is kept separate so that a rule cannot
        match across two fields, and keeps its original characters (a newline stays
        a newline). The walk is iterative and bounded by ``MAX_NODES`` and
        ``MAX_TOTAL_CHARS``; ``truncated`` is set if either was reached.
    """
    strings: List[str] = []
    if not tool_data:
        return SchemaText(strings, False)

    nodes = 0
    chars = 0
    # Reversed so that popping from the end visits siblings in document order.
    stack: List[Any] = list(reversed(_roots(tool_data)))
    while stack:
        node = stack.pop()
        if not isinstance(node, (str, dict, list, tuple)):
            continue
        nodes += 1
        if nodes > MAX_NODES:
            return SchemaText(strings, True)
        if isinstance(node, str):
            if node.strip():
                chars += len(node)
                if chars > MAX_TOTAL_CHARS:
                    return SchemaText(strings, True)
                strings.append(node)
        else:
            stack.extend(reversed(_children(node)))
    return SchemaText(strings, False)
