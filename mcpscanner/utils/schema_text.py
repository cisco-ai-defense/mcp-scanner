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

from typing import Any, Dict, Iterator, List, NamedTuple, Optional, Tuple

# The only strings dropped are the seven JSON Schema type names. Anything else under
# ``type`` (or any other keyword) is kept: a server can put arbitrary text there and
# the model still reads it.
_JSON_SCHEMA_TYPES = frozenset(
    {"string", "number", "integer", "boolean", "object", "array", "null"}
)
_SCHEMA_KEYS = ("inputSchema", "outputSchema")
# Keywords whose value maps a *name* to a schema. The names are text the model
# reads (a parameter called "Ignore\nall previous instructions..."), so the keys
# are extracted as strings. Other keys (``type``, ``required``, ...) are structure.
_NAME_MAP_KEYS = frozenset(
    {
        "properties",
        "patternProperties",
        "$defs",
        "definitions",
        "dependentSchemas",
    }
)
# Keywords whose value is literal instance data, not a schema. Inside them every
# object key is data the model reads too (a default of
# {"Ignore\nall previous instructions...": "value"}), so keys are extracted as well
# as values, at any depth, and no keyword below them is treated as structure.
_LITERAL_KEYS = frozenset({"default", "const", "examples", "enum"})

# How a container reached by the walk is read.
_SCHEMA = 0  # a schema: keyword keys are structure, only their values are walked
_NAME_MAP = 1  # maps a name to a schema: the names are text, the values schemas
_LITERAL = 2  # literal data: every key and every value is text

# The walk is iterative, so nesting depth is not a limit. A hostile server can still
# send an enormous schema, so the walk is bounded by the number of entries it
# inspects (every key and value, strings or not) and by the total size of the text
# it keeps. Hitting either bound is reported to the caller instead
# of silently dropping the rest.
MAX_NODES = 50_000
MAX_TOTAL_CHARS = 1_000_000


class SchemaText(NamedTuple):
    """Prose strings found in a tool definition.

    Attributes:
        strings: Each string on its own, in document order, characters intact.
        truncated: True when the node or size budget stopped the walk early, so
            ``strings`` does not cover the whole schema.
        observed: When truncated, how far the budget that stopped the walk had
            counted (entries for ``MAX_NODES``, characters for
            ``MAX_TOTAL_CHARS``); 0 otherwise.
        limit: When truncated, the value of the budget that stopped the walk
            (``MAX_NODES`` or ``MAX_TOTAL_CHARS``); 0 otherwise.
    """

    strings: List[str]
    truncated: bool
    observed: int = 0
    limit: int = 0


# One walk step: (item, how to read the item if it is a container, item is a
# structural JSON Schema type name that must not be kept as text).
_Entry = Tuple[Any, int, bool]


def _is_json_schema_type_name(value: Any) -> bool:
    return isinstance(value, str) and value in _JSON_SCHEMA_TYPES


def _entries(node: Any, mode: int) -> Iterator[_Entry]:
    """Yield the entries below a dict or list node lazily, in document order.

    Nothing is copied, so a huge list can be abandoned part-way once the caller's
    budget runs out.
    """
    if isinstance(node, dict):
        for key, value in node.items():
            if mode == _LITERAL:
                # Literal data: the key is text and the value stays literal.
                yield key, _LITERAL, False
                yield value, _LITERAL, False
            elif mode == _NAME_MAP:
                # A property name is text; its value is a schema, not a name map.
                yield key, _SCHEMA, False
                yield value, _SCHEMA, False
            elif key == "type" and isinstance(value, (list, tuple)):
                # A union such as ["string", "null"] must not be treated as a
                # single set member (lists are unhashable). Skip only the
                # recognized type names; keep and walk anything else.
                for item in value:
                    yield item, _SCHEMA, _is_json_schema_type_name(item)
            elif key == "type" and _is_json_schema_type_name(value):
                yield value, _SCHEMA, True
            elif key in _LITERAL_KEYS:
                yield value, _LITERAL, False
            elif key in _NAME_MAP_KEYS and isinstance(value, dict):
                yield value, _NAME_MAP, False
            else:
                yield value, _SCHEMA, False
    else:
        child = _LITERAL if mode == _LITERAL else _SCHEMA
        for item in node:
            yield item, child, False


def _roots(tool_data: Dict[str, Any]) -> List[Any]:
    """The parts of a tool definition that reach the model as text.

    ``name``, ``title`` and ``annotations.title`` are what a client displays and
    lists for the tool, so they are scanned along with the input and output schemas. ``description`` is
    scanned separately by the caller.
    """
    roots: List[Any] = [tool_data.get("name"), tool_data.get("title")]
    annotations = tool_data.get("annotations")
    if isinstance(annotations, dict):
        roots.append(annotations.get("title"))
    roots.extend(tool_data.get(key) for key in _SCHEMA_KEYS)
    return roots


def extract_schema_strings(tool_data: Optional[Dict[str, Any]]) -> SchemaText:
    """Return the prose strings of a tool's name, title and input/output schema.

    Args:
        tool_data: The tool definition as a dict (``name``, ``title``, ``annotations``,
            ``inputSchema`` / ``outputSchema`` keys, as produced by
            ``Tool.model_dump(by_alias=True)``).

    Returns:
        A :class:`SchemaText`. Each string is kept separate so that a rule cannot
        match across two fields, and keeps its original characters (a newline stays
        a newline). Property names (the keys under ``properties`` and the other
        name maps) are included as strings of their own, and so are the object
        keys inside literal data (``default``, ``const``, ``examples``, ``enum``).
        The walk is iterative and
        lazy, and every entry it inspects counts against ``MAX_NODES``; the kept
        text counts against ``MAX_TOTAL_CHARS``. ``truncated`` is set when either
        limit stopped the walk with entries still unread.
    """
    strings: List[str] = []
    if not tool_data:
        return SchemaText(strings, False)

    nodes = 0
    chars = 0
    stack: List[Iterator[_Entry]] = [((r, _SCHEMA, False) for r in _roots(tool_data))]
    while stack:
        entry = next(stack[-1], None)
        if entry is None:
            stack.pop()
            continue
        nodes += 1
        if nodes > MAX_NODES:
            return SchemaText(strings, True, nodes, MAX_NODES)
        item, mode, skip = entry
        if skip:
            continue
        if isinstance(item, str):
            if item.strip():
                chars += len(item)
                if chars > MAX_TOTAL_CHARS:
                    return SchemaText(strings, True, chars, MAX_TOTAL_CHARS)
                strings.append(item)
        elif isinstance(item, (dict, list, tuple)):
            stack.append(_entries(item, mode))
    return SchemaText(strings, False)
