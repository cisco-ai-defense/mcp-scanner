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

from typing import Any, Dict, List, Optional

# The only strings dropped are the seven JSON Schema type names. Anything else under
# ``type`` (or any other keyword) is kept: a server can put arbitrary text there and
# the model still reads it.
_JSON_SCHEMA_TYPES = frozenset(
    {"string", "number", "integer", "boolean", "object", "array", "null"}
)
_SCHEMA_KEYS = ("inputSchema", "outputSchema")
_MAX_DEPTH = 32


def _is_json_schema_type_name(value: Any) -> bool:
    return isinstance(value, str) and value in _JSON_SCHEMA_TYPES


def _collect(node: Any, out: List[str], depth: int) -> None:
    if depth > _MAX_DEPTH:
        return
    if isinstance(node, str):
        if node.strip():
            out.append(node)
    elif isinstance(node, dict):
        for key, value in node.items():
            if key == "type" and _is_json_schema_type_name(value):
                continue
            if key == "type" and isinstance(value, (list, tuple)):
                # A union such as ["string", "null"] must not be treated as a
                # single set member (lists are unhashable). Skip only the
                # recognized type names; keep and walk anything else.
                for item in value:
                    if not _is_json_schema_type_name(item):
                        _collect(item, out, depth + 1)
                continue
            _collect(value, out, depth + 1)
    elif isinstance(node, (list, tuple)):
        for value in node:
            _collect(value, out, depth + 1)


def extract_schema_text(tool_data: Optional[Dict[str, Any]]) -> str:
    """Return the prose strings of a tool's input/output schema, one per line.

    Args:
        tool_data: The tool definition as a dict (``inputSchema`` / ``outputSchema``
            keys, as produced by ``Tool.model_dump(by_alias=True)``).

    Returns:
        The string values found in the schema (descriptions, titles, enum members,
        defaults, examples), joined by newlines, with the original characters
        intact. Empty if the schema carries no text.
    """
    if not tool_data:
        return ""
    strings: List[str] = []
    for key in _SCHEMA_KEYS:
        _collect(tool_data.get(key), strings, 0)
    return "\n".join(strings)
