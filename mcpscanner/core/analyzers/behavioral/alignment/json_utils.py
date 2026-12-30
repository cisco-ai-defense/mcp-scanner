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

"""Shared JSON parsing utilities for LLM responses.

LLMs often wrap JSON output in markdown code fences (```json ... ```).
This module provides a parser that handles both plain JSON and
markdown-wrapped JSON transparently.
"""

import json
import re
from typing import Any, Dict, Optional

_FENCE_START = re.compile(r"(`{3,})(\w*)\s*")


def parse_json_from_llm(response: str) -> Optional[Dict[str, Any]]:
    """Parse a JSON object from an LLM response, handling markdown code fences.

    Attempts plain JSON parsing first, then falls back to extracting JSON
    from markdown code blocks (```json ... ``` or ``` ... ```).

    Args:
        response: Raw LLM response text.

    Returns:
        Parsed dict, or None if parsing fails.
    """
    # Try plain JSON first
    try:
        data = json.loads(response)
        if isinstance(data, dict):
            return data
    except (json.JSONDecodeError, TypeError):
        pass

    # Fall back to extracting from markdown code fences
    return _extract_json_from_markdown(response)


def _extract_json_from_markdown(response: str) -> Optional[Dict[str, Any]]:
    """Extract a JSON object from markdown code blocks.

    The JSON decoder decides where each object ends, so a code fence quoted
    inside a JSON string does not cut the object short. The object must be the
    only content of its block. A block labelled ``json`` is preferred over the
    other blocks.
    """
    if not isinstance(response, str):
        return None

    decoder = json.JSONDecoder()
    first_object = None
    fence = _FENCE_START.search(response)
    while fence:
        ticks, label = fence.groups()
        try:
            data, end = decoder.raw_decode(response, fence.end())
            closing = re.compile(rf"\s*(?:{ticks}`*|\Z)").match(response, end)
        except json.JSONDecodeError:
            closing = None
        if closing is None:
            # Not a single JSON value: skip the whole block, so that nothing
            # inside it, nor its closing fence, is taken for a new block.
            closing = re.compile(rf"{ticks}`*[ \t]*\r?$", re.MULTILINE).search(
                response, fence.end()
            )
            if closing is None:
                break
        elif isinstance(data, dict):
            if label.lower() == "json":
                return data
            if first_object is None:
                first_object = data
        fence = _FENCE_START.search(response, closing.end())

    return first_object
