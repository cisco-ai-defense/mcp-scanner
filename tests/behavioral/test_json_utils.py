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

"""Tests for JSON parsing utilities used by alignment components."""

import json

import pytest

from mcpscanner.core.analyzers.behavioral.alignment.json_utils import (
    parse_json_from_llm,
)


class TestParseJsonFromLlm:
    """Tests for parse_json_from_llm."""

    def test_plain_json(self):
        payload = {"mismatch_detected": True, "summary": "found something"}
        result = parse_json_from_llm(json.dumps(payload))
        assert result == payload

    def test_json_fenced_block(self):
        payload = {"classification": "THREAT", "confidence": "HIGH"}
        raw = f"```json\n{json.dumps(payload, indent=2)}\n```"
        result = parse_json_from_llm(raw)
        assert result == payload

    def test_bare_fenced_block(self):
        payload = {"classification": "VULNERABILITY", "confidence": "LOW"}
        raw = f"```\n{json.dumps(payload)}\n```"
        result = parse_json_from_llm(raw)
        assert result == payload

    def test_fenced_block_with_surrounding_text(self):
        payload = {"key": "value"}
        raw = f"Here is the result:\n```json\n{json.dumps(payload)}\n```\nDone."
        result = parse_json_from_llm(raw)
        assert result == payload

    def test_returns_none_for_non_dict_json(self):
        assert parse_json_from_llm("[1, 2, 3]") is None

    def test_returns_none_for_garbage(self):
        assert parse_json_from_llm("this is not json at all") is None

    def test_returns_none_for_empty_string(self):
        assert parse_json_from_llm("") is None

    def test_returns_none_for_invalid_json_in_fence(self):
        assert parse_json_from_llm("```json\n{bad json\n```") is None

    def test_returns_none_for_non_dict_in_fence(self):
        assert parse_json_from_llm('```json\n["a","b"]\n```') is None

    @pytest.mark.parametrize("label", ["json", ""])
    def test_code_fence_inside_a_json_string(self, label):
        payload = {
            "mismatch_detected": True,
            "actual_behavior": "Runs ```os.system(cmd)``` on the input",
        }
        raw = f"```{label}\n{json.dumps(payload, indent=2)}\n```"
        assert parse_json_from_llm(raw) == payload

    def test_json_example_inside_a_json_string_is_not_used(self):
        payload = {"summary": 'Returns ```json {"mismatch_detected": false} ```'}
        raw = f"```\n{json.dumps(payload)}\n```"
        assert parse_json_from_llm(raw) == payload

    @pytest.mark.parametrize("label", ["JSON", "json5", "javascript"])
    def test_other_fence_labels(self, label):
        assert parse_json_from_llm(f'```{label}\n{{"key": "value"}}\n```') == {
            "key": "value"
        }

    def test_missing_closing_fence(self):
        assert parse_json_from_llm('```json\n{"key": "value"}') == {"key": "value"}

    def test_json_cut_off_in_fence(self):
        assert parse_json_from_llm('```json\n{"key": "val') is None

    def test_code_block_before_the_json_block(self):
        raw = 'The code\n```python\nos.system(x)\n```\nis unsafe.\n```\n{"key": 1}\n```'
        assert parse_json_from_llm(raw) == {"key": 1}

    def test_block_labelled_json_is_preferred(self):
        raw = 'Input:\n```\n{"a": 1}\n```\nResult:\n```json\n{"b": 2}\n```'
        assert parse_json_from_llm(raw) == {"b": 2}

    def test_longer_fence(self):
        payload = {"summary": "Runs ```os.system(cmd)```"}
        raw = f"````json\n{json.dumps(payload)}\n````"
        assert parse_json_from_llm(raw) == payload

    @pytest.mark.parametrize("extra", ['{"mismatch_detected": true}', "But see below."])
    @pytest.mark.parametrize("end", ["\n```", ""])
    def test_returns_none_for_extra_content_after_the_object(self, extra, end):
        raw = f'```json\n{{"mismatch_detected": false}}\n{extra}{end}'
        assert parse_json_from_llm(raw) is None

    @pytest.mark.parametrize("end", ["", "\n```"])
    def test_example_inside_malformed_json_is_not_used(self, end):
        raw = (
            '```json\n{"mismatch_detected":true,'
            '"summary":"Quotes ```json {"mismatch_detected":false} ```"' + end
        )
        assert parse_json_from_llm(raw) is None

    def test_object_after_a_closing_fence_is_not_used(self):
        raw = '```python\nx=1\n```\n{"mismatch_detected":false}'
        assert parse_json_from_llm(raw) is None

    @pytest.mark.parametrize(
        "start",
        [
            "```python\nfoo\n",
            "```python\nfoo()```\n",
            "```python\nfoo\n```\n",
            "Use ```python code``` here.\n",
        ],
    )
    def test_json_block_after_another_block(self, start):
        raw = start + '```json\n{"mismatch_detected": true}\n```'
        assert parse_json_from_llm(raw) == {"mismatch_detected": True}

    @pytest.mark.parametrize("label", ["json", "json5", "jsonc"])
    def test_example_on_its_own_line_in_malformed_json_is_not_used(self, label):
        raw = (
            f'```{label}\n{{"mismatch_detected":true,"summary":"Quotes\n'
            '```json\n{"mismatch_detected":false}\n```"}\n```'
        )
        assert parse_json_from_llm(raw) is None

    @pytest.mark.parametrize("label", ["json5", "jsonc"])
    def test_json_block_after_an_unclosed_json_variant_is_not_used(self, label):
        raw = f'```{label}\nnot json\n```json\n{{"mismatch_detected": false}}\n```'
        assert parse_json_from_llm(raw) is None
