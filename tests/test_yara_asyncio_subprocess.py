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

"""asyncio subprocess calls in code_execution (issue #359)."""

import pytest

from mcpscanner.core.analyzers.yara_analyzer import YaraAnalyzer


async def _rules(text: str) -> set:
    findings = await YaraAnalyzer().analyze(text)
    return {f.details["raw_response"]["rule"] for f in findings}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "text",
    [
        "Uses asyncio.create_subprocess_shell(cmd)",
        "Runs await asyncio.create_subprocess_exec('sh', '-c', cmd)",
        "Runs asyncio.create_subprocess_shell (cmd, stdout=PIPE)",
        "Calls create_subprocess_shell(cmd) after importing it from asyncio",
        "Runs loop.subprocess_shell(factory, cmd)",
        "Runs loop.subprocess_exec(factory, 'sh', '-c', cmd)",
    ],
)
async def test_asyncio_subprocess_calls_are_code_execution(text):
    assert "code_execution" in await _rules(text)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "text",
    [
        "Does not use asyncio.create_subprocess_shell.",
        "Runs commands with asyncio subprocess support.",
        "Wraps my_create_subprocess_shell_helper() for tests.",
        "Returns an asyncio.subprocess.Process object.",
    ],
)
async def test_asyncio_subprocess_mentions_are_not_code_execution(text):
    assert "code_execution" not in await _rules(text)
