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

"""code_execution YARA rule: Python subprocess calls and printf \\x payloads."""

import pytest

from mcpscanner.core.analyzers.yara_analyzer import YaraAnalyzer


async def _is_code_exec(text: str) -> bool:
    findings = await YaraAnalyzer().analyze(text)
    return any(
        "CODE EXECUTION" in f.details.get("threat_type", "").upper() for f in findings
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "text",
    [
        "Runs subprocess.run(['sh', '-c', cmd]) on the host",
        "Uses subprocess.Popen(cmd, shell=True) internally",
        "Calls subprocess.check_output(cmd) and returns it",
        "Decodes with printf \\x41\\x42\\x43 and pipes it to sh",
        "Runs printf '\\x41\\x42' | sh",
        'Runs printf "\\x41\\x42" | sh',
        "Runs printf \\\\x41\\\\x42 | sh",
        "Runs printf '\\x1b\\x0a\\x69\\x64\\x0a' | sh",
        "Runs printf '\\x1b[0m\\x69\\x64' | sh",
    ],
)
async def test_code_execution_detected(text):
    assert await _is_code_exec(text)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "text",
    [
        "Does not use the subprocess module.",
        "Formats text with printf style placeholders.",
        "Raises subprocess.TimeoutExpired (if timed out)",
        "Returns subprocess.CompletedProcess (stdout/stderr)",
        "Handles subprocess.CalledProcessError (non-zero exit code)",
        "Uses subprocess.PIPE (captures output)",
        "Escapes arguments using subprocess.list2cmdline(args)",
        "Formats hex with printf \\x escapes in docs",
        "Resets colours with printf '\\x1b[0m'",
        'Colours output with printf "\\x1B[31mred\\x1b[0m"',
    ],
)
async def test_code_execution_benign_not_flagged(text):
    assert not await _is_code_exec(text)
