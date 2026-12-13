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

"""Every scan endpoint must send the request's ``auth.custom_headers``."""

from typing import Any, Dict
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from mcpscanner.api.router import get_scanner, router
from mcpscanner.core.auth import AuthType
from mcpscanner.core.result import (
    InstructionsScanResult,
    PromptScanResult,
    ResourceScanResult,
    ToolScanResult,
)

SERVER_URL = "https://example.com/mcp"
GATEWAY_HEADERS = {"X-Gateway-Key": "gw-secret"}

ENDPOINTS = [
    ("/scan-tool", "scan_remote_server_tool", {"tool_name": "demo"}),
    ("/scan-all-tools", "scan_remote_server_tools", {}),
    ("/scan-prompt", "scan_remote_server_prompt", {"prompt_name": "demo"}),
    ("/scan-all-prompts", "scan_remote_server_prompts", {}),
    ("/scan-resource", "scan_remote_server_resource", {"resource_uri": "res://x"}),
    ("/scan-all-resources", "scan_remote_server_resources", {}),
    ("/scan-instructions", "scan_remote_server_instructions", {}),
]


@pytest.fixture
def app_and_scanner():
    tool = ToolScanResult(
        tool_name="demo",
        tool_description="",
        status="completed",
        analyzers=[],
        findings=[],
    )
    prompt = PromptScanResult(
        prompt_name="demo",
        prompt_description="",
        status="completed",
        analyzers=[],
        findings=[],
    )
    resource = ResourceScanResult(
        resource_uri="res://x",
        resource_name="x",
        resource_mime_type="text/plain",
        status="completed",
        analyzers=[],
        findings=[],
    )
    instructions = InstructionsScanResult(
        instructions="",
        server_name="s",
        protocol_version="2025-06-18",
        status="completed",
        analyzers=[],
        findings=[],
    )

    scanner = MagicMock()
    scanner.get_custom_analyzers.return_value = []
    scanner.scan_remote_server_tool = AsyncMock(return_value=tool)
    scanner.scan_remote_server_tools = AsyncMock(return_value=[tool])
    scanner.scan_remote_server_prompt = AsyncMock(return_value=prompt)
    scanner.scan_remote_server_prompts = AsyncMock(return_value=[prompt])
    scanner.scan_remote_server_resource = AsyncMock(return_value=resource)
    scanner.scan_remote_server_resources = AsyncMock(return_value=[resource])
    scanner.scan_remote_server_instructions = AsyncMock(return_value=instructions)

    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_scanner] = lambda: lambda analyzers: scanner
    return app, scanner


def _sent_auth(app, scanner, endpoint, method, extra, auth: Dict[str, Any]):
    body = {
        "server_url": SERVER_URL,
        "analyzers": ["yara"],
        "auth": auth,
        **extra,
    }
    response = TestClient(app).post(endpoint, json=body)
    assert response.status_code == 200, response.text
    return getattr(scanner, method).await_args.kwargs["auth"]


@pytest.mark.parametrize("endpoint, method, extra", ENDPOINTS)
def test_custom_headers_only_are_sent(app_and_scanner, endpoint, method, extra):
    app, scanner = app_and_scanner

    auth = _sent_auth(
        app, scanner, endpoint, method, extra, {"custom_headers": GATEWAY_HEADERS}
    )

    assert auth is not None
    assert auth.custom_headers == GATEWAY_HEADERS


@pytest.mark.parametrize("endpoint, method, extra", ENDPOINTS)
def test_custom_headers_are_sent_with_bearer(app_and_scanner, endpoint, method, extra):
    app, scanner = app_and_scanner

    auth = _sent_auth(
        app,
        scanner,
        endpoint,
        method,
        extra,
        {
            "auth_type": "bearer",
            "bearer_token": "tok",
            "custom_headers": GATEWAY_HEADERS,
        },
    )

    assert auth.type == AuthType.BEARER
    assert auth.bearer_token == "tok"
    assert auth.custom_headers == GATEWAY_HEADERS


@pytest.mark.parametrize("endpoint, method, extra", ENDPOINTS)
def test_custom_headers_are_sent_with_api_key(app_and_scanner, endpoint, method, extra):
    app, scanner = app_and_scanner

    auth = _sent_auth(
        app,
        scanner,
        endpoint,
        method,
        extra,
        {
            "auth_type": "apikey",
            "api_key": "key",
            "api_key_header": "X-API-Key",
            "custom_headers": GATEWAY_HEADERS,
        },
    )

    assert auth.type == AuthType.APIKEY
    assert auth.api_key == "key"
    assert auth.custom_headers == GATEWAY_HEADERS
