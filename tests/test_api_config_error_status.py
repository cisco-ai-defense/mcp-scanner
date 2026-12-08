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

"""A configuration error from the scanner factory keeps its HTTP status."""

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from mcpscanner.api.api import app as default_app
from mcpscanner.api.router import get_scanner, router

SERVER_URL = "https://example.com/mcp"
DETAIL = "API analyzer requested but configuration is missing."

ENDPOINTS = [
    ("/scan-tool", {"tool_name": "demo"}),
    ("/scan-all-tools", {}),
    ("/scan-prompt", {"prompt_name": "demo"}),
    ("/scan-all-prompts", {}),
    ("/scan-resource", {"resource_uri": "res://x"}),
    ("/scan-all-resources", {}),
    ("/scan-instructions", {}),
]


@pytest.fixture
def client_with_failing_factory():
    def factory(analyzers):
        raise HTTPException(status_code=400, detail=DETAIL)

    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_scanner] = lambda: factory
    return TestClient(app)


@pytest.mark.parametrize("endpoint, extra", ENDPOINTS)
def test_factory_http_error_is_returned_unchanged(
    client_with_failing_factory, endpoint, extra
):
    response = client_with_failing_factory.post(
        endpoint, json={"server_url": SERVER_URL, "analyzers": ["yara"], **extra}
    )

    assert response.status_code == 400
    assert response.json() == {"detail": DETAIL}


def test_missing_api_key_is_a_400_on_the_default_app(monkeypatch):
    monkeypatch.setattr("mcpscanner.api.api.API_KEY", "")

    response = TestClient(default_app).post(
        "/scan-all-tools", json={"server_url": SERVER_URL, "analyzers": ["api"]}
    )

    assert response.status_code == 400
    assert "MCP_SCANNER_API_KEY" in response.json()["detail"]
    assert not response.json()["detail"].startswith("Error scanning tools")
