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

"""A configured OAuth client_id / client_secret must be the client used.

These tests run the MCP SDK's OAuth flow against an in-process mock
authorization server, so they check what is actually sent: no dynamic client
registration, the configured client_id on the authorize URL, and the
configured secret on the token request.
"""

import json
from urllib.parse import parse_qs, urlparse

import httpx2
import pytest
from mcp.shared.auth import AuthorizationCodeResult, OAuthClientInformationFull

from mcpscanner.config.config import Config
from mcpscanner.core.auth import (
    Auth,
    InMemoryTokenStorage,
    create_oauth_provider_from_auth,
    create_oauth_provider_from_config,
)

SERVER_URL = "https://mcp.example.test/mcp"
ISSUER = "https://auth.example.test"
REDIRECT_URI = "http://localhost:3000/callback"


class MockOAuthServer:
    """Resource server plus authorization server that supports DCR."""

    def __init__(self):
        self.registrations = []
        self.token_requests = []
        self.authorize_urls = []

    def handler(self, request: httpx2.Request) -> httpx2.Response:
        url = str(request.url)
        path = request.url.path
        if url.startswith(SERVER_URL):
            if request.headers.get("Authorization") == "Bearer access-token":
                return httpx2.Response(200, json={"ok": True})
            return httpx2.Response(
                401,
                headers={
                    "WWW-Authenticate": (
                        'Bearer resource_metadata="https://mcp.example.test'
                        '/.well-known/oauth-protected-resource/mcp"'
                    )
                },
            )
        if path.startswith("/.well-known/oauth-protected-resource"):
            return httpx2.Response(
                200,
                json={"resource": SERVER_URL, "authorization_servers": [ISSUER]},
            )
        if path.startswith("/.well-known/oauth-authorization-server") or (
            path.startswith("/.well-known/openid-configuration")
        ):
            return httpx2.Response(
                200,
                json={
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/authorize",
                    "token_endpoint": f"{ISSUER}/token",
                    "registration_endpoint": f"{ISSUER}/register",
                    "response_types_supported": ["code"],
                    "code_challenge_methods_supported": ["S256"],
                },
            )
        if path == "/register":
            self.registrations.append(json.loads(request.content))
            return httpx2.Response(
                201,
                json={
                    "client_id": "dynamically-registered",
                    "redirect_uris": [REDIRECT_URI],
                    "token_endpoint_auth_method": "none",
                },
            )
        if path == "/token":
            self.token_requests.append(
                {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            )
            return httpx2.Response(
                200,
                json={
                    "access_token": "access-token",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                },
            )
        return httpx2.Response(404)

    def handlers(self):
        async def redirect_handler(auth_url: str) -> None:
            self.authorize_urls.append(auth_url)

        async def callback_handler() -> AuthorizationCodeResult:
            query = parse_qs(urlparse(self.authorize_urls[-1]).query)
            return AuthorizationCodeResult(code="the-code", state=query["state"][0])

        return redirect_handler, callback_handler


async def _connect(provider, server: MockOAuthServer) -> httpx2.Response:
    transport = httpx2.MockTransport(server.handler)
    async with httpx2.AsyncClient(transport=transport, auth=provider) as client:
        return await client.get(SERVER_URL)


def _authorize_client_id(server: MockOAuthServer) -> str:
    return parse_qs(urlparse(server.authorize_urls[-1]).query)["client_id"][0]


@pytest.mark.asyncio
async def test_auth_oauth_uses_configured_client_instead_of_registering():
    server = MockOAuthServer()
    redirect_handler, callback_handler = server.handlers()
    auth = Auth.oauth(
        client_id="pre-registered",
        client_secret="s3cret",
        redirect_uri=REDIRECT_URI,
        redirect_handler=redirect_handler,
        callback_handler=callback_handler,
    )

    response = await _connect(create_oauth_provider_from_auth(auth, SERVER_URL), server)

    assert response.status_code == 200
    assert server.registrations == []
    assert _authorize_client_id(server) == "pre-registered"
    assert server.token_requests[-1]["client_id"] == "pre-registered"
    assert server.token_requests[-1]["client_secret"] == "s3cret"


@pytest.mark.asyncio
async def test_public_client_sends_no_secret():
    server = MockOAuthServer()
    redirect_handler, callback_handler = server.handlers()
    auth = Auth.oauth(
        client_id="public-client",
        redirect_uri=REDIRECT_URI,
        redirect_handler=redirect_handler,
        callback_handler=callback_handler,
    )

    response = await _connect(create_oauth_provider_from_auth(auth, SERVER_URL), server)

    assert response.status_code == 200
    assert server.registrations == []
    assert _authorize_client_id(server) == "public-client"
    assert "client_secret" not in server.token_requests[-1]


@pytest.mark.asyncio
async def test_config_oauth_client_id_is_used_instead_of_registering():
    server = MockOAuthServer()
    redirect_handler, callback_handler = server.handlers()
    config = Config(oauth_client_id="from-config", oauth_client_secret="cfg-secret")
    provider = create_oauth_provider_from_config(config, SERVER_URL)
    provider.context.redirect_handler = redirect_handler
    provider.context.callback_handler = callback_handler

    response = await _connect(provider, server)

    assert response.status_code == 200
    assert server.registrations == []
    assert _authorize_client_id(server) == "from-config"
    assert server.token_requests[-1]["client_secret"] == "cfg-secret"


@pytest.mark.asyncio
async def test_stored_client_info_for_same_client_is_kept():
    storage = InMemoryTokenStorage()
    stored = OAuthClientInformationFull(
        client_id="pre-registered",
        client_secret="rotated-secret",
        redirect_uris=[REDIRECT_URI],
        token_endpoint_auth_method="client_secret_post",
    )
    await storage.set_client_info(stored)
    auth = Auth.oauth(
        client_id="pre-registered",
        client_secret="old-secret",
        redirect_uri=REDIRECT_URI,
        storage=storage,
    )

    provider = create_oauth_provider_from_auth(auth, SERVER_URL)

    assert await provider.context.storage.get_client_info() == stored


@pytest.mark.asyncio
async def test_stored_client_info_for_another_client_is_not_used():
    storage = InMemoryTokenStorage()
    await storage.set_client_info(
        OAuthClientInformationFull(
            client_id="old-dynamic-client", redirect_uris=[REDIRECT_URI]
        )
    )
    auth = Auth.oauth(
        client_id="pre-registered", redirect_uri=REDIRECT_URI, storage=storage
    )

    provider = create_oauth_provider_from_auth(auth, SERVER_URL)
    client_info = await provider.context.storage.get_client_info()

    assert client_info.client_id == "pre-registered"
