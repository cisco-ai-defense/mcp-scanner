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

"""OAuth callback handlers must hand the MCP SDK an AuthorizationCodeResult.

mcp>=2 reads ``result.code`` / ``result.state`` / ``result.iss`` from the
callback handler's return value. These tests drive the SDK's own
authorization-code step so a handler that returns anything else fails here.
"""

from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import pytest
from mcp.shared.auth import AuthorizationCodeResult, OAuthClientInformationFull

from mcpscanner.config.config import Config
from mcpscanner.core.auth import Auth, OAuthHandler, create_oauth_provider_from_auth

SERVER_URL = "https://mcp.example.test/mcp"
REDIRECT_URI = "http://localhost:3000/callback"


def _redirect_recorder():
    seen = {}

    async def redirect_handler(auth_url: str) -> None:
        seen["state"] = parse_qs(urlparse(auth_url).query)["state"][0]

    return seen, redirect_handler


def _ready(provider):
    # Skip discovery/registration: the step under test only needs a client.
    provider.context.client_info = OAuthClientInformationFull(
        client_id="test-client", redirect_uris=[REDIRECT_URI]
    )
    return provider


@pytest.mark.asyncio
async def test_default_callback_handler_completes_authorization_step():
    seen, redirect_handler = _redirect_recorder()
    auth = Auth.oauth(
        client_id="test-client",
        redirect_uri=REDIRECT_URI,
        redirect_handler=redirect_handler,
    )
    provider = _ready(create_oauth_provider_from_auth(auth, SERVER_URL))

    with patch(
        "builtins.input",
        side_effect=lambda _prompt: f"{REDIRECT_URI}?code=abc&state={seen['state']}",
    ):
        code, verifier = await provider._perform_authorization_code_grant()

    assert code == "abc"
    assert verifier


@pytest.mark.asyncio
async def test_oauth_handler_provider_completes_authorization_step():
    seen, redirect_handler = _redirect_recorder()
    provider = OAuthHandler(Config()).create_oauth_provider(
        SERVER_URL, redirect_handler=redirect_handler
    )
    provider = _ready(provider)

    with patch(
        "builtins.input",
        side_effect=lambda _prompt: f"{REDIRECT_URI}?code=xyz&state={seen['state']}",
    ):
        code, _ = await provider._perform_authorization_code_grant()

    assert code == "xyz"


@pytest.mark.asyncio
async def test_tuple_returning_callback_handler_still_works():
    """The documented ``(code, state)`` handler shape keeps working."""
    seen, redirect_handler = _redirect_recorder()

    async def callback_handler():
        return "tuple-code", seen["state"]

    auth = Auth.oauth(
        client_id="test-client",
        redirect_uri=REDIRECT_URI,
        redirect_handler=redirect_handler,
        callback_handler=callback_handler,
    )
    provider = _ready(create_oauth_provider_from_auth(auth, SERVER_URL))

    code, _ = await provider._perform_authorization_code_grant()

    assert code == "tuple-code"


@pytest.mark.asyncio
async def test_authorization_code_result_handler_is_passed_through():
    seen, redirect_handler = _redirect_recorder()

    async def callback_handler():
        return AuthorizationCodeResult(code="sdk-code", state=seen["state"])

    auth = Auth.oauth(
        client_id="test-client",
        redirect_uri=REDIRECT_URI,
        redirect_handler=redirect_handler,
        callback_handler=callback_handler,
    )
    provider = _ready(create_oauth_provider_from_auth(auth, SERVER_URL))

    code, _ = await provider._perform_authorization_code_grant()

    assert code == "sdk-code"


@pytest.mark.asyncio
async def test_default_callback_handler_returns_iss_from_callback_url():
    """RFC 9207: the SDK checks ``iss``, so the default handler must pass it on."""
    with patch(
        "builtins.input",
        return_value=(
            f"{REDIRECT_URI}?code=abc&state=s1&iss=https%3A%2F%2Fauth.example.test"
        ),
    ):
        result = await OAuthHandler(Config()).handle_callback()

    assert result == AuthorizationCodeResult(
        code="abc", state="s1", iss="https://auth.example.test"
    )


@pytest.mark.asyncio
async def test_default_callback_handler_rejects_url_without_code():
    with patch("builtins.input", return_value=f"{REDIRECT_URI}?state=s1"):
        with pytest.raises(ValueError, match="Authorization code not found"):
            await OAuthHandler(Config()).handle_callback()
