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

"""LLM credential checks in the REST API's default scanner factory."""

from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

from mcpscanner.api.api import create_default_scanner_factory
from mcpscanner.core.models import AnalyzerEnum

BEDROCK_MODEL = "bedrock/anthropic.claude-sonnet-4-5-20250929-v1:0"
# Not the default region, so a dropped value would fall back and fail the check.
AWS_REGION = "eu-west-1"

ANALYZER_ATTRS = {
    AnalyzerEnum.LLM: "_llm_analyzer",
    AnalyzerEnum.META: "_meta_analyzer",
    AnalyzerEnum.BEHAVIORAL: "_behavioral_analyzer",
}


@pytest.fixture
def api_env(monkeypatch):
    """No LLM API key and no AWS profile, as with access keys or an IAM role."""
    monkeypatch.setattr("mcpscanner.api.api.API_KEY", "")
    monkeypatch.setattr("mcpscanner.api.api.LLM_API_KEY", "")
    monkeypatch.setattr("mcpscanner.api.api.AWS_REGION", AWS_REGION)
    monkeypatch.setattr("mcpscanner.api.api.AWS_PROFILE", "")
    monkeypatch.setattr("mcpscanner.api.api.AWS_SESSION_TOKEN", "")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("AWS_BEARER_TOKEN_BEDROCK", raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "example-secret")


@pytest.mark.parametrize("analyzer", list(ANALYZER_ATTRS))
def test_bedrock_without_api_key_or_profile_builds_scanner(
    api_env, monkeypatch, analyzer
):
    """Bedrock can use the AWS credential chain, as the CLI and SDK allow."""
    monkeypatch.setattr("mcpscanner.api.api.LLM_MODEL", BEDROCK_MODEL)

    scanner = create_default_scanner_factory()([AnalyzerEnum.YARA, analyzer])

    assert scanner._config.llm_model == BEDROCK_MODEL
    assert scanner._config.aws_region_name == AWS_REGION
    assert getattr(scanner, ANALYZER_ATTRS[analyzer]) is not None


@pytest.mark.parametrize(
    "setting, value, config_attr",
    [
        ("AWS_PROFILE", "scanner-profile", "aws_profile_name"),
        ("LLM_API_KEY", "bedrock-api-key-example", "llm_provider_api_key"),
    ],
)
def test_bedrock_profile_and_api_key_still_accepted(
    api_env, monkeypatch, setting, value, config_attr
):
    """The AWS_PROFILE and MCP_SCANNER_LLM_API_KEY modes keep working."""
    monkeypatch.setattr("mcpscanner.api.api.LLM_MODEL", BEDROCK_MODEL)
    monkeypatch.setattr(f"mcpscanner.api.api.{setting}", value)

    scanner = create_default_scanner_factory()([AnalyzerEnum.LLM])

    assert getattr(scanner._config, config_attr) == value
    assert scanner._config.aws_region_name == AWS_REGION
    assert scanner._llm_analyzer is not None


@pytest.mark.asyncio
@patch("mcpscanner.core.analyzers.llm_analyzer.acompletion")
async def test_bedrock_credential_chain_request_keeps_region(
    mock_completion, api_env, monkeypatch
):
    """The factory-built analyzer sends the region and no api_key to LiteLLM."""
    monkeypatch.setattr("mcpscanner.api.api.LLM_MODEL", BEDROCK_MODEL)
    mock_response = MagicMock()
    mock_response.choices = [MagicMock()]
    mock_response.choices[0].message.content = "{}"
    mock_completion.return_value = mock_response

    scanner = create_default_scanner_factory()([AnalyzerEnum.LLM])
    await scanner._llm_analyzer._make_llm_request(
        messages=[{"role": "user", "content": "hi"}], context="credential chain"
    )

    kwargs = mock_completion.call_args.kwargs
    assert kwargs["model"] == BEDROCK_MODEL
    assert kwargs["aws_region_name"] == AWS_REGION
    assert "api_key" not in kwargs
    assert "aws_profile_name" not in kwargs


def test_non_bedrock_model_without_api_key_is_rejected(api_env, monkeypatch):
    monkeypatch.setattr("mcpscanner.api.api.LLM_MODEL", "gpt-4o")

    with pytest.raises(HTTPException) as exc_info:
        create_default_scanner_factory()([AnalyzerEnum.LLM])

    assert exc_info.value.status_code == 400
    assert "MCP_SCANNER_LLM_API_KEY" in exc_info.value.detail
