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

import pytest
from fastapi import HTTPException

from mcpscanner.api.api import create_default_scanner_factory
from mcpscanner.core.models import AnalyzerEnum

BEDROCK_MODEL = "bedrock/anthropic.claude-sonnet-4-5-20250929-v1:0"


@pytest.fixture
def api_env(monkeypatch):
    """No LLM API key and no AWS profile, as with access keys or an IAM role."""
    monkeypatch.setattr("mcpscanner.api.api.API_KEY", "")
    monkeypatch.setattr("mcpscanner.api.api.LLM_API_KEY", "")
    monkeypatch.setattr("mcpscanner.api.api.AWS_REGION", "us-east-1")
    monkeypatch.setattr("mcpscanner.api.api.AWS_PROFILE", "")
    monkeypatch.setattr("mcpscanner.api.api.AWS_SESSION_TOKEN", "")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "example-secret")


@pytest.mark.parametrize(
    "analyzer", [AnalyzerEnum.LLM, AnalyzerEnum.META, AnalyzerEnum.BEHAVIORAL]
)
def test_bedrock_without_api_key_or_profile_builds_scanner(
    api_env, monkeypatch, analyzer
):
    """Bedrock can use the AWS credential chain, as the CLI and SDK allow."""
    monkeypatch.setattr("mcpscanner.api.api.LLM_MODEL", BEDROCK_MODEL)

    scanner = create_default_scanner_factory()([AnalyzerEnum.YARA, analyzer])

    assert scanner._config.llm_model == BEDROCK_MODEL
    assert scanner._llm_analyzer is not None


def test_non_bedrock_model_without_api_key_is_rejected(api_env, monkeypatch):
    monkeypatch.setattr("mcpscanner.api.api.LLM_MODEL", "gpt-4o")

    with pytest.raises(HTTPException) as exc_info:
        create_default_scanner_factory()([AnalyzerEnum.LLM])

    assert exc_info.value.status_code == 400
    assert "MCP_SCANNER_LLM_API_KEY" in exc_info.value.detail
