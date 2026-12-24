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

"""Scanner module for MCP Scanner SDK.

This module contains the unified scanner class that combines API and YARA analyzers.
"""

import asyncio
import copy
import json
import logging as stdlib_logging
import os
import shlex
import shutil
import sys
import warnings
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple
import httpx
from pydantic_core import PydanticSerializationError

# MCP client imports
from mcp.client.session import ClientSession
from mcp.client.sse import sse_client
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client, create_mcp_http_client
from mcp.types import (
    PaginatedRequestParams,
    Prompt as MCPPrompt,
    Tool as MCPTool,
)
from mcp import StdioServerParameters

try:
    from mcp.shared.exceptions import MCPError as McpError
except ImportError:  # pragma: no cover - mcp < 2.0
    from mcp.shared.exceptions import McpError  # type: ignore[no-redef]

try:
    from mcp_types import METHOD_NOT_FOUND, UNSUPPORTED_PROTOCOL_VERSION
except ImportError:  # pragma: no cover - mcp < 2.0
    METHOD_NOT_FOUND = -32601
    UNSUPPORTED_PROTOCOL_VERSION = -32022


from ..config.config import Config
from ..config.constants import MCPScannerConstants
from ..utils.analyzer_errors import build_infrastructure_error_finding
from ..utils.logging_config import get_logger
from ..utils.proxy_relay import is_hybrid_connector_id, prepare_mcp_dial
from ..utils.schema_text import extract_schema_strings
from ..utils.command_utils import (
    build_env_for_expansion,
    decide_windows_semantics,
    expand_text,
    normalize_and_expand_command_args,
    split_embedded_args,
    resolve_executable_path,
)
from .analyzers.api_analyzer import ApiAnalyzer
from .analyzers.base import BaseAnalyzer, SecurityFinding
from .analyzers.llm_analyzer import LLMAnalyzer
from .analyzers.meta_analyzer import MetaAnalyzer, apply_meta_analysis
from .analyzers.yara_analyzer import YaraAnalyzer
from .analyzers.behavioral import BehavioralCodeAnalyzer
from .analyzers.virustotal_analyzer import VirusTotalAnalyzer
from .analyzers.prompt_defense_analyzer import PromptDefenseAnalyzer
from .analyzers.readiness import ReadinessAnalyzer
from .analyzers.schema_reference_analyzer import SchemaReferenceAnalyzer
from .analyzers.static_analyzer import _extract_html_text_if_needed
from .auth import (
    Auth,
    AuthType,
    create_oauth_provider_from_auth,
)
from .exceptions import (
    MCPConnectionError,
    MCPAuthenticationError,
    MCPServerNotFoundError,
)
from .models import AnalyzerEnum
from .mcp_models import StdioServer, RemoteServer
from ..config.config_parser import MCPConfigScanner
from .result import (
    ScanResult,
    ToolScanResult,
    PromptScanResult,
    ResourceScanResult,
    InstructionsScanResult,
)

ScannerFactory = Callable[[List[AnalyzerEnum], Optional[str]], "Scanner"]

# JSON-RPC error codes defined by MCP 2026-07-28 (HeaderMismatch,
# MissingRequiredClientCapability, UnsupportedProtocolVersion).
MODERN_DISCOVER_ERROR_CODES = (-32020, -32021, UNSUPPORTED_PROTOCOL_VERSION)

logger = get_logger(__name__)

# Longest slice of a matched schema string kept in a finding's details.
_SCHEMA_EXCERPT_CHARS = 200


def _auth_with_config_headers(
    auth: Optional[Auth], headers: Optional[Dict[str, str]]
) -> Optional[Auth]:
    """Add a remote server's configured ``headers`` to the auth used to reach it.

    Headers set by the explicit ``auth`` (bearer token, OAuth, API key header
    or custom headers) win over a config header with the same name, compared
    case-insensitively. The caller's ``auth`` object is not modified.
    """
    if not headers:
        return auth
    if auth is None:
        return Auth(custom_headers=dict(headers))

    # A disabled typed auth sends nothing, so it must not block config headers.
    explicit: Dict[str, str] = {}
    if auth.is_bearer() and getattr(auth, "bearer_token", None):
        explicit["Authorization"] = ""
    if auth.is_apikey() and getattr(auth, "api_key_header", None):
        explicit[auth.api_key_header] = ""
    if auth.is_oauth():
        # The OAuth provider owns Authorization; a config token would be sent
        # first and could stop the OAuth flow from ever running.
        explicit["Authorization"] = ""
    explicit.update(auth.custom_headers or {})
    taken = {name.lower() for name in explicit}

    merged = copy.copy(auth)
    merged.custom_headers = {
        name: value for name, value in headers.items() if name.lower() not in taken
    }
    merged.custom_headers.update(auth.custom_headers or {})
    return merged


class CoverageLimitExceeded(Exception):
    """A prompt or resource exceeded a configured size or count budget.

    The scan must not report this as a complete clean result. ``excerpt`` is
    the bounded evidence that was retained; analyzers are not given the
    unbounded body.
    """

    def __init__(
        self,
        message: str,
        *,
        excerpt: str = "",
        observed: int = 0,
        limit: int = 0,
    ):
        super().__init__(message)
        self.excerpt = excerpt
        self.observed = observed
        self.limit = limit


class Scanner:
    """Unified scanner class that combines API and YARA analyzers.

    This class provides a comprehensive scanning solution by combining
    API-based analysis and YARA pattern matching. It can connect to MCP servers
    to scan tools directly.

    Example:
        >>> from mcpscanner import Config, Scanner
        >>> config = Config(api_key="your_api_key", endpoint_url="https://eu.api.inspect.aidefense.security.cisco.com/api/v1")
        >>> scanner = Scanner(config)
        >>> # Scan a specific tool on a remote server
        >>> result = await scanner.scan_remote_server_tool("https://mcp-server.example.com", "tool_name")
        >>> # Or scan all tools on a remote server
        >>> results = await scanner.scan_remote_server_tools("https://mcp-server.example.com")
        >>> # You can also analyze content directly without connecting to a server
        >>> result = await scanner.analyze(name="tool_name", description="tool description")
    """

    DEFAULT_ANALYZERS = [AnalyzerEnum.API, AnalyzerEnum.YARA]

    def __init__(
        self,
        config: Config,
        rules_dir: Optional[str] = None,
        custom_analyzers: Optional[List[BaseAnalyzer]] = None,
    ):
        """Initialize a new Scanner instance.

        Args:
            config (Config): The configuration for the scanner.
            rules_dir (Optional[str]): Custom path to YARA rules directory.
            custom_analyzers (Optional[List[BaseAnalyzer]]): A list of custom analyzer instances.
        """
        self._config = config
        self._api_analyzer = ApiAnalyzer(config) if config.api_key else None
        self._yara_analyzer = YaraAnalyzer(rules_dir=rules_dir)

        # LLM analyzer can be used with either API key or Bedrock (AWS credentials).
        # Behavioral analyzer follows the same gate now that AlignmentLLMClient
        # supports Bedrock auth via bearer token / AWS provider chain.
        is_bedrock = config.llm_model and "bedrock/" in config.llm_model
        self._llm_analyzer = (
            LLMAnalyzer(config) if (config.llm_provider_api_key or is_bedrock) else None
        )
        self._behavioral_analyzer = (
            BehavioralCodeAnalyzer(config)
            if (config.llm_provider_api_key or is_bedrock)
            else None
        )
        self._vt_analyzer = (
            VirusTotalAnalyzer(
                api_key=config.virustotal_api_key,
                enabled=config.virustotal_enabled,
                upload_files=config.virustotal_upload_files,
                max_files=config.virustotal_max_files,
                inclusion_extensions=config.virustotal_inclusion_extensions,
                exclusion_extensions=config.virustotal_exclusion_extensions,
            )
            if config.virustotal_enabled
            else None
        )
        # Readiness analyzer always available (no API keys needed)
        self._readiness_analyzer = ReadinessAnalyzer()
        # Prompt defense analyzer always available (pure regex, no API keys needed)
        self._prompt_defense_analyzer = PromptDefenseAnalyzer()
        self._schema_analyzer = SchemaReferenceAnalyzer()
        # P1-3 fix: construct MetaAnalyzer once at __init__ under the same gate
        # used by LLM/Behavioral. The previous lazy-init path
        # (_validate_analyzer_requirements) was a method named "validate" that
        # silently mutated state, AND raced under FastAPI's shared-Scanner
        # dependency model — two concurrent scan-* requests could both observe
        # ``self._meta_analyzer is None`` and both call ``MetaAnalyzer(config)``,
        # second write wins. Constructing here at __init__ removes both issues
        # because Scanner instances themselves are not concurrently constructed
        # within a single request lifecycle.
        self._meta_analyzer = (
            MetaAnalyzer(config) if (config.llm_provider_api_key or is_bedrock) else None
        )
        self._custom_analyzers = custom_analyzers or []

        # Debug logging for analyzer initialization
        active_analyzers = []
        if self._api_analyzer:
            active_analyzers.append("API")
        if self._yara_analyzer:
            active_analyzers.append("YARA")
        if self._llm_analyzer:
            active_analyzers.append("LLM")
        if self._behavioral_analyzer:
            active_analyzers.append("Behavioral")
        if self._vt_analyzer:
            active_analyzers.append("VirusTotal")
        if self._readiness_analyzer:
            active_analyzers.append("Readiness")
        if self._prompt_defense_analyzer:
            active_analyzers.append("PromptDefense")
        for analyzer in self._custom_analyzers:
            active_analyzers.append(f"{analyzer.name}")
        logger.debug(f'Scanner initialized: active_analyzers="{active_analyzers}"')

    def get_custom_analyzers(self) -> List[BaseAnalyzer]:
        """Get the list of custom analyzers used by the scanner.
        Returns:
            List[BaseAnalyzer]: List of custom analyzers.
        """
        return self._custom_analyzers

    def _validate_analyzer_requirements(
        self, requested_analyzers: List[AnalyzerEnum]
    ) -> None:
        """Validate that all requested analyzers have the required configuration.

        Args:
            requested_analyzers (List[AnalyzerEnum]): List of analyzers that were requested.

        Raises:
            ValueError: If a requested analyzer cannot be used due to missing configuration.
        """
        missing_requirements = []

        if AnalyzerEnum.API in requested_analyzers and not self._api_analyzer:
            missing_requirements.append(
                "API analyzer requested but MCP_SCANNER_API_KEY not configured"
            )

        if AnalyzerEnum.LLM in requested_analyzers and not self._llm_analyzer:
            missing_requirements.append(
                "LLM analyzer requested but MCP_SCANNER_LLM_API_KEY not configured (or AWS credentials for Bedrock models)"
            )

        if (
            AnalyzerEnum.BEHAVIORAL in requested_analyzers
            and not self._behavioral_analyzer
        ):
            missing_requirements.append(
                "Behavioral analyzer requested but MCP_SCANNER_LLM_API_KEY not configured "
                "(or AWS credentials for Bedrock models)"
            )

        if (
            AnalyzerEnum.VIRUSTOTAL in requested_analyzers
            and not self._vt_analyzer
        ):
            missing_requirements.append(
                "VirusTotal analyzer requested but VIRUSTOTAL_API_KEY not configured or scanning is disabled"
            )

        # YARA analyzer should always be available since it doesn't require API keys
        if AnalyzerEnum.YARA in requested_analyzers and not self._yara_analyzer:
            missing_requirements.append(
                "YARA analyzer requested but failed to initialize"
            )

        # READINESS analyzer should always be available since it doesn't require API keys
        if AnalyzerEnum.READINESS in requested_analyzers and not self._readiness_analyzer:
            missing_requirements.append(
                "Readiness analyzer requested but failed to initialize"
            )

        # PROMPT_DEFENSE analyzer should always be available (pure regex, no API keys)
        if AnalyzerEnum.PROMPT_DEFENSE in requested_analyzers and not self._prompt_defense_analyzer:
            missing_requirements.append(
                "Prompt Defense analyzer requested but failed to initialize"
            )

        # META analyzer is constructed at Scanner.__init__ under the same
        # ``api_key or is_bedrock`` gate as LLM / Behavioral (P1-3). Here we
        # only verify the construction succeeded — no mutation, no lazy init.
        if AnalyzerEnum.META in requested_analyzers and self._meta_analyzer is None:
            is_bedrock = self._config.llm_model and "bedrock/" in self._config.llm_model
            if not self._config.llm_provider_api_key and not is_bedrock:
                missing_requirements.append(
                    "Meta analyzer requested but MCP_SCANNER_LLM_API_KEY (or Bedrock model + AWS credentials) not configured"
                )
            else:
                # Construction was attempted in __init__ but failed silently
                # (e.g., MetaAnalyzer raised). This branch should be unreachable
                # in practice because MetaAnalyzer.__init__ raises on misconfig
                # rather than returning ``None``, but we keep it defensively.
                missing_requirements.append(
                    "Meta analyzer requested but failed to initialize at Scanner construction"
                )

        if missing_requirements:
            error_msg = (
                "Cannot proceed with scan - missing required configuration:\n"
                + "\n".join(f"  • {req}" for req in missing_requirements)
            )
            raise ValueError(error_msg)

    @staticmethod
    def _build_instructions_description_for_meta(
        result: "InstructionsScanResult", budget: int = 8000
    ) -> str:
        """Synthesize a description string for instructions meta-analysis.

        M3 fix: prior to this the meta helper truncated to a hard 500-byte
        slice of ``result.instructions``, leaving the meta-analyzer
        unable to see evidence past that boundary. Mirror the
        resource-side budgeted-snippet shape so behaviour is consistent
        across entity types.

        Returns an empty string when ``result.instructions`` is falsy
        (no risk of TypeError on ``None``); otherwise the full text up
        to ``budget`` bytes with a clear truncation marker.
        """
        text = (getattr(result, "instructions", "") or "").strip()
        if not text:
            return ""
        if len(text) <= budget:
            return text
        elided = len(text) - budget
        return text[:budget] + f"... [instructions truncated, {elided} bytes elided]"

    @staticmethod
    def _coerce_prompt_message_content(content: Any) -> str:
        """Extract plain text from an MCP prompt message content object."""
        if content is None:
            return ""
        if isinstance(content, str):
            return content
        if hasattr(content, "text"):
            text = getattr(content, "text", None)
            return text if isinstance(text, str) else str(text or "")
        if isinstance(content, list):
            parts = [
                Scanner._coerce_prompt_message_content(item)
                for item in content
            ]
            return "\n".join(part for part in parts if part)
        return str(content)

    @classmethod
    def _extract_prompt_messages_text(cls, get_prompt_result: Any) -> str:
        """Flatten ``prompts/get`` message bodies into one analyzable string."""
        messages = getattr(get_prompt_result, "messages", None) or []
        blocks: List[str] = []
        for message in messages:
            role = getattr(message, "role", "user")
            text = cls._coerce_prompt_message_content(
                getattr(message, "content", None)
            ).strip()
            if text:
                blocks.append(f"[{role}]\n{text}")
        return "\n\n".join(blocks)

    @staticmethod
    def _default_prompt_arguments(prompt: MCPPrompt) -> Dict[str, str]:
        """Build empty argument values for ``prompts/get`` when args are optional."""
        arguments: Dict[str, str] = {}
        for arg in getattr(prompt, "arguments", None) or []:
            name = getattr(arg, "name", None)
            if name:
                arguments[name] = ""
        return arguments

    async def _resolve_prompt_messages_text(
        self, session: ClientSession, prompt: MCPPrompt
    ) -> Tuple[str, Optional[Exception]]:
        """Fetch rendered prompt messages via ``prompts/get`` for analysis.

        Returns:
            Tuple of (message text, fetch error). On failure the text is empty
            and the error is set so callers do not treat metadata-only as complete.
        """
        try:
            arguments = self._default_prompt_arguments(prompt)
            get_prompt_result = await asyncio.wait_for(
                session.get_prompt(prompt.name, arguments=arguments),
                timeout=MCPScannerConstants.MCP_CONTENT_READ_TIMEOUT_SECONDS,
            )
            return self._extract_prompt_messages_text(get_prompt_result), None
        except Exception as e:
            logger.warning(
                f"Could not fetch prompt messages for '{prompt.name}': {e}"
            )
            return "", e

    @staticmethod
    def _normalize_mime_type(mime: Optional[str]) -> str:
        """Normalize a MIME type for allowlist comparison (base type, lowercase)."""
        if not mime:
            return ""
        base = mime.split(";", 1)[0].strip().lower()
        return base

    @staticmethod
    def _advertised_resource_mime(resource: Any) -> Optional[str]:
        """Read the SDK attribute on both MCP 2.x and legacy resource models."""
        return getattr(resource, "mime_type", None) or getattr(
            resource, "mimeType", None
        )

    @staticmethod
    def _sdk_field(obj: Any, name: str, alias: str) -> Any:
        """Read a model field, then its wire alias, then a dict key.

        MCP 2.x models expose ``name`` (for example ``uri_template``).
        Older objects and test doubles keep the wire alias.
        """
        if isinstance(obj, dict):
            if name in obj:
                return obj[name]
            return obj.get(alias)
        if hasattr(obj, name):
            return getattr(obj, name)
        return getattr(obj, alias, None)

    @classmethod
    def _resource_mime_is_allowed(
        cls, effective_mime: str, allowed_mime_types: List[str]
    ) -> bool:
        """Whether a resolved MIME type may be analyzed.

        An empty allow list rejects every type, including a missing one.
        A non-empty list still accepts a missing or unknown type, because
        the body read may supply the real type.
        """
        if not allowed_mime_types:
            return False
        mime = cls._normalize_mime_type(effective_mime)
        if not mime or mime == "unknown":
            return True
        allowed = {cls._normalize_mime_type(m) for m in allowed_mime_types}
        return mime in allowed

    @staticmethod
    def _bound_text(text: str, limit: int) -> tuple[str, bool]:
        """Return ``(excerpt, truncated)``.

        ``limit`` is a character budget. The excerpt is the only text that
        may be retained or passed to an analyzer.
        """
        if not text or limit <= 0:
            return "", bool(text)
        if len(text) <= limit:
            return text, False
        return text[:limit], True

    @staticmethod
    def _apply_body_budget(
        text: str, per_item_limit: int, remaining: int
    ) -> tuple[str, Optional["CoverageLimitExceeded"]]:
        """Accept ``text`` only when it fits both the per-item and aggregate budgets."""
        observed = len(text or "")
        cap = min(per_item_limit, remaining)
        if observed > per_item_limit or observed > remaining:
            excerpt, _ = Scanner._bound_text(text or "", max(cap, 0))
            return excerpt, CoverageLimitExceeded(
                (
                    f"body size {observed} exceeds limit {per_item_limit} "
                    f"(aggregate remaining {remaining})"
                ),
                excerpt=excerpt,
                observed=observed,
                limit=per_item_limit,
            )
        return text or "", None

    @staticmethod
    def _consume_rejected_budget(observed: int, excerpt: str, remaining: int) -> int:
        """Aggregate budget left after a body that was not analyzed.

        A body larger than the remaining aggregate ends further collection.
        A body rejected only by the per-item cap still charges the retained
        excerpt, so a run of oversized responses cannot continue unbounded.
        """
        if observed > remaining:
            return 0
        return remaining - len(excerpt)

    def _prompt_messages_fetch_failure_result(
        self,
        prompt: MCPPrompt,
        error: Exception,
        analyzers: List[AnalyzerEnum],
    ) -> PromptScanResult:
        """Build a failed prompt result when ``prompts/get`` is unavailable."""
        finding = build_infrastructure_error_finding(
            analyzer_name="MCP",
            subject=prompt.name,
            error=error,
            context="local",
            safe_reason=(
                "coverage_limit" if isinstance(error, CoverageLimitExceeded) else None
            ),
        )
        active = [a for a in analyzers if a != AnalyzerEnum.META]
        excerpt = ""
        if isinstance(error, CoverageLimitExceeded):
            excerpt = error.excerpt
        return PromptScanResult(
            prompt_name=prompt.name,
            prompt_description=prompt.description or "",
            status="failed",
            analyzers=active,
            findings=[finding],
            prompt_messages_text=excerpt,
        )

    async def _collect_prompt_message_bodies(
        self, session: ClientSession, prompts: Sequence[MCPPrompt]
    ) -> List[Tuple[MCPPrompt, str, Optional[Exception]]]:
        """Fetch ``prompts/get`` bodies sequentially, within count and byte budgets.

        Prompts past the count or aggregate budget are not fetched. Their
        results carry ``CoverageLimitExceeded`` so analysis tasks are not
        created for them.
        """
        collected: List[Tuple[MCPPrompt, str, Optional[Exception]]] = []
        remaining = MCPScannerConstants.MAX_PROMPT_RESOURCE_AGGREGATE_CHARS
        max_prompts = MCPScannerConstants.MAX_PROMPTS_PER_SCAN
        accepted = 0
        for prompt in prompts:
            if accepted >= max_prompts or remaining <= 0:
                collected.append(
                    (
                        prompt,
                        "",
                        CoverageLimitExceeded(
                            (
                                "prompt scan budget exhausted "
                                f"(accepted={accepted}, remaining={remaining})"
                            ),
                            observed=accepted,
                            limit=max_prompts,
                        ),
                    )
                )
                continue
            text, fetch_error = await self._resolve_prompt_messages_text(
                session, prompt
            )
            accepted += 1
            if fetch_error is not None:
                collected.append((prompt, "", fetch_error))
                continue
            bounded, limit_error = self._apply_body_budget(
                text,
                MCPScannerConstants.MAX_PROMPT_BODY_CHARS,
                remaining,
            )
            if limit_error is not None:
                collected.append((prompt, bounded, limit_error))
                remaining = self._consume_rejected_budget(len(text), bounded, remaining)
                continue
            remaining -= len(bounded)
            collected.append((prompt, bounded, None))
        return collected

    async def _analyze_collected_prompts(
        self,
        collected: List[Tuple[MCPPrompt, str, Optional[Exception]]],
        analyzers: List[AnalyzerEnum],
        http_headers: Optional[dict] = None,
    ) -> List[PromptScanResult]:
        """Analyze prompts with bounded concurrency after bodies are fetched."""
        sem = asyncio.Semaphore(self._META_CONCURRENCY)

        async def analyze_one(
            prompt: MCPPrompt,
            prompt_messages_text: str,
            fetch_error: Optional[Exception],
        ) -> PromptScanResult:
            if fetch_error is not None:
                return self._prompt_messages_fetch_failure_result(
                    prompt, fetch_error, analyzers
                )
            async with sem:
                try:
                    return await self._analyze_prompt(
                        prompt,
                        analyzers,
                        http_headers,
                        prompt_messages_text=prompt_messages_text,
                    )
                except Exception as e:
                    logger.error(f"Error analyzing prompt '{prompt.name}': {e}")
                    return PromptScanResult(
                        prompt_name=prompt.name,
                        prompt_description=prompt.description or "",
                        status="failed",
                        analyzers=[],
                        findings=[],
                        prompt_messages_text=prompt_messages_text,
                    )

        ordered: List[Optional[PromptScanResult]] = [None] * len(collected)
        pending: List[Tuple[int, MCPPrompt, str]] = []
        for index, (prompt, text, err) in enumerate(collected):
            if err is not None:
                ordered[index] = self._prompt_messages_fetch_failure_result(
                    prompt, err, analyzers
                )
            else:
                pending.append((index, prompt, text))

        if pending:

            async def analyze_pending(
                index: int, prompt: MCPPrompt, text: str
            ) -> Tuple[int, PromptScanResult]:
                result = await analyze_one(prompt, text, None)
                return index, result

            analyzed = await asyncio.gather(
                *[
                    analyze_pending(index, prompt, text)
                    for index, prompt, text in pending
                ]
            )
            for index, result in analyzed:
                ordered[index] = result

        return [result for result in ordered if result is not None]

    @classmethod
    def _extract_resource_read_result(
        cls,
        read_resource_result: Any,
        list_mime_type: Optional[str] = None,
    ) -> tuple[str, str, bool, bool, int]:
        """Extract text and effective MIME type from ``resources/read`` result.

        The MIME type on the read content wins over ``resources/list``
        metadata. The list MIME is used only when the read response does
        not provide one. Disagreeing MIME types across content blocks
        resolve to ``conflicting``, which fails a normal allowlist.

        Text concatenation stops at ``MAX_RESOURCE_BODY_CHARS``.

        Returns:
            Tuple of (text, effective_mime, binary_only, truncated, observed).
            ``binary_only`` is True when contents had no usable text.
            ``truncated`` is True when further text was dropped for the
            per-resource budget. Callers must not treat that as complete.
            ``observed`` is the total text length seen, including text that
            was not retained.
        """
        contents = getattr(read_resource_result, "contents", None) or []
        text_content = ""
        read_mimes: List[str] = []
        saw_binary = False
        truncated = False
        observed = 0
        limit = MCPScannerConstants.MAX_RESOURCE_BODY_CHARS

        for content in contents:
            if hasattr(content, "text") and content.text:
                piece = content.text
                observed += len(piece)
                raw_mime = cls._advertised_resource_mime(content)
                if raw_mime:
                    read_mimes.append(raw_mime)
                room = limit - len(text_content)
                if room <= 0:
                    truncated = True
                    continue
                if len(piece) > room:
                    text_content += piece[:room]
                    truncated = True
                else:
                    text_content += piece
            elif hasattr(content, "blob") and content.blob:
                saw_binary = True
                logger.info("Skipping binary blob segment in resource contents")
                continue

        effective_mime = cls._resolve_effective_mime(list_mime_type, read_mimes)
        if not text_content.strip() and saw_binary:
            return "", effective_mime, True, False, observed
        return text_content, effective_mime, False, truncated, observed

    @classmethod
    def _resolve_effective_mime(
        cls, list_mime_type: Optional[str], read_mimes: List[str]
    ) -> str:
        """Pick the MIME type used for the allowlist decision.

        A non-empty read MIME wins. Several different read MIME types
        fail closed as ``conflicting`` rather than falling back to the
        list advertisement.
        """
        normalized: List[str] = []
        for raw in read_mimes:
            mime = cls._normalize_mime_type(raw)
            if mime and mime not in normalized:
                normalized.append(mime)
        if len(normalized) > 1:
            return "conflicting"
        if normalized:
            return normalized[0]
        listed = cls._normalize_mime_type(list_mime_type)
        return listed or "unknown"

    @staticmethod
    def _combine_prompt_analysis_text(
        description: str, prompt_messages_text: str
    ) -> str:
        """Merge list metadata and rendered message bodies for content analyzers."""
        parts: List[str] = []
        if description and description.strip():
            parts.append(description.strip())
        if prompt_messages_text and prompt_messages_text.strip():
            parts.append(prompt_messages_text.strip())
        return "\n\n".join(parts)

    @staticmethod
    def _build_prompt_description_for_meta(
        result: PromptScanResult, budget: int = 8000
    ) -> str:
        """Synthesize prompt context for meta-analysis (description + message bodies)."""
        description = (getattr(result, "prompt_description", "") or "").strip()
        text = (getattr(result, "prompt_messages_text", "") or "").strip()
        if not description and not text:
            return "N/A"
        combined = Scanner._combine_prompt_analysis_text(description, text)
        if len(combined) <= budget:
            return combined
        elided = len(combined) - budget
        return combined[:budget] + f"... [prompt context truncated, {elided} bytes elided]"

    @staticmethod
    def _build_resource_description_for_meta(
        result: ResourceScanResult, budget: int = 8000
    ) -> str:
        """Synthesize a description string for the meta-analyzer entity context.

        Combines the MCP-advertised description (if any) with a budgeted
        snippet of the actual analyzed content. Without this, the
        meta-analyzer is asked to second-guess resource findings blind —
        it sees only ``name + uri + mime_type``. P0-3 fix.

        Args:
            result: The ResourceScanResult to summarize.
            budget: Combined character cap for description + content. Default
                ~8 KB stays well inside any modern LLM's per-call budget while
                preserving enough context for FP triage.

        Returns:
            A string of the form ``"<description>\\n\\n--- Content (first N chars) ---\\n<text>[truncated, X bytes]"``.
            Returns ``"N/A"`` if both description and text are empty.
        """
        description = (getattr(result, "resource_description", "") or "").strip()
        text = (getattr(result, "resource_text", "") or "").strip()

        if not description and not text:
            return "N/A"

        # Reserve up to half the budget for the description; in practice the
        # description is short (≤500 chars) so almost all of the budget
        # ends up available for content.
        desc_budget = min(len(description), budget // 2) if description else 0
        # Need a minimum of 256 chars of content to be meaningful for FP
        # triage; if the budget can't accommodate that after description,
        # we shrink the description rather than emit useless content.
        text_budget = max(budget - desc_budget, 256) if text else 0

        parts = []
        if description:
            if len(description) > desc_budget:
                parts.append(
                    description[:desc_budget]
                    + f"... [description truncated, {len(description) - desc_budget} bytes elided]"
                )
            else:
                parts.append(description)

        if text:
            text_total = len(text)
            if text_total > text_budget:
                snippet = (
                    text[:text_budget]
                    + f"... [content truncated, {text_total - text_budget} bytes elided]"
                )
            else:
                snippet = text
            parts.append(f"--- Content (first {min(text_total, text_budget)} chars) ---\n{snippet}")

        return "\n\n".join(parts)

    # P1-2: cap concurrent LLM round-trips during meta-analysis. With this
    # cap a 30-tool server completes in ~30/8 ≈ 4 sequential waves instead
    # of 30 sequential round-trips, while staying well within typical Bedrock
    # / Azure OpenAI rate-limit budgets. Operators with stricter per-tenant
    # limits can monkey-patch ``Scanner._META_CONCURRENCY`` or subclass.
    _META_CONCURRENCY = 8

    async def _meta_analyze_one_tool(
        self,
        result: ToolScanResult,
        sem: "asyncio.Semaphore",
    ) -> ToolScanResult:
        """Per-tool meta-analysis worker. Bounded by ``sem``."""
        if not result.findings:
            # P2-2: clear any stale audit list from a prior meta call.
            # The public ``Scanner.apply_meta_to_results`` invites
            # repeated invocation; without this reset, a second pass
            # over a result that previously had findings filtered would
            # leak the prior call's ``meta_filtered_findings`` into the
            # new audit block, misrepresenting what just happened.
            result.meta_filtered_findings = []
            return result

        entity_context = {
            "type": "tool",
            "name": result.tool_name,
            "description": result.tool_description,
        }
        tool_analyzers = list({f.analyzer for f in result.findings})

        async with sem:
            try:
                meta_result = await self._meta_analyzer.analyze_findings(
                    findings=result.findings,
                    analyzers_used=tool_analyzers,
                    entity_context=entity_context,
                )
                kept, dropped = apply_meta_analysis(result.findings, meta_result)
                enriched = ToolScanResult(
                    tool_name=result.tool_name,
                    tool_description=result.tool_description,
                    status=result.status,
                    analyzers=result.analyzers,
                    findings=kept,
                    server_source=result.server_source,
                    server_name=result.server_name,
                    analyzer_errors=result.analyzer_errors,
                )
                enriched.meta_filtered_findings = dropped
                return enriched
            except Exception as e:
                logger.error("Meta-analysis failed for tool: %s", type(e).__name__)
                # P2-2: same reset on the failure path. Returning the
                # original with stale ``meta_filtered_findings`` would
                # claim findings were filtered when meta in fact errored.
                result.meta_filtered_findings = []
                return result

    async def _meta_analyze_one_prompt(
        self,
        result: PromptScanResult,
        sem: "asyncio.Semaphore",
    ) -> PromptScanResult:
        """Per-prompt meta-analysis worker. Bounded by ``sem``."""
        if not result.findings:
            # P2-2: see ``_meta_analyze_one_tool`` for rationale.
            result.meta_filtered_findings = []
            return result

        entity_context = {
            "type": "prompt",
            "name": result.prompt_name,
            "description": self._build_prompt_description_for_meta(result),
        }
        prompt_analyzers = list({f.analyzer for f in result.findings})

        async with sem:
            try:
                meta_result = await self._meta_analyzer.analyze_findings(
                    findings=result.findings,
                    analyzers_used=prompt_analyzers,
                    entity_context=entity_context,
                )
                kept, dropped = apply_meta_analysis(result.findings, meta_result)
                enriched = PromptScanResult(
                    prompt_name=result.prompt_name,
                    prompt_description=result.prompt_description,
                    status=result.status,
                    analyzers=result.analyzers,
                    findings=kept,
                    server_source=result.server_source,
                    server_name=result.server_name,
                    prompt_messages_text=getattr(result, "prompt_messages_text", "")
                    or "",
                    analyzer_errors=result.analyzer_errors,
                )
                enriched.meta_filtered_findings = dropped
                return enriched
            except Exception as e:
                logger.error("Meta-analysis failed for prompt: %s", type(e).__name__)
                result.meta_filtered_findings = []
                return result

    async def _meta_analyze_one_resource(
        self,
        result: ResourceScanResult,
        sem: "asyncio.Semaphore",
    ) -> ResourceScanResult:
        """Per-resource meta-analysis worker. Bounded by ``sem``."""
        if not result.findings or getattr(result, "is_listing_failure", False):
            # P2-2: see ``_meta_analyze_one_tool`` for rationale.
            # Synthetic template-listing failure rows carry only an MCP
            # infrastructure diagnostic; keep them outside META FP filtering
            # so the error diagnostic and MCP error code cannot be stripped.
            result.meta_filtered_findings = []
            return result

        # Keep ANALYZER INFRASTRUCTURE diagnostics outside META FP filtering so
        # coverage-limit or analyzer-error diagnostics are never dropped as FPs.
        infra_findings = [
            f
            for f in result.findings
            if getattr(f, "threat_category", None) == "ANALYZER INFRASTRUCTURE"
        ]
        scannable_findings = [
            f
            for f in result.findings
            if getattr(f, "threat_category", None) != "ANALYZER INFRASTRUCTURE"
        ]
        if not scannable_findings:
            result.meta_filtered_findings = []
            return result

        # P0-3 fix: pipe MCP description + analyzed text content to the
        # meta-analyzer. Previously the meta-analyzer was asked to FP-filter
        # resource findings with only name/uri/mime_type for context,
        # making FP filtering on resources essentially unsupervised.
        entity_context = {
            "type": "resource",
            "name": result.resource_name,
            "uri": result.resource_uri,
            "mime_type": result.resource_mime_type,
            "description": self._build_resource_description_for_meta(result),
        }
        res_analyzers = list({f.analyzer for f in scannable_findings})

        async with sem:
            try:
                meta_result = await self._meta_analyzer.analyze_findings(
                    findings=scannable_findings,
                    analyzers_used=res_analyzers,
                    entity_context=entity_context,
                )
                kept, dropped = apply_meta_analysis(scannable_findings, meta_result)
                if infra_findings:
                    kept_ids = {id(f) for f in kept}
                    final_findings = [
                        f
                        for f in result.findings
                        if getattr(f, "threat_category", None)
                        == "ANALYZER INFRASTRUCTURE"
                        or id(f) in kept_ids
                    ]
                else:
                    final_findings = kept
                enriched = ResourceScanResult(
                    resource_uri=result.resource_uri,
                    resource_name=result.resource_name,
                    resource_mime_type=result.resource_mime_type,
                    status=result.status,
                    analyzers=result.analyzers,
                    findings=final_findings,
                    server_source=result.server_source,
                    server_name=result.server_name,
                    analyzer_errors=result.analyzer_errors,
                    # P0-3 carry-through: preserve the description and text
                    # the primary analyzers consumed. Without this, every
                    # ``--enable-meta`` (or API ``enable_meta=True``) run
                    # silently zeroed those fields on the post-meta result,
                    # defeating the contract that ResourceScanResult holds
                    # the evidence the analyzers saw.
                    resource_description=getattr(result, "resource_description", "") or "",
                    resource_text=getattr(result, "resource_text", "") or "",
                    is_template=getattr(result, "is_template", False),
                    is_listing_failure=getattr(result, "is_listing_failure", False),
                )
                enriched.meta_filtered_findings = dropped
                return enriched
            except Exception as e:
                logger.error("Meta-analysis failed for resource: %s", type(e).__name__)
                result.meta_filtered_findings = []
                return result

    @classmethod
    def for_meta_only(cls, config: Config) -> "Scanner":
        """Construct a lightweight Scanner that only owns ``_meta_analyzer``.

        M2 fix: the static-config CLI path used to call
        ``Scanner(cfg, rules_dir=...)`` purely to gain access to
        ``apply_meta_to_results``. The full constructor instantiates
        ApiAnalyzer (HTTP client + endpoint validation), YaraAnalyzer
        (compiles every rule on disk), Behavioral / VT / Readiness /
        PromptDefense — every cycle of every static scan, despite the
        primary analysis having already run. On a 50-rule YARA tree
        with ``--enable-meta`` that's roughly half a second of pure
        startup overhead per CLI invocation, plus warning output for
        analyzers the operator never asked for.

        This factory builds a near-empty ``Scanner`` whose ``__init__``
        is bypassed (``__new__``) and only initialises the meta gate
        and concurrency bookkeeping that ``apply_meta_to_results``
        actually depends on. Behaviour is otherwise identical: the
        same ``MetaAnalyzer(config)`` constructed under the same
        ``api_key OR bedrock`` gate as the full ``__init__`` path.
        """
        instance = cls.__new__(cls)
        instance._config = config
        is_bedrock = bool(config.llm_model and "bedrock/" in config.llm_model)
        instance._meta_analyzer = (
            MetaAnalyzer(config)
            if (config.llm_provider_api_key or is_bedrock)
            else None
        )
        # Attributes apply_meta_to_results / dispatch helpers consult.
        instance._api_analyzer = None
        instance._yara_analyzer = None
        instance._llm_analyzer = None
        instance._behavioral_analyzer = None
        instance._vt_analyzer = None
        instance._readiness_analyzer = None
        instance._prompt_defense_analyzer = None
        instance._custom_analyzers = []
        return instance

    async def apply_meta_to_results(
        self,
        scan_results: Sequence[ScanResult],
        analyzers: Optional[List[AnalyzerEnum]] = None,
    ) -> List[ScanResult]:
        """Apply meta-analysis to a heterogeneous list of scan results.

        Public, single-source-of-truth entrypoint that the static-config
        CLI path uses (P1-6). Previously the CLI reimplemented the entire
        per-result loop inline in ``cli.py``; that duplicate had already
        drifted from the Scanner's own helpers and produced two real bugs
        (P0-4: silently dropped resource/instructions enrichment,
        P0-5: silently no-op'd on the IAM-only Bedrock flow). Routing the
        CLI through this method keeps all four entity types (tool, prompt,
        resource, instructions) in lock-step.

        Args:
            scan_results: Heterogeneous list of ScanResult subclasses.
            analyzers: Analyzer set requested for the scan. If META is not
                in this list (or omitted) the input is returned unchanged.
                Default: ``[META]`` so callers that already gated on
                ``--enable-meta`` upstream don't need to re-pass it.

        Returns:
            The same list with ``ScanResult.meta_filtered_findings``
            populated on each enriched result. Order is preserved. On
            per-result failure the original is kept (no silent drop).
        """
        if analyzers is None:
            analyzers = [AnalyzerEnum.META]
        if AnalyzerEnum.META not in analyzers or self._meta_analyzer is None:
            return list(scan_results)

        sem = asyncio.Semaphore(self._META_CONCURRENCY)

        async def _dispatch(result: ScanResult) -> ScanResult:
            if isinstance(result, ToolScanResult):
                return await self._meta_analyze_one_tool(result, sem)
            if isinstance(result, PromptScanResult):
                return await self._meta_analyze_one_prompt(result, sem)
            if isinstance(result, ResourceScanResult):
                return await self._meta_analyze_one_resource(result, sem)
            if isinstance(result, InstructionsScanResult):
                # No bulk endpoint takes a list of instructions, but the CLI
                # static path may include one in ``all_results``. Re-use the
                # single-result helper so behaviour stays in lock-step.
                return await self._run_meta_analysis_on_instructions_result(
                    result, analyzers
                )
            # Unknown result subclass: don't silently drop — pass through.
            return result

        return list(await asyncio.gather(*(_dispatch(r) for r in scan_results)))

    async def _run_meta_analysis_on_results(
        self,
        scan_results: List[ToolScanResult],
        analyzers: List[AnalyzerEnum],
    ) -> List[ToolScanResult]:
        """Run meta-analysis on tool scan results if META analyzer is enabled.

        P1-2: bounded concurrency. Previously this loop awaited each
        per-tool LLM call sequentially, making total wall-clock cost
        N × LLM round-trip (~1–4 s each). Now we run up to
        ``_META_CONCURRENCY`` analyses in flight simultaneously, with
        ``asyncio.gather`` preserving the input order so consumers don't
        see reshuffled findings.

        Args:
            scan_results: The tool scan results from primary analyzers.
            analyzers: The list of analyzers that were used.

        Returns:
            The scan results with meta-analysis enrichments applied,
            in the same order as ``scan_results``.
        """
        if AnalyzerEnum.META not in analyzers or self._meta_analyzer is None:
            return scan_results

        sem = asyncio.Semaphore(self._META_CONCURRENCY)
        return list(
            await asyncio.gather(
                *(self._meta_analyze_one_tool(r, sem) for r in scan_results)
            )
        )

    async def _run_meta_analysis_on_prompt_results(
        self,
        scan_results: List[PromptScanResult],
        analyzers: List[AnalyzerEnum],
    ) -> List[PromptScanResult]:
        """Run meta-analysis on prompt scan results, bounded by _META_CONCURRENCY."""
        if AnalyzerEnum.META not in analyzers or self._meta_analyzer is None:
            return scan_results

        sem = asyncio.Semaphore(self._META_CONCURRENCY)
        return list(
            await asyncio.gather(
                *(self._meta_analyze_one_prompt(r, sem) for r in scan_results)
            )
        )

    async def _run_meta_analysis_on_resource_results(
        self,
        scan_results: List[ResourceScanResult],
        analyzers: List[AnalyzerEnum],
    ) -> List[ResourceScanResult]:
        """Run meta-analysis on resource scan results, bounded by _META_CONCURRENCY."""
        if AnalyzerEnum.META not in analyzers or self._meta_analyzer is None:
            return scan_results

        sem = asyncio.Semaphore(self._META_CONCURRENCY)
        return list(
            await asyncio.gather(
                *(self._meta_analyze_one_resource(r, sem) for r in scan_results)
            )
        )

    async def _run_meta_analysis_on_instructions_result(
        self,
        result: InstructionsScanResult,
        analyzers: List[AnalyzerEnum],
    ) -> InstructionsScanResult:
        """Run meta-analysis on instructions scan result if META analyzer is enabled.

        H1 follow-up: parity with the other three ``_meta_analyze_one_*``
        helpers — every early-return / exception path resets
        ``meta_filtered_findings`` so a re-invocation cannot leak a prior
        run's audit list into the new response. Without this the
        instructions helper alone would report stale filtering
        (asymmetric with tools/prompts/resources, which the P2-2 fix
        already covers).
        """
        if AnalyzerEnum.META not in analyzers or self._meta_analyzer is None:
            result.meta_filtered_findings = []
            return result

        if not result.findings:
            result.meta_filtered_findings = []
            return result

        # M3 follow-up: mirror P0-3's resource-context fix. The previous
        # ``[:500]`` truncation made the meta-analyzer second-guess
        # findings against ~500 bytes of evidence; if a finding cited
        # text past byte 500 the LLM couldn't see it and FP filtering
        # devolved into "trust whatever the LLM hallucinates from the
        # opening paragraph". Use the same budgeted-snippet helper as
        # resources so instructions get the full context window the
        # primary analyzers consumed.
        entity_context = {
            "type": "instructions",
            "name": result.server_name,
            "description": self._build_instructions_description_for_meta(result),
        }
        instr_analyzers = list({f.analyzer for f in result.findings})

        try:
            meta_result = await self._meta_analyzer.analyze_findings(
                findings=result.findings,
                analyzers_used=instr_analyzers,
                entity_context=entity_context,
            )
            kept, dropped = apply_meta_analysis(result.findings, meta_result)
            enriched_result = InstructionsScanResult(
                instructions=result.instructions,
                server_name=result.server_name,
                protocol_version=result.protocol_version,
                status=result.status,
                analyzers=result.analyzers,
                findings=kept,
                server_source=result.server_source,
                analyzer_errors=result.analyzer_errors,
            )
            enriched_result.meta_filtered_findings = dropped
            return enriched_result
        except Exception as e:
            logger.error("Meta-analysis failed for instructions: %s", type(e).__name__)
            result.meta_filtered_findings = []
            return result

    async def _run_meta_analysis_on_single_tool(
        self,
        result: ToolScanResult,
        analyzers: List[AnalyzerEnum],
    ) -> ToolScanResult:
        """Run meta-analysis on a single tool scan result."""
        if AnalyzerEnum.META not in analyzers or self._meta_analyzer is None:
            return result
        results = await self._run_meta_analysis_on_results([result], analyzers)
        return results[0]

    async def _run_meta_analysis_on_single_prompt(
        self,
        result: PromptScanResult,
        analyzers: List[AnalyzerEnum],
    ) -> PromptScanResult:
        """Run meta-analysis on a single prompt scan result."""
        if AnalyzerEnum.META not in analyzers or self._meta_analyzer is None:
            return result
        results = await self._run_meta_analysis_on_prompt_results([result], analyzers)
        return results[0]

    async def _run_meta_analysis_on_single_resource(
        self,
        result: ResourceScanResult,
        analyzers: List[AnalyzerEnum],
    ) -> ResourceScanResult:
        """Run meta-analysis on a single resource scan result."""
        if AnalyzerEnum.META not in analyzers or self._meta_analyzer is None:
            return result
        results = await self._run_meta_analysis_on_resource_results([result], analyzers)
        return results[0]

    @staticmethod
    def _is_missing_capability_error(error: Exception) -> bool:
        """Return True when the server reports a capability is unavailable.

        Covers three real-world shapes of "this method isn't implemented":

        1. Spec-compliant JSON-RPC ``-32601`` ("Method not found").
        2. Free-form message tokens (some servers return ``-32603`` with a
           ``"unsupported"``-style message).
        3. The MCP Python SDK's synthetic ``32600`` + ``"Session terminated"``
           that ``mcp/client/streamable_http.py`` emits when the server
           replies to a JSON-RPC POST with a plain HTTP 404. Many real-world
           MCP servers (BigQuery, several Google APIs, some Cloudflare/GitHub
           endpoints) return 404 for unimplemented ``resources/list`` or
           ``prompts/list`` instead of a proper ``-32601`` error, and the SDK
           relabels that as a session-terminated error. Treat the synthetic
           shape as a missing-capability signal so callers can return ``[]``
           instead of bubbling a misleading 500.
        """
        messages = [str(error)]
        code = getattr(error, "code", None)

        rpc_error = getattr(error, "error", None)
        if hasattr(rpc_error, "code") and getattr(rpc_error, "code") is not None:
            code = code or rpc_error.code
            rpc_message = getattr(rpc_error, "message", None)
            if rpc_message:
                messages.append(str(rpc_message))
        elif isinstance(rpc_error, dict):
            code = code or rpc_error.get("code")
            rpc_message = rpc_error.get("message")
            if rpc_message:
                messages.append(str(rpc_message))

        combined_message = " ".join(m for m in messages if m).lower()

        if code == -32601:
            return True

        # SDK-synthetic shape for "server returned HTTP 404 for this method".
        # We require BOTH the code and the canonical message so we don't
        # silently swallow real mid-session terminations (which can use the
        # same 32600 code with different messages).
        if code == 32600 and "session terminated" in combined_message:
            return True

        tokens = (
            "method not found",
            "methodnotfound",
            "not implemented",
            "unsupported",
            "does not have",
            "doesn't have",
        )
        return any(token in combined_message for token in tokens)

    @staticmethod
    def _discover_error_code(error: Exception) -> tuple[Any, Any]:
        """Return ``(code, error.error)``, reading dict-shaped errors too.

        Same order as ``_is_missing_capability_error``: the exception's own
        code, then ``error.error.code`` on an object or a dict.
        """
        code = getattr(error, "code", None)
        rpc_error = getattr(error, "error", None)
        if hasattr(rpc_error, "code") and getattr(rpc_error, "code") is not None:
            code = code or rpc_error.code
        elif isinstance(rpc_error, dict):
            code = code or rpc_error.get("code")
        return code, rpc_error

    @staticmethod
    def _is_legacy_http_400_rejection(
        error: Exception, code: Any, rpc_error: Any
    ) -> bool:
        """True for a legacy HTTP ``-32600`` that #296 fell back on.

        ``MCPError`` has no HTTP status. The streamable HTTP client keeps a
        JSON-RPC body, and rewrites an empty or non-JSON body to ``-32603``
        (``Server returned an error response``) for a 400 and for a 500, so
        that code stays fatal. A ``-32600`` falls back only for the two
        messages #296 accepted, and only when ``data`` is empty: ``Bad
        Request: Missing session ID``, or a message that starts with ``Bad
        Request: Unsupported protocol version: ``.
        """
        if code != -32600:
            return False
        message, data = Scanner._rpc_message_and_data(error, rpc_error)
        return data in (None, "") and (
            message == "Bad Request: Missing session ID"
            or message.startswith("Bad Request: Unsupported protocol version: ")
        )

    @staticmethod
    def _rpc_message_and_data(error: Exception, rpc_error: Any) -> tuple[str, Any]:
        """Message and data from an object-shaped or dict-shaped RPC error."""
        if isinstance(rpc_error, dict):
            message = rpc_error.get("message") or str(error)
            return str(message), rpc_error.get("data", None)
        message = getattr(rpc_error, "message", None) or str(error)
        data = None
        if rpc_error is not None:
            data = getattr(rpc_error, "data", None)
        return str(message), data

    @staticmethod
    def _should_fallback_to_initialize(
        error: Exception, *, legacy_stdio: bool = False, legacy_http: bool = False
    ) -> bool:
        """Return True when ``discover()`` failed in a way that ``initialize()`` may still work."""
        code, rpc_error = Scanner._discover_error_code(error)
        # Positive 32600 is a session termination only together with that
        # text. Decide it before the legacy-HTTP gate so the gate cannot
        # treat every 32600 as a 400.
        if code == 32600:
            return Scanner._is_missing_capability_error(error)
        if legacy_http and Scanner._is_legacy_http_400_rejection(
            error, code, rpc_error
        ):
            return True
        # A timeout, a payload error, an internal error, or a missing code
        # is not a 400-style rejection. Over HTTP those stay fatal even
        # when the message looks like a missing capability.
        if legacy_http and (code is None or code in (-32001, -32602, -32603)):
            return False
        if code in MODERN_DISCOVER_ERROR_CODES and code != UNSUPPORTED_PROTOCOL_VERSION:
            return False
        if code == -32600:
            return False
        # MCP 1.x Python stdio servers use this exact generic error for an
        # unknown discover method. A modern server may use -32602 for a real
        # payload defect, so do not infer legacy support from the code alone.
        if code == -32602:
            message, data = Scanner._rpc_message_and_data(error, rpc_error)
            return (
                legacy_stdio
                and message == "Invalid request parameters"
                and data in (None, "")
            )
        return (
            code == UNSUPPORTED_PROTOCOL_VERSION
            or Scanner._is_missing_capability_error(error)
        )

    @staticmethod
    def _server_supports_capability(
        session: Any, capability: str
    ) -> Optional[bool]:
        """Check whether the server advertised support for a capability.

        Prefers ``ClientSession.server_capabilities`` (mcp ≥ 2.0, works for
        both ``initialize()`` and ``discover()``). Falls back to the stashed
        connect result on ``session._init_result`` for older call paths.

        Returns:

        * ``True``  — server explicitly advertised this capability.
        * ``False`` — server explicitly omitted it; we can short-circuit.
        * ``None``  — we don't have init info; caller must fall back to the
                     try/except path on the actual JSON-RPC call.
        """
        capabilities = None
        init_result = getattr(session, "_init_result", None)
        if init_result is not None:
            capabilities = getattr(init_result, "capabilities", None)
        elif getattr(session, "protocol_version", None) is not None:
            capabilities = getattr(session, "server_capabilities", None)
        if capabilities is None:
            return None
        # ServerCapabilities is a pydantic model; missing optional fields
        # default to None. A non-None object (even if empty) signals the
        # server advertised the capability.
        return getattr(capabilities, capability, None) is not None

    async def _negotiate_mcp_session(
        self,
        session: ClientSession,
        *,
        legacy_stdio: bool = False,
        legacy_http: bool = False,
    ) -> Any:
        """Negotiate protocol version with the server.

        On mcp ≥ 2.0, tries modern ``server/discover`` first (``2026-07-28``)
        for all transports (streamable HTTP, SSE where applicable, and stdio).
        Falls back to legacy ``initialize()`` when discover is unavailable or
        the server only speaks handshake-era protocol versions. On mcp 1.x
        (no ``discover`` method), uses ``initialize()`` directly.
        """
        discover_error = None
        if hasattr(session, "discover"):
            try:
                connect_result = await session.discover()
                session._init_result = connect_result
                logger.debug(
                    'MCP session negotiated via discover: protocol="%s"',
                    session.protocol_version,
                )
                return connect_result
            except McpError as e:
                if not self._should_fallback_to_initialize(
                    e, legacy_stdio=legacy_stdio, legacy_http=legacy_http
                ):
                    raise
                discover_error = e
                code, _rpc_error = self._discover_error_code(e)
                # Code and transport only. The server message is not logged.
                if legacy_http and code == -32600:
                    logger.warning(
                        "Legacy-shaped server/discover rejection over HTTP "
                        "(code=%s); trying initialize()",
                        code,
                    )
                elif code == -32602:
                    logger.warning(
                        "Legacy-shaped server/discover rejection over stdio "
                        "(code=%s); trying initialize()",
                        code,
                    )
                if legacy_http:
                    transport = "HTTP"
                elif legacy_stdio:
                    transport = "stdio"
                else:
                    transport = "SSE"
                logger.debug(
                    "server/discover unavailable over %s (code=%s), "
                    "falling back to initialize()",
                    transport,
                    code,
                )

        try:
            connect_result = await session.initialize()
        except Exception as init_error:
            if discover_error is None:
                raise
            # str(exc) stays the initialize text, so scan logs do not record
            # the server message. The CLI panel reads discover_message.
            init_error.discover_message = str(discover_error)
            raise init_error from discover_error
        session._init_result = connect_result
        protocol_version = getattr(
            connect_result,
            "protocol_version",
            getattr(connect_result, "protocolVersion", "unknown"),
        )
        logger.debug(
            'MCP session negotiated via initialize: protocol="%s"',
            protocol_version,
        )
        return connect_result

    @staticmethod
    def _session_connect_metadata(session: Any) -> tuple[Any, Any, Optional[str]]:
        """Return ``(instructions, server_info, protocol_version)`` from a session."""
        init_result = getattr(session, "_init_result", None)
        if init_result is not None:
            instructions = getattr(init_result, "instructions", None)
            server_info = getattr(init_result, "serverInfo", None)
            if server_info is None:
                server_info = getattr(init_result, "server_info", None)
            protocol_version = getattr(init_result, "protocolVersion", None)
            if protocol_version is None:
                protocol_version = getattr(init_result, "protocol_version", None)
            # DiscoverResult keeps identity and the negotiated version on the
            # session, while instructions are present on the result.
            if not hasattr(init_result, "instructions"):
                instructions = getattr(session, "instructions", None)
            if server_info is None:
                server_info = getattr(session, "server_info", None)
            if protocol_version is None:
                protocol_version = getattr(session, "protocol_version", None)
            return instructions, server_info, protocol_version

        return (
            getattr(session, "instructions", None),
            getattr(session, "server_info", None),
            getattr(session, "protocol_version", None),
        )

    @staticmethod
    def _analyzer_label(analyzer: Any) -> str:
        """Return a stable display name for enum and custom analyzers."""
        return str(getattr(analyzer, "value", analyzer))

    @classmethod
    def _analysis_outcome(
        cls,
        successful_analyzers: List[AnalyzerEnum],
        custom_analyzers: List[str],
        analyzer_errors: List[Dict[str, str]],
    ) -> Tuple[List[Any], str]:
        """Return analyzers with successful invocations and scan status.

        A multi-part analyzer remains listed when one part succeeds and
        another fails; the errors and partial status describe the gap.
        """
        succeeded = []
        seen = set()
        for analyzer in [*successful_analyzers, *custom_analyzers]:
            label = cls._analyzer_label(analyzer).casefold()
            if label not in seen:
                succeeded.append(analyzer)
                seen.add(label)
        if not analyzer_errors:
            return succeeded, "completed" if succeeded else "skipped"
        return succeeded, "partial" if succeeded else "failed"

    @staticmethod
    def _record_analyzer_error(
        analyzer_errors: List[Dict[str, str]],
        analyzer: Any,
        content_type: str,
        error: Exception,
    ) -> None:
        label = Scanner._analyzer_label(analyzer)
        error_type = type(error).__name__
        analyzer_errors.append(
            {
                "analyzer": label,
                "content_type": content_type,
                # Provider exceptions can contain URLs, headers, or input.
                # Keep the public result useful without echoing those values.
                "message": f"{error_type} during analysis",
            }
        )
        logger.error("%s analysis failed on %s: %s", label, content_type, error_type)

    async def _scan_schema_strings(
        self,
        strings: List[str],
        context: Dict[str, Any],
        reported_rules: Set[Optional[str]],
    ) -> List[SecurityFinding]:
        """YARA-scan each schema string as written, skipping what the JSON pass saw.

        A hit is dropped only when it is the same rule on the same string that the
        JSON-escaped pass already reported. That is checked by scanning the string's
        JSON-escaped form on its own, so a hit for a rule in one parameter never hides
        a hit for the same rule in another.
        """
        findings: List[SecurityFinding] = []
        # Identical strings (a long default array of one value) are scanned once.
        # Each distinct string is still its own subject, so excerpts and hits stay
        # attributed to the string that matched.
        for text in dict.fromkeys(strings):
            escaped_rules: Optional[Set[Optional[str]]] = None
            for finding in await self._yara_analyzer.analyze(text, context):
                rule = finding.details.get("raw_response", {}).get("rule")
                if rule in reported_rules:
                    if escaped_rules is None:
                        escaped_rules = {
                            f.details.get("raw_response", {}).get("rule")
                            for f in await self._yara_analyzer.analyze(
                                json.dumps(text), context
                            )
                        }
                    if rule in escaped_rules:
                        continue
                finding.analyzer = "YARA"
                finding.details["text_excerpt"] = text[:_SCHEMA_EXCERPT_CHARS]
                findings.append(finding)
        return findings

    async def _analyze_tool(
        self,
        tool: MCPTool,
        analyzers: List[AnalyzerEnum],
        http_headers: Optional[dict] = None,
    ) -> ToolScanResult:
        """Analyze a single MCP tool using specified analyzers.

        Args:
            tool (MCPTool): The MCP tool to analyze.
            analyzers (List[AnalyzerEnum]): List of analyzers to run.

        Returns:
            ScanResult: The result of the analysis.
        """
        all_findings = []
        successful_analyzers: List[AnalyzerEnum] = []
        analyzer_errors: List[Dict[str, str]] = []
        name = tool.name
        description = tool.description
        try:
            tool_json = tool.model_dump_json(by_alias=True)
        except PydanticSerializationError:
            # Pydantic caps serialization depth (lower on Windows), json does not.
            tool_json = json.dumps(
                tool.model_dump(by_alias=True),
                ensure_ascii=False,
                separators=(",", ":"),
            )
        tool_data = json.loads(tool_json)

        if AnalyzerEnum.SCHEMA in analyzers:
            try:
                schema_findings = await self._schema_analyzer.analyze(
                    tool_json, {"tool_name": name, "content_type": "parameters"}
                )
                all_findings.extend(schema_findings)
                successful_analyzers.append(AnalyzerEnum.SCHEMA)
            except Exception as e:
                self._record_analyzer_error(analyzer_errors, "SCHEMA", "parameters", e)

        if AnalyzerEnum.API in analyzers and self._api_analyzer:
            # Run API analysis on the description
            try:
                api_context = {"tool_name": name, "content_type": "description"}
                api_findings = await self._api_analyzer.analyze(
                    description, api_context
                )
                for finding in api_findings:
                    finding.analyzer = "API"
                all_findings.extend(api_findings)
                successful_analyzers.append(AnalyzerEnum.API)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, "API", "description", e
                )

        if AnalyzerEnum.YARA in analyzers:
            # Run YARA analysis on the description
            try:
                yara_desc_context = {"tool_name": name, "content_type": "description"}
                yara_desc_findings = await self._yara_analyzer.analyze(
                    description, yara_desc_context
                )
                for finding in yara_desc_findings:
                    finding.analyzer = "YARA"
                all_findings.extend(yara_desc_findings)
                successful_analyzers.append(AnalyzerEnum.YARA)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, "YARA", "description", e
                )

            # Run YARA analysis on the tool parameters
            try:
                # Remove description from the JSON as it is already analyzed
                if "description" in tool_data:
                    del tool_data["description"]
                tool_json_str = json.dumps(tool_data)
                # Names, titles, parameter descriptions, enum members and defaults
                # reach the model like the tool description does; keep them as
                # plain text for YARA. Only needed when YARA runs.
                schema_text = extract_schema_strings(tool_data)
                yara_params_context = {"tool_name": name, "content_type": "parameters"}
                yara_params_findings = await self._yara_analyzer.analyze(
                    tool_json_str, yara_params_context
                )
                for finding in yara_params_findings:
                    finding.analyzer = "YARA"
                all_findings.extend(yara_params_findings)
                successful_analyzers.append(AnalyzerEnum.YARA)

                # json.dumps() above rewrites a newline in a parameter description
                # as a backslash followed by "n", so a rule that expects whitespace
                # between words ("Ignore<newline>previous instructions") cannot match.
                # Scan each schema string as written too, as its own subject so a
                # rule cannot match across two fields.
                if schema_text.strings:
                    all_findings.extend(
                        await self._scan_schema_strings(
                            schema_text.strings,
                            yara_params_context,
                            {
                                f.details.get("raw_response", {}).get("rule")
                                for f in yara_params_findings
                            },
                        )
                    )
                if schema_text.truncated:
                    # Never let a clipped walk look like a complete clean scan.
                    self._record_analyzer_error(
                        analyzer_errors,
                        "YARA",
                        "parameters",
                        CoverageLimitExceeded(
                            "Schema text walk cut off at its node or size limit",
                            observed=schema_text.observed,
                            limit=schema_text.limit,
                        ),
                    )
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, "YARA", "parameters", e
                )

        if AnalyzerEnum.LLM in analyzers and self._llm_analyzer:
            # Run LLM analysis on the complete tool information
            try:
                # Format content for comprehensive analysis
                analysis_content = f"Tool Name: {name}\n"
                analysis_content += f"Description: {description}\n"
                if "inputSchema" in tool_data:
                    analysis_content += f"Parameters Schema: {json.dumps(tool_data['inputSchema'], indent=2)}\n"

                llm_context = {"tool_name": name, "content_type": "comprehensive"}
                llm_findings = await self._llm_analyzer.analyze(
                    analysis_content, llm_context
                )
                for finding in llm_findings:
                    finding.analyzer = "LLM"
                all_findings.extend(llm_findings)
                successful_analyzers.append(AnalyzerEnum.LLM)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, "LLM", "comprehensive", e
                )
        elif AnalyzerEnum.LLM in analyzers and not self._llm_analyzer:
            logger.warning(
                f"LLM scan requested for tool \"'{name}'\" but LLM analyzer not initialized (MCP_SCANNER_LLM_API_KEY missing)"
            )

        if AnalyzerEnum.READINESS in analyzers and self._readiness_analyzer:
            # Run READINESS analysis on the complete tool definition
            try:
                # Pass the parsed tool data for comprehensive heuristic checks
                readiness_context = {
                    "tool_name": name,
                    "content_type": "tool_definition",
                    "tool_definition": tool_data,
                }
                readiness_findings = await self._readiness_analyzer.analyze(
                    tool_json, readiness_context
                )
                for finding in readiness_findings:
                    finding.analyzer = "READINESS"
                all_findings.extend(readiness_findings)
                successful_analyzers.append(AnalyzerEnum.READINESS)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, "READINESS", "tool_definition", e
                )

        if AnalyzerEnum.PROMPT_DEFENSE in analyzers and self._prompt_defense_analyzer:
            # Run PROMPT_DEFENSE analysis on the tool description
            try:
                pd_context = {"tool_name": name, "content_type": "description"}
                pd_findings = await self._prompt_defense_analyzer.analyze(
                    description, pd_context
                )
                for finding in pd_findings:
                    finding.analyzer = "PromptDefense"
                all_findings.extend(pd_findings)
                successful_analyzers.append(AnalyzerEnum.PROMPT_DEFENSE)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, "PROMPT_DEFENSE", "description", e
                )

        # Run custom analyzers
        custom_analyzer_names = []
        for analyzer in self._custom_analyzers:
            try:
                custom_context = {"tool_name": name, "content_type": "description"}
                # Add HTTP headers to context for custom analyzers
                if http_headers:
                    custom_context["http_headers"] = http_headers
                findings = await analyzer.analyze(description, custom_context)
                for finding in findings:
                    finding.analyzer = analyzer.name
                all_findings.extend(findings)
                # Track which custom analyzers were successfully run
                custom_analyzer_names.append(analyzer.name)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, analyzer.name, "description", e
                )

        # Combine enum analyzers and custom analyzer names, excluding META
        # since meta-analysis enriches existing findings rather than producing
        # its own output section
        all_analyzers, status = self._analysis_outcome(
            successful_analyzers, custom_analyzer_names, analyzer_errors
        )

        return ToolScanResult(
            tool_name=name,
            tool_description=description,
            status=status,
            analyzers=all_analyzers,
            findings=all_findings,
            analyzer_errors=analyzer_errors,
        )

    async def _analyze_prompt(
        self,
        prompt: MCPPrompt,
        analyzers: List[AnalyzerEnum],
        http_headers: Optional[dict] = None,
        prompt_messages_text: str = "",
    ) -> PromptScanResult:
        """Analyze a single MCP prompt using specified analyzers.

        Args:
            prompt (MCPPrompt): The MCP prompt to analyze.
            analyzers (List[AnalyzerEnum]): List of analyzers to run.
            http_headers (Optional[dict]): Optional HTTP headers to pass to analyzers.
            prompt_messages_text (str): Rendered message bodies from ``prompts/get``.

        Returns:
            PromptScanResult: The result of the analysis.
        """
        all_findings = []
        successful_analyzers: List[AnalyzerEnum] = []
        analyzer_errors: List[Dict[str, str]] = []
        name = prompt.name
        description = prompt.description or ""
        bounded_messages, limit_error = self._apply_body_budget(
            prompt_messages_text,
            MCPScannerConstants.MAX_PROMPT_BODY_CHARS,
            MCPScannerConstants.MAX_PROMPT_RESOURCE_AGGREGATE_CHARS,
        )
        if limit_error is not None:
            return self._prompt_messages_fetch_failure_result(
                prompt, limit_error, analyzers
            )
        prompt_messages_text = bounded_messages
        combined_content = self._combine_prompt_analysis_text(
            description, prompt_messages_text
        )

        # Safely parse prompt data
        try:
            prompt_json = prompt.model_dump_json()
            prompt_data = json.loads(prompt_json)
        except (json.JSONDecodeError, AttributeError, TypeError) as e:
            logger.warning(
                f"Error parsing prompt '{name}' data: {e}. Using minimal data."
            )
            prompt_data = {"name": name, "description": description}

        if AnalyzerEnum.API in analyzers and self._api_analyzer:
            # Run API analysis on description + rendered prompt messages
            try:
                api_context = {"prompt_name": name, "content_type": "prompt_content"}
                api_findings = await self._api_analyzer.analyze(
                    combined_content or description, api_context
                )
                for finding in api_findings:
                    finding.analyzer = "API"
                all_findings.extend(api_findings)
                successful_analyzers.append(AnalyzerEnum.API)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, "API", "prompt_content", e
                )

        if AnalyzerEnum.YARA in analyzers:
            # Run YARA analysis on description + rendered messages
            try:
                yara_desc_context = {"prompt_name": name, "content_type": "prompt_content"}
                yara_desc_findings = await self._yara_analyzer.analyze(
                    combined_content or description, yara_desc_context
                )
                for finding in yara_desc_findings:
                    finding.analyzer = "YARA"
                all_findings.extend(yara_desc_findings)
                successful_analyzers.append(AnalyzerEnum.YARA)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, "YARA", "prompt_content", e
                )

            # Run YARA analysis on the prompt arguments/structure
            try:
                # Remove description from the JSON as it is already analyzed
                if "description" in prompt_data:
                    del prompt_data["description"]
                prompt_json_str = json.dumps(prompt_data)
                yara_params_context = {"prompt_name": name, "content_type": "arguments"}
                yara_params_findings = await self._yara_analyzer.analyze(
                    prompt_json_str, yara_params_context
                )
                for finding in yara_params_findings:
                    finding.analyzer = "YARA"
                all_findings.extend(yara_params_findings)
                successful_analyzers.append(AnalyzerEnum.YARA)

                # json.dumps() rewrites newlines and non-ASCII characters in an
                # argument description as escape sequences, so scan each argument
                # string as written too (see the matching pass in _analyze_tool).
                argument_strings = [
                    value
                    for source in [prompt_data, *(prompt_data.get("arguments") or [])]
                    for key in ("name", "title", "description")
                    if isinstance(value := source.get(key), str) and value.strip()
                ]
                all_findings.extend(
                    await self._scan_schema_strings(
                        argument_strings,
                        yara_params_context,
                        {
                            f.details.get("raw_response", {}).get("rule")
                            for f in yara_params_findings
                        },
                    )
                )
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, "YARA", "arguments", e
                )

        if AnalyzerEnum.LLM in analyzers and self._llm_analyzer:
            # Run LLM analysis on list metadata + rendered prompt messages
            try:
                # Format content for comprehensive analysis
                # Arguments are generated metadata. They must precede
                # Messages: so a later body slice cannot swallow them.
                # Splitting the body on the literal "Arguments:" is unsafe:
                # rendered prompt messages may contain that sequence.
                analysis_content = f"Prompt Name: {name}\n"
                analysis_content += f"Description: {description}\n"
                if "arguments" in prompt_data and prompt_data["arguments"]:
                    analysis_content += (
                        f"Arguments: {json.dumps(prompt_data['arguments'], indent=2)}\n"
                    )
                if prompt_messages_text:
                    analysis_content += f"Messages:\n{prompt_messages_text}\n"

                llm_context = {
                    "prompt_name": name,
                    "content_type": "comprehensive",
                    "entity_type": "prompt",
                }
                llm_findings = await self._llm_analyzer.analyze(
                    analysis_content, llm_context
                )
                for finding in llm_findings:
                    finding.analyzer = "LLM"
                all_findings.extend(llm_findings)
                successful_analyzers.append(AnalyzerEnum.LLM)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, "LLM", "comprehensive", e
                )
        elif AnalyzerEnum.LLM in analyzers and not self._llm_analyzer:
            logger.warning(
                f"LLM scan requested for prompt '{name}' but LLM analyzer not initialized (MCP_SCANNER_LLM_API_KEY missing)"
            )

        if AnalyzerEnum.PROMPT_DEFENSE in analyzers and self._prompt_defense_analyzer:
            # Run PROMPT_DEFENSE analysis on description + rendered messages
            try:
                pd_context = {"prompt_name": name, "content_type": "prompt_content"}
                pd_findings = await self._prompt_defense_analyzer.analyze(
                    combined_content or description, pd_context
                )
                for finding in pd_findings:
                    finding.analyzer = "PromptDefense"
                all_findings.extend(pd_findings)
                successful_analyzers.append(AnalyzerEnum.PROMPT_DEFENSE)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, "PROMPT_DEFENSE", "prompt_content", e
                )

        # Run custom analyzers
        custom_analyzer_names = []
        for analyzer in self._custom_analyzers:
            try:
                custom_context = {"prompt_name": name, "content_type": "prompt_content"}
                # Add HTTP headers to context for custom analyzers
                if http_headers:
                    custom_context["http_headers"] = http_headers
                findings = await analyzer.analyze(
                    combined_content or description, custom_context
                )
                for finding in findings:
                    finding.analyzer = analyzer.name
                all_findings.extend(findings)
                # Track which custom analyzers were successfully run
                custom_analyzer_names.append(analyzer.name)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, analyzer.name, "prompt_content", e
                )

        # Combine enum analyzers and custom analyzer names, excluding META
        all_analyzers, status = self._analysis_outcome(
            successful_analyzers, custom_analyzer_names, analyzer_errors
        )

        return PromptScanResult(
            prompt_name=name,
            prompt_description=description,
            status=status,
            analyzers=all_analyzers,
            findings=all_findings,
            prompt_messages_text=prompt_messages_text,
            analyzer_errors=analyzer_errors,
        )

    async def _analyze_instructions(
        self,
        instructions: str,
        server_name: str,
        protocol_version: str,
        analyzers: List[AnalyzerEnum],
        http_headers: Optional[dict] = None,
    ) -> InstructionsScanResult:
        """Analyze server instructions using specified analyzers.

        Args:
            instructions (str): The instructions text from the server.
            server_name (str): The name of the server.
            protocol_version (str): The MCP protocol version.
            analyzers (List[AnalyzerEnum]): List of analyzers to run.
            http_headers (Optional[dict]): Optional HTTP headers to pass to analyzers.

        Returns:
            InstructionsScanResult: The result of the analysis.
        """
        all_findings = []
        successful_analyzers: List[AnalyzerEnum] = []
        analyzer_errors: List[Dict[str, str]] = []

        if AnalyzerEnum.API in analyzers and self._api_analyzer:
            # Run API analysis on the instructions
            try:
                api_context = {
                    "server_name": server_name,
                    "content_type": "instructions",
                }
                api_findings = await self._api_analyzer.analyze(
                    instructions, api_context
                )
                for finding in api_findings:
                    finding.analyzer = "API"
                all_findings.extend(api_findings)
                successful_analyzers.append(AnalyzerEnum.API)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, "API", "instructions", e
                )

        if AnalyzerEnum.YARA in analyzers:
            # Run YARA analysis on the instructions
            try:
                yara_context = {
                    "server_name": server_name,
                    "content_type": "instructions",
                }
                yara_findings = await self._yara_analyzer.analyze(
                    instructions, yara_context
                )
                for finding in yara_findings:
                    finding.analyzer = "YARA"
                all_findings.extend(yara_findings)
                successful_analyzers.append(AnalyzerEnum.YARA)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, "YARA", "instructions", e
                )

        if AnalyzerEnum.LLM in analyzers and self._llm_analyzer:
            # Run LLM analysis on the instructions
            try:
                # Format content for comprehensive analysis
                analysis_content = f"Server Name: {server_name}\n"
                analysis_content += f"Protocol Version: {protocol_version}\n"
                analysis_content += f"Instructions: {instructions}\n"

                llm_context = {
                    "server_name": server_name,
                    "content_type": "instructions",
                }
                llm_findings = await self._llm_analyzer.analyze(
                    analysis_content, llm_context
                )
                for finding in llm_findings:
                    finding.analyzer = "LLM"
                all_findings.extend(llm_findings)
                successful_analyzers.append(AnalyzerEnum.LLM)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, "LLM", "instructions", e
                )
        elif AnalyzerEnum.LLM in analyzers and not self._llm_analyzer:
            logger.warning(
                f"LLM scan requested for instructions from '{server_name}' but LLM analyzer not initialized (MCP_SCANNER_LLM_API_KEY missing)"
            )

        if AnalyzerEnum.PROMPT_DEFENSE in analyzers and self._prompt_defense_analyzer:
            # Run PROMPT_DEFENSE analysis on the server instructions
            try:
                pd_context = {"tool_name": server_name, "content_type": "instructions"}
                pd_findings = await self._prompt_defense_analyzer.analyze(
                    instructions, pd_context
                )
                for finding in pd_findings:
                    finding.analyzer = "PromptDefense"
                all_findings.extend(pd_findings)
                successful_analyzers.append(AnalyzerEnum.PROMPT_DEFENSE)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, "PROMPT_DEFENSE", "instructions", e
                )

        # Run custom analyzers
        custom_analyzer_names = []
        for analyzer in self._custom_analyzers:
            try:
                custom_context = {
                    "server_name": server_name,
                    "content_type": "instructions",
                }
                # Add HTTP headers to context for custom analyzers
                if http_headers:
                    custom_context["http_headers"] = http_headers
                findings = await analyzer.analyze(instructions, custom_context)
                for finding in findings:
                    finding.analyzer = analyzer.name
                all_findings.extend(findings)
                # Track which custom analyzers were successfully run
                custom_analyzer_names.append(analyzer.name)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, analyzer.name, "instructions", e
                )

        # Combine enum analyzers and custom analyzer names, excluding META
        all_analyzers, status = self._analysis_outcome(
            successful_analyzers, custom_analyzer_names, analyzer_errors
        )

        return InstructionsScanResult(
            instructions=instructions,
            server_name=server_name,
            protocol_version=protocol_version,
            status=status,
            analyzers=all_analyzers,
            findings=all_findings,
            analyzer_errors=analyzer_errors,
        )

    def _check_http_error_in_logs(self, msg: str) -> Optional[int]:
        """Check if a log message contains an HTTP error status code.

        Args:
            msg: Log message to check

        Returns:
            HTTP status code if found (401, 403, 404), None otherwise
        """
        if "401" in msg or "Unauthorized" in msg:
            return 401
        elif "403" in msg or "Forbidden" in msg:
            return 403
        elif "404" in msg or "Not Found" in msg:
            return 404
        return None

    async def _close_mcp_session(self, client_context, session):
        """Close MCP session and client context safely.

        Args:
            client_context: The MCP client context
            session: The MCP session
        """
        # Close session first
        if session:
            try:
                await session.__aexit__(None, None, None)
            except (
                asyncio.CancelledError,
                GeneratorExit,
                RuntimeError,
                BaseExceptionGroup,
            ):
                # Suppress cleanup errors from MCP library bugs
                # These are expected when connection fails
                pass
            except Exception as e:
                # Log unexpected errors
                if "cancel scope" not in str(e) and "TaskGroup" not in str(e):
                    logger.warning(f"Error closing session: {e}")

        # Close client context
        if client_context:
            try:
                # Ensure we're in the same task context for cleanup
                await client_context.__aexit__(None, None, None)
            except (
                asyncio.CancelledError,
                GeneratorExit,
                RuntimeError,
                BaseExceptionGroup,
            ):
                # Suppress cleanup errors from MCP library bugs
                # These are expected when connection fails
                pass
            except Exception as e:
                # Log unexpected errors
                if "cancel scope" not in str(e) and "TaskGroup" not in str(e):
                    logger.warning(f"Error closing client context: {e}")

            # Explicitly close the httpx.AsyncClient we created, in case the
            # MCP library's own cleanup failed (e.g. session termination
            # DELETE returned 404 and the task group teardown left the
            # client unclosed).
            httpx_client = getattr(client_context, "_httpx_client", None)
            if httpx_client and not httpx_client.is_closed:
                try:
                    await httpx_client.aclose()
                except Exception:
                    pass

    async def _get_mcp_session(
        self,
        server_url: str,
        auth: Optional[Auth] = None,
        *,
        connector_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> Tuple[Any, ClientSession]:
        """Create an MCP client session for the given server URL.

        Args:
            server_url (str): The URL of the MCP server.
            auth (Optional[Auth]): Explicit authentication configuration. If None, connects without auth.
            connector_id (Optional[str]): Hybrid connector ID for private MCP servers.
            tenant_id (Optional[str]): Tenant ID for hybrid proxy relay routing.

        Returns:
            tuple: A tuple containing (client_context, session)

        Raises:
            ConnectionError: If unable to connect to the MCP server
        """
        oauth_provider = None
        extra_headers: Dict[str, str] = {}

        # Only use authentication if explicitly provided via Auth parameter
        if auth is not None:
            if auth and auth.type == AuthType.OAUTH:
                logger.debug(
                    f'Using explicit OAuth authentication for MCP server: server="{server_url}"'
                )
                oauth_provider = create_oauth_provider_from_auth(auth, server_url)
            elif auth and auth.type == AuthType.BEARER:
                if not getattr(auth, "bearer_token", None):
                    raise ValueError(
                        "Bearer authentication selected but no bearer_token provided"
                    )
                # Prepare Authorization header for bearer token auth
                extra_headers["Authorization"] = f"Bearer {auth.bearer_token}"
                logger.debug(
                    f'Using explicit Bearer authentication for MCP server: server="{server_url}"'
                )
            elif auth and auth.type == AuthType.APIKEY:
                if not getattr(auth, "api_key", None) or not getattr(
                    auth, "api_key_header", None
                ):
                    raise ValueError(
                        "APIKEY authentication selected but no api key or api header value provided"
                    )
                extra_headers[auth.api_key_header] = auth.api_key
                logger.debug(
                    f'Using APIKEY authentication for MCP server: server="{server_url}"'
                )

            # Add any custom headers from Auth object (works with any auth type)
            if hasattr(auth, "custom_headers") and auth.custom_headers:
                extra_headers.update(auth.custom_headers)
        else:
            logger.debug(
                f'No explicit auth provided, connecting without authentication: server="{server_url}"'
            )

        destination_url = server_url
        dial_url, extra_headers = prepare_mcp_dial(
            destination_url,
            extra_headers,
            connector_id,
            tenant_id,
            streaming=True,
        )
        if is_hybrid_connector_id(connector_id):
            logger.debug(
                f'Using hybrid proxy relay for MCP server: destination="{destination_url}"'
            )

        # Create client context with or without OAuth
        # For streamable HTTP, create an explicit httpx.AsyncClient so we can
        # guarantee it gets closed even if the MCP library's internal cleanup
        # fails (e.g. session termination DELETE returns 404).
        httpx_client = None
        if oauth_provider:
            if "/sse" in destination_url:
                client_context = (
                    sse_client(dial_url, headers=extra_headers, auth=oauth_provider)
                    if extra_headers
                    else sse_client(dial_url, auth=oauth_provider)
                )
            else:
                httpx_client = create_mcp_http_client(
                    headers=extra_headers if extra_headers else None,
                    auth=oauth_provider,
                )
                client_context = streamable_http_client(dial_url, http_client=httpx_client)
        else:
            logger.debug(
                f'Using standard connection (no auth) for MCP server: server="{destination_url}"'
            )
            # Pass bearer Authorization header when requested
            if "/sse" in destination_url:
                client_context = (
                    sse_client(dial_url, headers=extra_headers)
                    if extra_headers
                    else sse_client(dial_url)
                )
            else:
                httpx_client = create_mcp_http_client(
                    headers=extra_headers if extra_headers else None
                )
                client_context = streamable_http_client(dial_url, http_client=httpx_client)

        # Stash the httpx client on the context so _close_mcp_session can close it
        client_context._httpx_client = httpx_client

        client_context_opened = None
        session = None
        http_status_code = None
        capture_handler = None
        httpx_logger = None
        original_httpx_level = None
        original_propagate = None

        # Set up httpx logging capture to detect HTTP errors
        httpx_logger = stdlib_logging.getLogger("httpx")
        original_httpx_level = httpx_logger.level
        original_propagate = httpx_logger.propagate

        class StatusCodeCapture(stdlib_logging.Handler):
            def __init__(self):
                super().__init__(level=stdlib_logging.INFO)

            def emit(self, record):
                nonlocal http_status_code
                # Capture the status code silently (don't propagate to console)
                http_status_code = (
                    self._check_http_error_in_logs(record.getMessage())
                    or http_status_code
                )

        capture_handler = StatusCodeCapture()
        capture_handler._check_http_error_in_logs = self._check_http_error_in_logs

        # Temporarily set httpx logger to INFO to ensure it emits logs we can capture
        # Disable propagation only if we're raising the log level to avoid console output
        httpx_logger.addHandler(capture_handler)
        if (
            httpx_logger.level > stdlib_logging.INFO
            or httpx_logger.level == stdlib_logging.NOTSET
        ):
            httpx_logger.setLevel(stdlib_logging.INFO)
            httpx_logger.propagate = False  # Prevent console output

        try:
            logger.debug(f'Attempting to connect to MCP server: server="{server_url}"')
            # Suppress async generator warnings from MCP library cleanup bugs
            with warnings.catch_warnings():
                warnings.filterwarnings(
                    "ignore", category=RuntimeWarning, message=".*async.*generator.*"
                )
                client_context_opened = await client_context.__aenter__()
                streams = client_context_opened
                read, write, *_ = streams
                session = ClientSession(read, write)
                await session.__aenter__()
                logger.debug(f'Initializing MCP session: server="{server_url}"')
                await self._negotiate_mcp_session(
                    session, legacy_http="/sse" not in destination_url
                )
            logger.debug(f'Successfully connected to MCP server: server="{server_url}"')
            return client_context, session
        except (asyncio.CancelledError, GeneratorExit) as e:
            # These exceptions often wrap HTTP errors from the MCP library
            await self._close_mcp_session(client_context, session)

            # Check if we captured an HTTP error status code from logs
            if http_status_code == 401:
                raise MCPAuthenticationError(
                    f"Authentication failed for MCP server at {server_url}. "
                    f"This server requires OAuth or Bearer token authentication. "
                    f"Use --bearer-token <token> or configure OAuth."
                ) from e
            elif http_status_code == 403:
                raise MCPAuthenticationError(
                    f"Access denied to MCP server at {server_url}. "
                    f"Check your authentication credentials."
                ) from e
            elif http_status_code == 404:
                raise MCPServerNotFoundError(
                    f"MCP server endpoint not found at {server_url}. "
                    f"Please verify the URL is correct."
                ) from e

            # Generic cancellation error
            raise MCPConnectionError(
                f"Connection to MCP server at {server_url} was cancelled. "
                f"This may indicate the server is not reachable, not responding, or requires authentication."
            ) from e
        except BaseExceptionGroup as eg:
            # ExceptionGroup from MCP library - check for HTTP errors
            await self._close_mcp_session(client_context, session)

            # Get the first error for inspection
            first_error = eg.exceptions[0] if eg.exceptions else eg
            error_str = str(first_error)

            # Check if we captured an HTTP error status code from logs, or check error string
            detected_code = http_status_code or self._check_http_error_in_logs(
                error_str
            )

            if detected_code == 401:
                raise MCPAuthenticationError(
                    f"Authentication failed for MCP server at {server_url}. "
                    f"This server requires OAuth or Bearer token authentication. "
                    f"Use --bearer-token <token> or configure OAuth. "
                    f"Original error: {first_error}"
                ) from eg
            elif detected_code == 403:
                raise MCPAuthenticationError(
                    f"Access denied to MCP server at {server_url}. "
                    f"Check your authentication credentials. "
                    f"Original error: {first_error}"
                ) from eg
            elif detected_code == 404:
                raise MCPServerNotFoundError(
                    f"MCP server endpoint not found at {server_url}. "
                    f"Please verify the URL is correct. "
                    f"Original error: {first_error}"
                ) from eg

            # Generic ExceptionGroup error
            raise MCPConnectionError(
                f"Error connecting to MCP server at {server_url}: {first_error}"
            ) from eg
        except Exception as e:
            # Try to clean up resources on any error
            await self._close_mcp_session(client_context, session)
            # Convert connection errors to more user-friendly messages
            if (
                "ConnectError" in str(type(e))
                or "connection" in str(e).lower()
                or "nodename nor servname" in str(e)
            ):
                raise MCPConnectionError(
                    f"Unable to connect to MCP server at {server_url}. "
                    f"Please verify the server is running and accessible. "
                    f"Original error: {e}"
                ) from e
            raise
        finally:
            # Clean up httpx logger handler and restore original settings
            if capture_handler and httpx_logger:
                httpx_logger.removeHandler(capture_handler)
                if original_httpx_level is not None:
                    httpx_logger.setLevel(original_httpx_level)
                if original_propagate is not None:
                    httpx_logger.propagate = original_propagate

    async def scan_remote_server_tool(
        self,
        server_url: str,
        tool_name: str,
        auth: Optional[Auth] = None,
        analyzers: Optional[List[AnalyzerEnum]] = None,
        http_headers: Optional[dict] = None,
        connector_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> ToolScanResult:
        """Scan a specific tool on an MCP server.

        Args:
            server_url (str): The URL of the MCP server to scan.
            tool_name (str): The name of the tool to scan.
            auth (Optional[Auth]): Authentication configuration for the server. Defaults to None.
            analyzers (Optional[List[AnalyzerEnum]]): List of analyzers to run. Defaults to all analyzers.

        Returns:
            ToolScanResult: The result of the scan.

        Raises:
            ValueError: If the tool is not found on the server.
        """
        if not server_url:
            raise ValueError(
                "No server URL provided. Please specify a valid server URL."
            )

        # Default to all analyzers if none specified
        if analyzers is None:
            analyzers = self.DEFAULT_ANALYZERS

        # Validate that requested analyzers have required configuration
        self._validate_analyzer_requirements(analyzers)

        client_context = None
        session = None
        try:
            client_context, session = await self._get_mcp_session(
                server_url,
                auth,
                connector_id=connector_id,
                tenant_id=tenant_id,
            )

            # List all tools and find the target tool
            try:
                tool_list = await session.list_tools()
            except McpError as e:
                if self._is_missing_capability_error(e):
                    message = f"Server '{server_url}' does not expose tools; cannot scan '{tool_name}'."
                    logger.warning(message)
                    raise ValueError(message) from e
                raise
            target_tool = next(
                (t for t in tool_list.tools if t.name == tool_name), None
            )

            if not target_tool:
                raise ValueError(
                    f"Tool '{tool_name}' not found on the server at {server_url}"
                )

            # Analyze the tool
            result = await self._analyze_tool(target_tool, analyzers, http_headers)

            # Run meta-analysis if enabled
            result = await self._run_meta_analysis_on_single_tool(result, analyzers)

            return result

        except ValueError:
            raise
        except Exception as e:
            logger.error(
                f'Error scanning tool \'{tool_name}\' on MCP server: server="{server_url}", error="{e}"'
            )
            raise
        finally:
            await self._close_mcp_session(client_context, session)

    async def scan_remote_server_tools(
        self,
        server_url: str,
        auth: Optional[Auth] = None,
        analyzers: Optional[List[AnalyzerEnum]] = None,
        http_headers: Optional[dict] = None,
        connector_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> List[ToolScanResult]:
        """Scan all tools on an MCP server.

        Args:
            server_url (str): The URL of the MCP server to scan.
            auth (Optional[Auth]): Authentication configuration for the server. Defaults to None.
            analyzers (Optional[List[AnalyzerEnum]]): List of analyzers to run. Defaults to all analyzers.
            http_headers (Optional[dict]): Optional HTTP headers to pass to analyzers.

        Returns:
            List[ToolScanResult]: The results of the scan for each tool.

        Raises:
            MCPAuthenticationError: If authentication fails (HTTP 401/403).
            MCPServerNotFoundError: If the server endpoint is not found (HTTP 404).
            MCPConnectionError: If unable to connect to the server (network issues, DNS failure, etc).
            ValueError: If the server URL is invalid or empty.
        """
        if not server_url:
            raise ValueError(
                "No server URL provided. Please specify a valid server URL."
            )

        # Default to all analyzers if none specified
        if analyzers is None:
            analyzers = self.DEFAULT_ANALYZERS

        # Validate that requested analyzers have required configuration
        self._validate_analyzer_requirements(analyzers)

        client_context = None
        session = None
        try:
            client_context, session = await self._get_mcp_session(
                server_url,
                auth,
                connector_id=connector_id,
                tenant_id=tenant_id,
            )

            # List all tools
            try:
                tool_list = await session.list_tools()
            except McpError as e:
                if self._is_missing_capability_error(e):
                    logger.warning(f"Server '{server_url}' does not expose tools: {e}")
                    return []
                raise

            # Create analysis tasks for each tool
            scan_tasks = [
                self._analyze_tool(tool, analyzers, http_headers)
                for tool in tool_list.tools
            ]

            # Run all tasks concurrently
            scan_results = await asyncio.gather(*scan_tasks)

            # Run meta-analysis if enabled (post-pass on all results)
            scan_results = await self._run_meta_analysis_on_results(
                list(scan_results), analyzers
            )

            return scan_results

        except Exception as e:
            logger.error(f"Error scanning server {server_url}: {e}")
            raise
        finally:
            await self._close_mcp_session(client_context, session)

    async def _get_stdio_session(
        self, server_config: StdioServer, timeout: int = 30, errlog: Any = None
    ) -> Tuple[Any, Any]:
        """Get a stdio session for the given server configuration.

        Args:
            server_config: The stdio server configuration
            timeout: Connection timeout in seconds
            errlog: Optional file-like object for stderr redirection (defaults to sys.stderr)

        Returns:
            Tuple of (client_context, session)
        """
        client_context = None
        session = None

        try:
            logger.debug(f"Creating stdio client for command: {server_config.command}")

            # Normalize and validate command/args to avoid FileNotFoundError ([Errno 2])
            # Expansion mode comes from StdioServer config; default is 'off'
            expand_mode = (server_config.expand_vars or "off").lower()
            logger.debug(
                f"expand_mode='{expand_mode}' for command: {server_config.command}"
            )
            env_for_expansion = build_env_for_expansion(server_config.env)
            windows_semantics = decide_windows_semantics(expand_mode)

            expanded_command, expanded_args = normalize_and_expand_command_args(
                server_config.command or "",
                server_config.args or [],
                env_for_expansion,
                expand_mode,
            )
            cmd_command, cmd_args = split_embedded_args(
                expanded_command, expanded_args, windows_semantics
            )
            resolved_exe = resolve_executable_path(cmd_command)
            if not resolved_exe or not os.path.exists(resolved_exe):
                # Provide a clear, actionable message and fail fast for this server only
                msg = (
                    f"No such file or command: '{server_config.command}'. "
                    f"Resolved path: '{resolved_exe or 'N/A'}'. "
                    f"Tip: use absolute paths or ensure the binary is on PATH."
                )
                logger.warning(msg)
                raise MCPConnectionError(
                    f"Unable to connect to stdio MCP server with command {server_config.command}. "
                    f"Please verify the command is correct and executable."
                )

            # 5) Build parameters with normalized command/args
            # Merge parent process env with server-specific env (server config takes precedence)
            merged_env = {**os.environ, **(server_config.env or {})}
            server_params = StdioServerParameters(
                command=resolved_exe,
                args=cmd_args,
                env=merged_env,
                cwd=server_config.cwd or None,
            )

            # Create client context and session with proper error handling
            # Pass errlog for stderr redirection (helps avoid JSON corruption from startup messages)
            client_context = stdio_client(server_params, errlog=errlog if errlog else sys.stderr)

            # Use asyncio.wait_for for timeout instead of asyncio.timeout
            try:
                client_context_opened = await asyncio.wait_for(
                    client_context.__aenter__(), timeout=timeout
                )
                read, write = client_context_opened

                session = ClientSession(read, write)
                await asyncio.wait_for(session.__aenter__(), timeout=10)
                await asyncio.wait_for(
                    self._negotiate_mcp_session(session, legacy_stdio=True),
                    timeout=10,
                )

            except asyncio.TimeoutError:
                # Clean up on timeout
                if session:
                    try:
                        await session.__aexit__(None, None, None)
                    except:
                        pass
                if client_context:
                    try:
                        await client_context.__aexit__(None, None, None)
                    except:
                        pass
                raise

            logger.debug(
                f"Successfully connected to stdio MCP server: {server_config.command}"
            )
            return client_context, session

        except asyncio.TimeoutError:
            logger.error(
                f"Timeout connecting to stdio server {server_config.command} after {timeout}s"
            )
            raise MCPConnectionError(
                f"Timeout connecting to stdio MCP server with command {server_config.command}. "
                f"Server took longer than {timeout} seconds to start."
            )
        except asyncio.CancelledError:
            logger.error(
                f"Connection cancelled for stdio server {server_config.command}"
            )
            # Clean up resources on cancellation
            if session:
                try:
                    await session.__aexit__(None, None, None)
                except:
                    pass
            if client_context:
                try:
                    await client_context.__aexit__(None, None, None)
                except:
                    pass
            raise MCPConnectionError(
                f"Connection cancelled for stdio MCP server with command {server_config.command}. "
                f"This may indicate the server failed to start properly."
            )
        except Exception as e:
            logger.error(
                f"Error connecting to stdio server {server_config.command}: {e}"
            )
            # Clean up resources on error
            if session:
                try:
                    await session.__aexit__(None, None, None)
                except:
                    pass
            if client_context:
                try:
                    await client_context.__aexit__(None, None, None)
                except:
                    pass
            raise MCPConnectionError(
                f"Unable to connect to stdio MCP server with command {server_config.command}. "
                f"Please verify the command is correct and executable. "
                f"Original error: {e}"
            ) from e

    async def scan_stdio_server_tools(
        self,
        server_config: StdioServer,
        analyzers: Optional[List[AnalyzerEnum]] = None,
        timeout: Optional[int] = None,
        errlog: Any = None,
    ) -> List[ToolScanResult]:
        """Scan tools from a stdio MCP server.

        Args:
            server_config: The stdio server configuration
            analyzers: List of analyzers to use
            timeout: Connection timeout in seconds (defaults to config's stdio_timeout)
            errlog: Optional file-like object for stderr redirection

        Returns:
            List[ToolScanResult]: List of tool scan results
        """
        if timeout is None:
            timeout = self._config.stdio_timeout

        # Default to all analyzers if none specified
        if analyzers is None:
            analyzers = [AnalyzerEnum.API, AnalyzerEnum.YARA, AnalyzerEnum.LLM]

        # Validate that requested analyzers have required configuration
        self._validate_analyzer_requirements(analyzers)

        client_context = None
        session = None
        try:
            # Create a new task for the connection to isolate async contexts
            async def connect_and_scan():
                nonlocal client_context, session
                client_context, session = await self._get_stdio_session(
                    server_config, timeout, errlog
                )

                # List all tools
                try:
                    tool_list = await session.list_tools()
                except McpError as e:
                    if self._is_missing_capability_error(e):
                        logger.warning(
                            f"Stdio server '{server_config.command}' does not expose tools: {e}"
                        )
                        return []
                    raise

                # Create analysis tasks for each tool
                scan_tasks = [
                    self._analyze_tool(tool, analyzers) for tool in tool_list.tools
                ]

                # Run all tasks concurrently
                scan_results = await asyncio.gather(*scan_tasks)

                # Run meta-analysis if enabled (post-pass on all results)
                scan_results = await self._run_meta_analysis_on_results(
                    list(scan_results), analyzers
                )

                return scan_results

            # Run the connection and scanning in an isolated task
            return await connect_and_scan()

        except Exception as e:
            logger.error(f"Error scanning stdio server {server_config.command}: {e}")
            raise
        finally:
            # Always clean up resources
            await self._close_mcp_session(client_context, session)

    async def scan_stdio_server_tool(
        self,
        server_config: StdioServer,
        tool_name: str,
        analyzers: Optional[List[AnalyzerEnum]] = None,
        timeout: Optional[int] = None,
        errlog: Any = None,
    ) -> ToolScanResult:
        """Scan a specific tool on a stdio MCP server.

        Args:
            server_config (StdioServer): The stdio server configuration.
            tool_name (str): The name of the tool to scan.
            analyzers (Optional[List[AnalyzerEnum]]): List of analyzers to run. Defaults to all analyzers.
            timeout (Optional[int]): Timeout for the connection (defaults to config's stdio_timeout).
            errlog: Optional file-like object for stderr redirection.

        Returns:
            ToolScanResult: The result of the scan.

        Raises:
            ValueError: If the tool is not found on the server.
        """
        if timeout is None:
            timeout = self._config.stdio_timeout
        if not server_config.command:
            raise ValueError("No command provided in stdio server configuration.")

        # Default to all analyzers if none specified
        if analyzers is None:
            analyzers = [AnalyzerEnum.API, AnalyzerEnum.YARA, AnalyzerEnum.LLM]

        # Validate that requested analyzers have required configuration
        self._validate_analyzer_requirements(analyzers)

        client_context = None
        session = None
        try:
            client_context, session = await self._get_stdio_session(
                server_config, timeout, errlog
            )

            # List all tools and find the target tool
            try:
                tool_list = await session.list_tools()
            except McpError as e:
                if self._is_missing_capability_error(e):
                    message = f"Stdio server '{server_config.command}' does not expose tools; cannot scan '{tool_name}'."
                    logger.warning(message)
                    raise ValueError(message) from e
                raise
            target_tool = next(
                (t for t in tool_list.tools if t.name == tool_name), None
            )

            if not target_tool:
                raise ValueError(
                    f"Tool '{tool_name}' not found on the stdio server with command {server_config.command}"
                )

            # Analyze the tool
            result = await self._analyze_tool(target_tool, analyzers)

            # Run meta-analysis if enabled
            result = await self._run_meta_analysis_on_single_tool(result, analyzers)

            return result

        except ValueError:
            raise
        except Exception as e:
            logger.error(
                f'Error scanning tool \'{tool_name}\' on stdio server: command="{server_config.command}", error="{e}"'
            )
            raise
        finally:
            await self._close_mcp_session(client_context, session)

    @staticmethod
    def _config_server_failure_result(
        server_name: str, config_path: str, error: BaseException
    ) -> ToolScanResult:
        """Report a config server that could not be scanned.

        Without this the server is left out of the results, and a config whose
        servers all fail to start comes back as an empty, clean scan.
        """
        return ToolScanResult(
            tool_name="(tools/list)",
            tool_description="",
            status="failed",
            analyzers=[],
            findings=[],
            server_source=config_path,
            server_name=server_name,
            analyzer_errors=[
                {
                    "analyzer": "MCP",
                    "content_type": "server connection",
                    # The error text can carry URLs, headers or env values.
                    "message": f"{type(error).__name__} while connecting to the server",
                }
            ],
        )

    async def scan_well_known_mcp_configs(
        self,
        analyzers: Optional[List[AnalyzerEnum]] = None,
        auth: Optional[Auth] = None,
        expand_vars_default: Optional[str] = None,
        errlog: Any = None,
    ) -> Dict[str, List[ToolScanResult]]:
        """Scan all well-known MCP configuration files and their servers.

        Args:
            analyzers (Optional[List[AnalyzerEnum]]): List of analyzers to run. Defaults to all analyzers.
            auth (Optional[Auth]): Authentication configuration for remote servers.
            expand_vars_default (Optional[str]): Default variable expansion mode.
            errlog: Optional file-like object for stderr redirection of stdio servers.
                    Pass ``open(os.devnull, "w")`` to suppress server stderr.

        Returns:
            Dict[str, List[ToolScanResult]]: Dictionary mapping config file paths to scan results.
                A server that could not be scanned appears as one ``failed`` result.
        """
        # Default to all analyzers if none specified
        if analyzers is None:
            analyzers = [AnalyzerEnum.API, AnalyzerEnum.YARA, AnalyzerEnum.LLM]

        # Validate that requested analyzers have required configuration
        self._validate_analyzer_requirements(analyzers)

        config_scanner = MCPConfigScanner()
        configs = await config_scanner.scan_well_known_paths()

        all_results = {}

        for config_path, config in configs.items():
            logger.debug(f"Scanning servers from config: {config_path}")
            servers = config_scanner.extract_servers(config)
            config_results = []

            for server_name, server_config in servers.items():
                logger.debug(f"Scanning server '{server_name}' from {config_path}")

                try:
                    if isinstance(server_config, StdioServer):
                        # Apply default expand mode if not provided by config
                        if expand_vars_default and not server_config.expand_vars:
                            logger.debug(
                                f"Applying expand_vars='{expand_vars_default}' to server '{server_name}'"
                            )
                            server_config.expand_vars = expand_vars_default
                        else:
                            logger.debug(
                                f"Server '{server_name}' expand_vars: {server_config.expand_vars} (default: {expand_vars_default})"
                            )

                        # Scan stdio server with timeout and error recovery
                        try:
                            results = await self.scan_stdio_server_tools(
                                server_config, analyzers, errlog=errlog
                            )
                            # Add server name and source to each result
                            for result in results:
                                result.server_name = server_name
                                result.server_source = config_path
                            config_results.extend(results)
                        except (
                            ConnectionError,
                            asyncio.TimeoutError,
                            asyncio.CancelledError,
                        ) as e:
                            logger.warning(
                                f"Failed to connect to server '{server_name}': {e}"
                            )
                            config_results.append(
                                self._config_server_failure_result(
                                    server_name, config_path, e
                                )
                            )
                            logger.debug(f"Continuing with remaining servers...")
                            continue
                    elif isinstance(server_config, RemoteServer):
                        # Scan remote server
                        try:
                            results = await self.scan_remote_server_tools(
                                server_config.url,
                                auth=_auth_with_config_headers(
                                    auth, server_config.headers
                                ),
                                analyzers=analyzers,
                            )
                            # Add server name and source to each result
                            for result in results:
                                result.server_name = server_name
                                result.server_source = config_path
                            config_results.extend(results)
                        except (
                            ConnectionError,
                            asyncio.TimeoutError,
                            asyncio.CancelledError,
                        ) as e:
                            logger.warning(
                                f"Failed to connect to server '{server_name}': {e}"
                            )
                            config_results.append(
                                self._config_server_failure_result(
                                    server_name, config_path, e
                                )
                            )
                            logger.debug(f"Continuing with remaining servers...")
                            continue
                    else:
                        logger.warning(
                            f"Unknown server type for '{server_name}' in {config_path}"
                        )

                except Exception as e:
                    logger.error(
                        f"Unexpected error scanning server '{server_name}' from {config_path}: {e}"
                    )
                    config_results.append(
                        self._config_server_failure_result(server_name, config_path, e)
                    )
                    logger.debug(f"Continuing with remaining servers...")
                    continue

            all_results[config_path] = config_results

        return all_results

    async def scan_mcp_config_file(
        self,
        config_path: str,
        analyzers: Optional[List[AnalyzerEnum]] = None,
        auth: Optional[Auth] = None,
        expand_vars_default: Optional[str] = None,
        errlog: Any = None,
    ) -> List[ToolScanResult]:
        """Scan all servers in a specific MCP configuration file.

        Args:
            config_path (str): Path to the MCP configuration file.
            analyzers (Optional[List[AnalyzerEnum]]): List of analyzers to run. Defaults to all analyzers.
            auth (Optional[Auth]): Authentication configuration for remote servers.
            expand_vars_default (Optional[str]): Default variable expansion mode.
            errlog: Optional file-like object for stderr redirection of stdio servers.
                    Pass ``open(os.devnull, "w")`` to suppress server stderr.

        Returns:
            List[ToolScanResult]: The results of scanning all servers in the config file.
                A server that could not be scanned appears as one ``failed`` result.
        """
        # Default to all analyzers if none specified
        if analyzers is None:
            analyzers = [AnalyzerEnum.API, AnalyzerEnum.YARA, AnalyzerEnum.LLM]

        # Validate that requested analyzers have required configuration
        self._validate_analyzer_requirements(analyzers)

        config_scanner = MCPConfigScanner()
        config = await config_scanner.scan_specific_path(config_path)

        if not config:
            raise ValueError(f"Could not parse MCP configuration file: {config_path}")

        servers = config_scanner.extract_servers(config)
        all_results = []

        for server_name, server_config in servers.items():
            logger.debug(f"Scanning server '{server_name}' from {config_path}")

            try:
                if isinstance(server_config, StdioServer):
                    # Apply default expand mode if not provided by config
                    if expand_vars_default and not server_config.expand_vars:
                        logger.debug(
                            f"Applying expand_vars='{expand_vars_default}' to server '{server_name}'"
                        )
                        server_config.expand_vars = expand_vars_default
                    else:
                        logger.debug(
                            f"Server '{server_name}' expand_vars: {server_config.expand_vars} (default: {expand_vars_default})"
                        )

                    # Scan stdio server with timeout and error recovery
                    try:
                        results = await self.scan_stdio_server_tools(
                            server_config, analyzers, errlog=errlog
                        )
                        # Add server name and source to each result
                        for result in results:
                            result.server_name = server_name
                            result.server_source = config_path
                        all_results.extend(results)
                    except (
                        ConnectionError,
                        asyncio.TimeoutError,
                        asyncio.CancelledError,
                    ) as e:
                        logger.warning(
                            f"Failed to connect to server '{server_name}': {e}"
                        )
                        all_results.append(
                            self._config_server_failure_result(
                                server_name, config_path, e
                            )
                        )
                        logger.debug(f"Continuing with remaining servers...")
                        continue
                elif isinstance(server_config, RemoteServer):
                    # Scan remote server
                    try:
                        results = await self.scan_remote_server_tools(
                            server_config.url,
                            auth=_auth_with_config_headers(auth, server_config.headers),
                            analyzers=analyzers,
                        )
                        # Add server name and source to each result
                        for result in results:
                            result.server_name = server_name
                            result.server_source = config_path
                        all_results.extend(results)
                    except (
                        ConnectionError,
                        asyncio.TimeoutError,
                        asyncio.CancelledError,
                    ) as e:
                        logger.warning(
                            f"Failed to connect to server '{server_name}': {e}"
                        )
                        all_results.append(
                            self._config_server_failure_result(
                                server_name, config_path, e
                            )
                        )
                        logger.debug(f"Continuing with remaining servers...")
                        continue
                else:
                    logger.warning(
                        f"Unknown server type for '{server_name}' in {config_path}"
                    )

            except Exception as e:
                logger.error(
                    f"Unexpected error scanning server '{server_name}' from {config_path}: {e}"
                )
                all_results.append(
                    self._config_server_failure_result(server_name, config_path, e)
                )
                logger.debug(f"Continuing with remaining servers...")
                continue

        return all_results

    async def scan_remote_server_prompts(
        self,
        server_url: str,
        auth: Optional[Auth] = None,
        analyzers: Optional[List[AnalyzerEnum]] = None,
        http_headers: Optional[dict] = None,
        connector_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> List[PromptScanResult]:
        """Scan all prompts on an MCP server.

        Args:
            server_url (str): The URL of the MCP server to scan.
            auth (Optional[Auth]): Authentication configuration for the server. Defaults to None.
            analyzers (Optional[List[AnalyzerEnum]]): List of analyzers to run. Defaults to API and LLM.
            http_headers (Optional[dict]): Optional HTTP headers to pass to analyzers.

        Returns:
            List[PromptScanResult]: The results of the scan for each prompt.

        Raises:
            MCPAuthenticationError: If authentication fails (HTTP 401/403).
            MCPServerNotFoundError: If the server endpoint is not found (HTTP 404).
            MCPConnectionError: If unable to connect to the server (network issues, DNS failure, etc).
            ValueError: If the server URL is invalid or empty.
        """
        if not server_url:
            raise ValueError(
                "No server URL provided. Please specify a valid server URL."
            )

        # Default to API and LLM analyzers for prompts
        if analyzers is None:
            analyzers = [AnalyzerEnum.API, AnalyzerEnum.LLM]

        # Validate that requested analyzers have required configuration
        self._validate_analyzer_requirements(analyzers)

        client_context = None
        session = None
        try:
            client_context, session = await self._get_mcp_session(
                server_url,
                auth,
                connector_id=connector_id,
                tenant_id=tenant_id,
            )

            # Capability gate: see scan_remote_server_resources for rationale.
            if self._server_supports_capability(session, "prompts") is False:
                logger.info(
                    f"Server '{server_url}' did not advertise prompts capability; skipping prompt scan"
                )
                return []

            # List all prompts
            try:
                prompt_list = await session.list_prompts()
            except McpError as e:
                if self._is_missing_capability_error(e):
                    logger.warning(
                        f"Server '{server_url}' does not expose prompts: {e}"
                    )
                    return []
                raise

            collected = await self._collect_prompt_message_bodies(
                session, prompt_list.prompts
            )
            scan_results = await self._analyze_collected_prompts(
                collected, analyzers, http_headers
            )

            # Run meta-analysis if enabled (post-pass on prompt results)
            scan_results = await self._run_meta_analysis_on_prompt_results(
                scan_results, analyzers
            )

            return scan_results

        except Exception as e:
            logger.error(f"Error scanning prompts on server {server_url}: {e}")
            raise
        finally:
            await self._close_mcp_session(client_context, session)

    async def scan_remote_server_prompt(
        self,
        server_url: str,
        prompt_name: str,
        auth: Optional[Auth] = None,
        analyzers: Optional[List[AnalyzerEnum]] = None,
        http_headers: Optional[dict] = None,
        connector_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> PromptScanResult:
        """Scan a specific prompt on an MCP server.

        Args:
            server_url (str): The URL of the MCP server to scan.
            prompt_name (str): The name of the prompt to scan.
            auth (Optional[Auth]): Authentication configuration for the server. Defaults to None.
            analyzers (Optional[List[AnalyzerEnum]]): List of analyzers to run. Defaults to API and LLM.
            http_headers (Optional[dict]): Optional HTTP headers to pass to analyzers.

        Returns:
            PromptScanResult: The result of the scan.

        Raises:
            ValueError: If the prompt is not found on the server.
        """
        if not server_url:
            raise ValueError(
                "No server URL provided. Please specify a valid server URL."
            )

        # Default to API and LLM analyzers for prompts
        if analyzers is None:
            analyzers = [AnalyzerEnum.API, AnalyzerEnum.LLM]

        # Validate that requested analyzers have required configuration
        self._validate_analyzer_requirements(analyzers)

        client_context = None
        session = None
        try:
            client_context, session = await self._get_mcp_session(
                server_url,
                auth,
                connector_id=connector_id,
                tenant_id=tenant_id,
            )

            # Capability gate (same rationale as scan_remote_server_prompts).
            if self._server_supports_capability(session, "prompts") is False:
                message = f"Server '{server_url}' did not advertise prompts capability; cannot scan '{prompt_name}'."
                logger.warning(message)
                raise ValueError(message)

            # List all prompts and find the target prompt
            try:
                prompt_list = await session.list_prompts()
            except McpError as e:
                if self._is_missing_capability_error(e):
                    message = f"Server '{server_url}' does not expose prompts; cannot scan '{prompt_name}'."
                    logger.warning(message)
                    raise ValueError(message) from e
                raise
            target_prompt = next(
                (p for p in prompt_list.prompts if p.name == prompt_name), None
            )

            if not target_prompt:
                raise ValueError(
                    f"Prompt '{prompt_name}' not found on the server at {server_url}"
                )

            prompt_messages_text, fetch_error = (
                await self._resolve_prompt_messages_text(session, target_prompt)
            )
            if fetch_error is not None:
                result = self._prompt_messages_fetch_failure_result(
                    target_prompt, fetch_error, analyzers
                )
            else:
                result = await self._analyze_prompt(
                    target_prompt,
                    analyzers,
                    http_headers,
                    prompt_messages_text=prompt_messages_text,
                )

            # Run meta-analysis if enabled
            result = await self._run_meta_analysis_on_single_prompt(result, analyzers)

            return result

        except ValueError:
            raise
        except Exception as e:
            logger.error(
                f'Error scanning prompt \'{prompt_name}\' on MCP server: server="{server_url}", error="{e}"'
            )
            raise
        finally:
            await self._close_mcp_session(client_context, session)

    async def scan_remote_server_instructions(
        self,
        server_url: str,
        auth: Optional[Auth] = None,
        analyzers: Optional[List[AnalyzerEnum]] = None,
        http_headers: Optional[dict] = None,
        connector_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> InstructionsScanResult:
        """Scan server instructions from the InitializeResult.

        Args:
            server_url (str): The URL of the MCP server to scan.
            auth (Optional[Auth]): Authentication configuration for the server. Defaults to None.
            analyzers (Optional[List[AnalyzerEnum]]): List of analyzers to run. Defaults to API, YARA, and LLM.
            http_headers (Optional[dict]): Optional HTTP headers to pass to analyzers.

        Returns:
            InstructionsScanResult: The result of the scan.

        Raises:
            ValueError: If the server does not provide instructions.
        """
        if not server_url:
            raise ValueError(
                "No server URL provided. Please specify a valid server URL."
            )

        # Default to all analyzers including LLM for instructions
        # Instructions benefit from semantic analysis
        if analyzers is None:
            analyzers = [AnalyzerEnum.API, AnalyzerEnum.YARA, AnalyzerEnum.LLM]

        # Validate that requested analyzers have required configuration
        self._validate_analyzer_requirements(analyzers)

        client_context = None
        session = None
        try:
            client_context, session = await self._get_mcp_session(
                server_url,
                auth,
                connector_id=connector_id,
                tenant_id=tenant_id,
            )

            # Connect result is stashed on the session during negotiation.
            instructions, server_info, protocol_version = self._session_connect_metadata(
                session
            )

            if protocol_version is None and not getattr(
                session, "_init_result", None
            ):
                raise ValueError(
                    f"Failed to get initialization result from server at {server_url}"
                )

            if not instructions:
                # Return a result with no findings if instructions are not provided
                logger.info(
                    f"Server at {server_url} does not provide instructions field"
                )
                return InstructionsScanResult(
                    instructions="",
                    server_name=(
                        getattr(server_info, "name", "Unknown")
                        if server_info is not None
                        else "Unknown"
                    ),
                    protocol_version=protocol_version or "Unknown",
                    status="skipped",
                    analyzers=[],
                    findings=[],
                )

            server_name = (
                getattr(server_info, "name", "Unknown")
                if server_info is not None
                else "Unknown"
            )
            protocol_version = protocol_version or "Unknown"

            # Analyze the instructions
            result = await self._analyze_instructions(
                instructions=instructions,
                server_name=server_name,
                protocol_version=protocol_version,
                analyzers=analyzers,
                http_headers=http_headers,
            )

            # Run meta-analysis if enabled
            result = await self._run_meta_analysis_on_instructions_result(result, analyzers)

            return result

        except ValueError:
            raise
        except Exception as e:
            logger.error(
                f'Error scanning instructions on MCP server: server="{server_url}", error="{e}"'
            )
            raise
        finally:
            await self._close_mcp_session(client_context, session)

    async def scan_stdio_server_prompts(
        self,
        server_config: StdioServer,
        analyzers: Optional[List[AnalyzerEnum]] = None,
        timeout: Optional[int] = None,
        errlog: Any = None,
    ) -> List[PromptScanResult]:
        """Scan prompts from a stdio MCP server.

        Args:
            server_config: The stdio server configuration
            analyzers: List of analyzers to use (defaults to API and LLM)
            timeout: Connection timeout in seconds
            errlog: Optional file-like object for stderr redirection.
                    Pass ``open(os.devnull, "w")`` to suppress server stderr.
            timeout: Connection timeout in seconds (defaults to config's stdio_timeout)

        Returns:
            List of prompt scan results
        """
        if timeout is None:
            timeout = self._config.stdio_timeout

        # Default to API and LLM analyzers for prompts
        if analyzers is None:
            analyzers = [AnalyzerEnum.API, AnalyzerEnum.LLM]

        # Validate that requested analyzers have required configuration
        self._validate_analyzer_requirements(analyzers)

        client_context = None
        session = None
        try:
            # Create a new task for the connection to isolate async contexts
            async def connect_and_scan():
                nonlocal client_context, session
                client_context, session = await self._get_stdio_session(
                    server_config, timeout, errlog
                )

                # List all prompts
                try:
                    prompt_list = await session.list_prompts()
                except McpError as e:
                    if self._is_missing_capability_error(e):
                        logger.warning(
                            f"Stdio server '{server_config.command}' does not expose prompts: {e}"
                        )
                        return []
                    raise

                collected = await self._collect_prompt_message_bodies(
                    session, prompt_list.prompts
                )
                scan_results = await self._analyze_collected_prompts(
                    collected, analyzers
                )

                # Run meta-analysis if enabled (post-pass on prompt results)
                scan_results = await self._run_meta_analysis_on_prompt_results(
                    list(scan_results), analyzers
                )

                return scan_results

            # Run the connection and scanning in an isolated task
            return await connect_and_scan()

        except Exception as e:
            logger.error(
                f"Error scanning prompts on stdio server {server_config.command}: {e}"
            )
            raise
        finally:
            # Always clean up resources
            await self._close_mcp_session(client_context, session)

    async def scan_stdio_server_prompt(
        self,
        server_config: StdioServer,
        prompt_name: str,
        analyzers: Optional[List[AnalyzerEnum]] = None,
        timeout: Optional[int] = None,
        errlog: Any = None,
    ) -> PromptScanResult:
        """Scan a specific prompt on a stdio MCP server.

        Args:
            server_config (StdioServer): The stdio server configuration.
            prompt_name (str): The name of the prompt to scan.
            analyzers (Optional[List[AnalyzerEnum]]): List of analyzers to run. Defaults to API and LLM.
            timeout (Optional[int]): Timeout for the connection.
            errlog: Optional file-like object for stderr redirection.
                    Pass ``open(os.devnull, "w")`` to suppress server stderr.
            timeout (Optional[int]): Timeout for the connection (defaults to config's stdio_timeout).

        Returns:
            PromptScanResult: The result of the scan.

        Raises:
            ValueError: If the prompt is not found on the server.
        """
        if timeout is None:
            timeout = self._config.stdio_timeout
        if not server_config.command:
            raise ValueError("No command provided in stdio server configuration.")

        # Default to API and LLM analyzers for prompts
        if analyzers is None:
            analyzers = [AnalyzerEnum.API, AnalyzerEnum.LLM]

        # Validate that requested analyzers have required configuration
        self._validate_analyzer_requirements(analyzers)

        client_context = None
        session = None
        try:
            client_context, session = await self._get_stdio_session(
                server_config, timeout, errlog
            )

            # List all prompts and find the target prompt
            try:
                prompt_list = await session.list_prompts()
            except McpError as e:
                if self._is_missing_capability_error(e):
                    message = f"Stdio server '{server_config.command}' does not expose prompts; cannot scan '{prompt_name}'."
                    logger.warning(message)
                    raise ValueError(message) from e
                raise
            target_prompt = next(
                (p for p in prompt_list.prompts if p.name == prompt_name), None
            )

            if not target_prompt:
                raise ValueError(
                    f"Prompt '{prompt_name}' not found on the stdio server with command {server_config.command}"
                )

            prompt_messages_text, fetch_error = (
                await self._resolve_prompt_messages_text(session, target_prompt)
            )
            if fetch_error is not None:
                result = self._prompt_messages_fetch_failure_result(
                    target_prompt, fetch_error, analyzers
                )
            else:
                result = await self._analyze_prompt(
                    target_prompt,
                    analyzers,
                    prompt_messages_text=prompt_messages_text,
                )

            # Run meta-analysis if enabled
            result = await self._run_meta_analysis_on_single_prompt(result, analyzers)

            return result

        except ValueError:
            raise
        except Exception as e:
            logger.error(
                f'Error scanning prompt \'{prompt_name}\' on stdio server: command="{server_config.command}", error="{e}"'
            )
            raise
        finally:
            await self._close_mcp_session(client_context, session)

    async def _analyze_resource(
        self,
        resource_content: str,
        resource_uri: str,
        resource_name: str,
        resource_description: str,
        resource_mime_type: str,
        analyzers: List[AnalyzerEnum],
        http_headers: Optional[dict] = None,
    ) -> ResourceScanResult:
        """Analyze a single MCP resource using specified analyzers.

        Args:
            resource_content (str): The content of the resource to analyze.
            resource_uri (str): The URI of the resource.
            resource_name (str): The name of the resource.
            resource_description (str): The description of the resource.
            resource_mime_type (str): The MIME type of the resource.
            analyzers (List[AnalyzerEnum]): List of analyzers to run on resource body text.
            http_headers (Optional[dict]): Optional HTTP headers to pass to analyzers.

        Returns:
            ResourceScanResult: The result of the analysis.
        """
        all_findings = []
        successful_analyzers: List[AnalyzerEnum] = []
        analyzer_errors: List[Dict[str, str]] = []
        bounded_content, limit_error = self._apply_body_budget(
            resource_content,
            MCPScannerConstants.MAX_RESOURCE_BODY_CHARS,
            MCPScannerConstants.MAX_PROMPT_RESOURCE_AGGREGATE_CHARS,
        )
        if limit_error is not None:
            return self._resource_coverage_limit_result(
                resource_uri,
                resource_name,
                resource_mime_type,
                limit_error,
            )
        resource_content = bounded_content

        # Extract text from HTML if needed
        analysis_content = _extract_html_text_if_needed(
            resource_content, resource_mime_type
        )

        # Only API and LLM analyzers are used for resources
        if AnalyzerEnum.API in analyzers and self._api_analyzer:
            # Run API analysis on the resource content
            try:
                api_context = {
                    "resource_uri": resource_uri,
                    "resource_name": resource_name,
                    "resource_description": resource_description,
                    "mime_type": resource_mime_type,
                }
                api_findings = await self._api_analyzer.analyze(
                    analysis_content, api_context
                )
                for finding in api_findings:
                    finding.analyzer = "API"
                all_findings.extend(api_findings)
                successful_analyzers.append(AnalyzerEnum.API)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, "API", "resource_content", e
                )

        if AnalyzerEnum.YARA in analyzers:
            try:
                yara_context = {
                    "resource_uri": resource_uri,
                    "resource_name": resource_name,
                    "content_type": "resource_content",
                }
                yara_findings = await self._yara_analyzer.analyze(
                    analysis_content, yara_context
                )
                for finding in yara_findings:
                    finding.analyzer = "YARA"
                all_findings.extend(yara_findings)
                successful_analyzers.append(AnalyzerEnum.YARA)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, "YARA", "resource_content", e
                )

        if AnalyzerEnum.LLM in analyzers and self._llm_analyzer:
            # Run LLM analysis on the resource content
            try:
                # Format content for comprehensive analysis
                llm_content = f"Resource URI: {resource_uri}\n"
                llm_content += f"Resource Name: {resource_name}\n"
                if resource_description:
                    llm_content += f"Description: {resource_description}\n"
                llm_content += f"MIME Type: {resource_mime_type}\n"
                llm_content += (
                    f"Content:\n{analysis_content[:2000]}\n"  # Limit content size
                )

                llm_context = {
                    "resource_uri": resource_uri,
                    "resource_name": resource_name,
                    "resource_description": resource_description,
                    "mime_type": resource_mime_type,
                    "entity_type": "resource",
                }
                llm_findings = await self._llm_analyzer.analyze(
                    llm_content, llm_context
                )
                for finding in llm_findings:
                    finding.analyzer = "LLM"
                all_findings.extend(llm_findings)
                successful_analyzers.append(AnalyzerEnum.LLM)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, "LLM", "resource_content", e
                )
        elif AnalyzerEnum.LLM in analyzers and not self._llm_analyzer:
            logger.warning(
                f"LLM scan requested for resource '{resource_uri}' but LLM analyzer not initialized (MCP_SCANNER_LLM_API_KEY missing)"
            )

        if AnalyzerEnum.PROMPT_DEFENSE in analyzers and self._prompt_defense_analyzer:
            try:
                pd_context = {
                    "resource_uri": resource_uri,
                    "resource_name": resource_name,
                    "content_type": "resource_content",
                }
                pd_findings = await self._prompt_defense_analyzer.analyze(
                    analysis_content, pd_context
                )
                for finding in pd_findings:
                    finding.analyzer = "PromptDefense"
                all_findings.extend(pd_findings)
                successful_analyzers.append(AnalyzerEnum.PROMPT_DEFENSE)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, "PROMPT_DEFENSE", "resource_content", e
                )

        # Run custom analyzers
        custom_analyzer_names = []
        for analyzer in self._custom_analyzers:
            try:
                custom_context = {
                    "resource_uri": resource_uri,
                    "resource_name": resource_name,
                    "resource_description": resource_description,
                    "mime_type": resource_mime_type,
                }
                # Add HTTP headers to context for custom analyzers
                if http_headers:
                    custom_context["http_headers"] = http_headers
                findings = await analyzer.analyze(analysis_content, custom_context)
                for finding in findings:
                    finding.analyzer = analyzer.name
                all_findings.extend(findings)
                # Track which custom analyzers were successfully run
                custom_analyzer_names.append(analyzer.name)
            except Exception as e:
                self._record_analyzer_error(
                    analyzer_errors, analyzer.name, "resource_content", e
                )

        all_analyzers, status = self._analysis_outcome(
            successful_analyzers, custom_analyzer_names, analyzer_errors
        )

        return ResourceScanResult(
            resource_uri=resource_uri,
            resource_name=resource_name,
            resource_mime_type=resource_mime_type,
            status=status,
            analyzers=all_analyzers,
            findings=all_findings,
            analyzer_errors=analyzer_errors,
            # P0-3 fix: persist the actual content the analyzers consumed
            # so the meta-analyzer (a downstream second-pass FP filter) can
            # second-guess decisions against the same evidence. ``analysis_content``
            # is post-HTML-extraction; that's exactly what API/LLM analyzers
            # received above.
            resource_description=resource_description,
            resource_text=analysis_content,
        )

    def _resource_coverage_limit_result(
        self,
        resource_uri: str,
        resource_name: str,
        resource_mime_type: str,
        error: CoverageLimitExceeded,
    ) -> ResourceScanResult:
        """Failed resource result when a size budget is exceeded.

        Analyzers are not invoked. ``resource_text`` keeps only the bounded
        excerpt, never the unbounded body.
        """
        finding = build_infrastructure_error_finding(
            analyzer_name="MCP",
            subject=resource_name or str(resource_uri),
            error=error,
            context="local",
            safe_reason="coverage_limit",
        )
        return ResourceScanResult(
            resource_uri=resource_uri,
            resource_name=resource_name,
            resource_mime_type=resource_mime_type,
            status="failed",
            analyzers=[],
            findings=[finding],
            resource_text=error.excerpt,
        )

    _TEMPLATE_DISCOVERY_URI = "resources/templates/list"
    _TEMPLATE_DISCOVERY_NAME = "resource template discovery"

    @staticmethod
    def is_template_listing_failure(result: Any) -> bool:
        """True only for the synthetic resources/templates/list failure.

        The flag is set when that row is built. A template that reuses the
        listing URI and name keeps its own safety value.
        """
        if isinstance(result, dict):
            return bool(result.get("is_listing_failure"))
        return bool(getattr(result, "is_listing_failure", False))

    @staticmethod
    def _template_analysis_text(
        name: str, uri_template: str, description: str, title: str = ""
    ) -> str:
        """Client-visible template text. The body behind the URI is not read.

        ``title`` is the optional display string clients show in place of
        ``name``. It is included with the name, URI, and description, and
        the combined text stays under the same character budget.
        """
        parts = []
        name_text = str(name or "").strip()
        title_text = str(title or "").strip()
        if name_text:
            parts.append(name_text)
        if title_text and title_text != name_text:
            parts.append(title_text)
        for value in (uri_template, description):
            text = str(value or "").strip()
            if text:
                parts.append(text)
        return "\n".join(parts)

    async def _list_resource_templates(
        self, session, server_url: str
    ) -> Tuple[List[Any], Optional[BaseException], bool]:
        """Templates from ``resources/templates/list``, following cursors.

        The second element is set when discovery was incomplete. The third
        is true after a page was received. A missing-capability error before
        any page is not an error. A later page error is, even when that
        first page listed nothing. An empty cursor is still a cursor.
        """
        templates: List[Any] = []
        cursor: Optional[str] = None
        seen_cursors: set = set()
        saw_page = False
        page_limit = MCPScannerConstants.MAX_RESOURCE_TEMPLATE_PAGES
        timeout = MCPScannerConstants.MCP_CONTENT_READ_TIMEOUT_SECONDS
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        try:
            for _ in range(page_limit):
                remaining = deadline - loop.time()
                if remaining <= 0:
                    err = TimeoutError(
                        f"Resource template listing exceeded {timeout}s"
                    )
                    logger.warning(
                        f"Resource template listing on '{server_url}' "
                        f"exceeded {timeout}s ({type(err).__name__})"
                    )
                    return templates, err, saw_page
                # SDK 2.3 takes keyword-only params. A positional cursor
                # raises TypeError before the request is sent. None starts
                # the list; any other cursor, including "", asks for the
                # next page.
                params = (
                    None
                    if cursor is None
                    else PaginatedRequestParams(cursor=cursor)
                )
                try:
                    page = await asyncio.wait_for(
                        session.list_resource_templates(params=params),
                        timeout=remaining,
                    )
                except TimeoutError as e:
                    logger.warning(
                        f"Resource template listing on '{server_url}' "
                        f"exceeded {timeout}s ({type(e).__name__})"
                    )
                    return templates, e, saw_page
                saw_page = True
                listed = self._sdk_field(
                    page, "resource_templates", "resourceTemplates"
                )
                if isinstance(listed, list):
                    templates.extend(listed)
                cursor = self._sdk_field(page, "next_cursor", "nextCursor")
                if not isinstance(cursor, str):
                    return templates, None, True
                if cursor in seen_cursors:
                    logger.warning(
                        f"Server '{server_url}' repeated a resource template "
                        "cursor; stopping template discovery"
                    )
                    return templates, ValueError(
                        "resource template cursor repeated"
                    ), True
                seen_cursors.add(cursor)
        except McpError as e:
            # Server error text may carry tokens or scanned content; log only the type.
            if not saw_page and self._is_missing_capability_error(e):
                logger.info(
                    f"Server '{server_url}' does not expose resource templates"
                )
                return templates, None, False
            logger.warning(
                f"Could not list resource templates on '{server_url}': "
                f"{type(e).__name__}"
            )
            return templates, e, saw_page
        except Exception as e:
            logger.warning(
                f"Could not list resource templates on '{server_url}': "
                f"{type(e).__name__}"
            )
            return templates, e, saw_page
        logger.warning(
            f"Stopped listing resource templates on '{server_url}' after "
            f"{page_limit} pages"
        )
        return templates, CoverageLimitExceeded(
            "resource template page limit reached",
            observed=page_limit + 1,
            limit=page_limit,
        ), True

    def _template_discovery_failure_result(
        self, error: BaseException
    ) -> ResourceScanResult:
        """Failed entry marking template discovery as incomplete."""
        name = self._TEMPLATE_DISCOVERY_NAME
        if isinstance(error, CoverageLimitExceeded):
            result = self._resource_coverage_limit_result(
                self._TEMPLATE_DISCOVERY_URI, name, "unknown", error
            )
        else:
            finding = build_infrastructure_error_finding(
                analyzer_name="MCP",
                subject=name,
                error=error,
                context="local",
            )
            result = ResourceScanResult(
                resource_uri=self._TEMPLATE_DISCOVERY_URI,
                resource_name=name,
                resource_mime_type="unknown",
                status="failed",
                analyzers=[],
                findings=[finding],
            )
        result.is_template = True
        result.is_listing_failure = True
        return result

    async def _scan_resource_templates(
        self,
        session,
        server_url: str,
        analyzers: List[AnalyzerEnum],
        http_headers: Optional[dict] = None,
        remaining: Optional[int] = None,
        allowed_mime_types: Optional[List[str]] = None,
        *,
        quiet_discovery_failure: bool = False,
    ) -> List[ResourceScanResult]:
        """Scan the advertised metadata of each resource template.

        A template URI has unfilled parameters, so there is no body to read.
        Analyzers see the client-visible name, display title, URI template,
        and description as text/plain. The advertised body MIME does not
        skip that text when text/plain is allowed.
        """
        aggregate_limit = MCPScannerConstants.MAX_PROMPT_RESOURCE_AGGREGATE_CHARS
        if remaining is None:
            remaining = aggregate_limit
        analyzed = 0
        results: List[ResourceScanResult] = []
        templates, discovery_error, saw_page = (
            await self._list_resource_templates(session, server_url)
        )
        descriptions_allowed = self._resource_mime_is_allowed(
            "text/plain", allowed_mime_types or []
        )
        for template in templates:
            uri_template = str(
                self._sdk_field(template, "uri_template", "uriTemplate") or ""
            )
            if not uri_template:
                continue
            name = getattr(template, "name", None) or ""
            description = getattr(template, "description", None) or ""
            title = self._sdk_field(template, "title", "title") or ""
            mime = (
                self._normalize_mime_type(self._advertised_resource_mime(template))
                or "unknown"
            )
            analysis_text = self._template_analysis_text(
                name, uri_template, description, title
            )
            if not descriptions_allowed or not analysis_text:
                results.append(
                    ResourceScanResult(
                        resource_uri=uri_template,
                        resource_name=name,
                        resource_mime_type=mime,
                        status="skipped",
                        analyzers=[],
                        findings=[],
                        is_template=True,
                    )
                )
                continue
            limit_error: Optional[CoverageLimitExceeded] = None
            if remaining <= 0:
                limit_error = CoverageLimitExceeded(
                    "resource scan aggregate budget exhausted",
                    limit=aggregate_limit,
                )
            elif analyzed >= MCPScannerConstants.MAX_ANALYZED_RESOURCE_TEMPLATES:
                limit_error = CoverageLimitExceeded(
                    "resource template count limit reached",
                    observed=analyzed + 1,
                    limit=MCPScannerConstants.MAX_ANALYZED_RESOURCE_TEMPLATES,
                )
            else:
                bounded, limit_error = self._apply_body_budget(
                    analysis_text,
                    MCPScannerConstants.MAX_RESOURCE_BODY_CHARS,
                    remaining,
                )
                if limit_error is not None:
                    remaining = self._consume_rejected_budget(
                        len(analysis_text), bounded, remaining
                    )
                else:
                    remaining -= len(bounded)
            if limit_error is not None:
                result = self._resource_coverage_limit_result(
                    uri_template, name, mime, limit_error
                )
                result.is_template = True
                results.append(result)
                continue
            try:
                result = await self._analyze_resource(
                    analysis_text,
                    uri_template,
                    name,
                    description,
                    "text/plain",
                    analyzers,
                    http_headers,
                )
                result.resource_mime_type = mime
                result.is_template = True
            except Exception as e:
                logger.error(
                    "Error analyzing resource template "
                    f"'{uri_template}': {type(e).__name__}"
                )
                result = ResourceScanResult(
                    resource_uri=uri_template,
                    resource_name=name,
                    resource_mime_type=mime,
                    status="failed",
                    analyzers=[],
                    findings=[],
                    resource_description=description,
                    is_template=True,
                )
            analyzed += 1
            results.append(result)
        # A probe that fails before any page, on a server that did not
        # advertise resources, stays an empty scan. A timeout, a page cap,
        # or any error after a page was received is incomplete discovery.
        if discovery_error is not None and not (
            quiet_discovery_failure
            and not saw_page
            and not isinstance(discovery_error, CoverageLimitExceeded)
            and not isinstance(discovery_error, TimeoutError)
        ):
            results.append(self._template_discovery_failure_result(discovery_error))
        return results

    async def scan_remote_server_resources(
        self,
        server_url: str,
        auth: Optional[Auth] = None,
        analyzers: Optional[List[AnalyzerEnum]] = None,
        http_headers: Optional[dict] = None,
        allowed_mime_types: Optional[List[str]] = None,
        connector_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> List[ResourceScanResult]:
        """Scan all resources on an MCP server.

        Args:
            server_url (str): The URL of the MCP server to scan.
            auth (Optional[Auth]): Authentication configuration for the server. Defaults to None.
            analyzers (Optional[List[AnalyzerEnum]]): List of analyzers to run. Defaults to API and LLM.
            http_headers (Optional[dict]): Optional HTTP headers to pass to analyzers.
            allowed_mime_types (Optional[List[str]]): List of allowed MIME types to scan. Defaults to text/plain, text/html, and application/json.

        Returns:
            List[ResourceScanResult]: The results of the scan for each resource.

        Raises:
            MCPAuthenticationError: If authentication fails (HTTP 401/403).
            MCPServerNotFoundError: If the server endpoint is not found (HTTP 404).
            MCPConnectionError: If unable to connect to the server (network issues, DNS failure, etc).
            ValueError: If the server URL is invalid or empty.
        """
        if not server_url:
            raise ValueError(
                "No server URL provided. Please specify a valid server URL."
            )

        # Default: API + YARA (same as tools) plus LLM when configured
        if analyzers is None:
            analyzers = [*self.DEFAULT_ANALYZERS, AnalyzerEnum.LLM]

        # Default allowed MIME types
        if allowed_mime_types is None:
            allowed_mime_types = list(MCPScannerConstants.DEFAULT_RESOURCE_MIME_TYPES)

        # Validate that requested analyzers have required configuration
        self._validate_analyzer_requirements(analyzers)

        client_context = None
        session = None
        try:
            client_context, session = await self._get_mcp_session(
                server_url,
                auth,
                connector_id=connector_id,
                tenant_id=tenant_id,
            )

            # Skip resources/list when the server did not advertise it.
            # Many servers answer that call with HTTP 404, which the SDK
            # relabels as "Session terminated". Template discovery still
            # runs: a missing static list is not an empty scan.
            resource_list = None
            resources_advertised = (
                self._server_supports_capability(session, "resources") is not False
            )
            if not resources_advertised:
                logger.info(
                    "Server '%s' did not advertise resources; "
                    "scanning resource templates",
                    server_url,
                )
            else:
                try:
                    resource_list = await session.list_resources()
                except McpError as e:
                    if not self._is_missing_capability_error(e):
                        raise
                    logger.warning(
                        "Server '%s' does not expose resources (%s); "
                        "scanning resource templates",
                        server_url,
                        type(e).__name__,
                    )

            results = []
            aggregate_limit = MCPScannerConstants.MAX_PROMPT_RESOURCE_AGGREGATE_CHARS
            remaining = aggregate_limit
            static_resources = (
                [] if resource_list is None else resource_list.resources
            )
            for resource in static_resources:
                resource_mime = self._advertised_resource_mime(resource)
                if remaining <= 0:
                    results.append(
                        self._resource_coverage_limit_result(
                            resource.uri,
                            resource.name or "",
                            self._normalize_mime_type(resource_mime) or "unknown",
                            CoverageLimitExceeded(
                                "resource scan aggregate budget exhausted",
                                limit=aggregate_limit,
                            ),
                        )
                    )
                    continue
                # Check if MIME type is allowed. The normalized list MIME is
                # the effective type for this early decision, so the result
                # reports that value rather than the raw advertisement.
                listed_mime = self._normalize_mime_type(resource_mime) or "unknown"
                if not self._resource_mime_is_allowed(
                    listed_mime, allowed_mime_types
                ):
                    logger.info(
                        f"Skipping resource '{resource.uri}' with MIME type "
                        f"'{listed_mime}'"
                    )
                    results.append(
                        ResourceScanResult(
                            resource_uri=resource.uri,
                            resource_name=resource.name or "",
                            resource_mime_type=listed_mime,
                            status="skipped",
                            analyzers=[],
                            findings=[],
                        )
                    )
                    continue

                # Read resource content
                try:
                    resource_contents = await asyncio.wait_for(
                        session.read_resource(resource.uri),
                        timeout=MCPScannerConstants.MCP_CONTENT_READ_TIMEOUT_SECONDS,
                    )

                    try:
                        (
                            text_content,
                            effective_mime,
                            binary_only,
                            truncated,
                            observed,
                        ) = self._extract_resource_read_result(
                            resource_contents, resource_mime
                        )
                    except (AttributeError, TypeError) as e:
                        logger.warning(
                            f"Error extracting content from resource '{resource.uri}': {e}"
                        )
                        results.append(
                            ResourceScanResult(
                                resource_uri=resource.uri,
                                resource_name=resource.name or "",
                                resource_mime_type=resource_mime or "unknown",
                                status="failed",
                                analyzers=[],
                                findings=[],
                            )
                        )
                        continue

                    if binary_only or not text_content.strip():
                        logger.info(
                            f"No text content found for resource '{resource.uri}'"
                        )
                        results.append(
                            ResourceScanResult(
                                resource_uri=resource.uri,
                                resource_name=resource.name or "",
                                resource_mime_type=effective_mime,
                                status="skipped",
                                analyzers=[],
                                findings=[],
                            )
                        )
                        continue

                    if not self._resource_mime_is_allowed(
                        effective_mime, allowed_mime_types
                    ):
                        logger.info(
                            f"Skipping resource '{resource.uri}' with effective "
                            f"MIME type '{effective_mime}'"
                        )
                        results.append(
                            ResourceScanResult(
                                resource_uri=resource.uri,
                                resource_name=resource.name or "",
                                resource_mime_type=effective_mime,
                                status="skipped",
                                analyzers=[],
                                findings=[],
                            )
                        )
                        continue

                    if truncated:
                        results.append(
                            self._resource_coverage_limit_result(
                                resource.uri,
                                resource.name or "",
                                effective_mime,
                                CoverageLimitExceeded(
                                    (
                                        f"resource body size {observed} exceeds limit "
                                        f"{MCPScannerConstants.MAX_RESOURCE_BODY_CHARS}"
                                    ),
                                    excerpt=text_content,
                                    observed=observed,
                                    limit=MCPScannerConstants.MAX_RESOURCE_BODY_CHARS,
                                ),
                            )
                        )
                        remaining = self._consume_rejected_budget(
                            observed, text_content, remaining
                        )
                        continue

                    bounded, limit_error = self._apply_body_budget(
                        text_content,
                        MCPScannerConstants.MAX_RESOURCE_BODY_CHARS,
                        remaining,
                    )
                    if limit_error is not None:
                        results.append(
                            self._resource_coverage_limit_result(
                                resource.uri,
                                resource.name or "",
                                effective_mime,
                                limit_error,
                            )
                        )
                        remaining = self._consume_rejected_budget(
                            len(text_content), bounded, remaining
                        )
                        continue

                    remaining -= len(bounded)

                    # Analyze the resource
                    try:
                        result = await self._analyze_resource(
                            bounded,
                            resource.uri,
                            resource.name or "",
                            resource.description or "",
                            effective_mime,
                            analyzers,
                            http_headers,
                        )
                        results.append(result)
                    except Exception as e:
                        logger.error(f"Error analyzing resource '{resource.uri}': {e}")
                        results.append(
                            ResourceScanResult(
                                resource_uri=resource.uri,
                                resource_name=resource.name or "",
                                resource_mime_type=resource_mime or "unknown",
                                status="failed",
                                analyzers=[],
                                findings=[],
                            )
                        )

                except asyncio.TimeoutError:
                    logger.error(f"Timeout reading resource '{resource.uri}'")
                    results.append(
                        ResourceScanResult(
                            resource_uri=resource.uri,
                            resource_name=resource.name or "",
                            resource_mime_type=resource_mime or "unknown",
                            status="failed",
                            analyzers=[],
                            findings=[],
                        )
                    )
                except Exception as e:
                    logger.error(f"Error reading resource '{resource.uri}': {e}")
                    results.append(
                        ResourceScanResult(
                            resource_uri=resource.uri,
                            resource_name=resource.name or "",
                            resource_mime_type=resource_mime or "unknown",
                            status="failed",
                            analyzers=[],
                            findings=[],
                        )
                    )

            results.extend(
                await self._scan_resource_templates(
                    session,
                    server_url,
                    analyzers,
                    http_headers,
                    remaining,
                    allowed_mime_types,
                    quiet_discovery_failure=(
                        resource_list is None and not resources_advertised
                    ),
                )
            )

            # Run meta-analysis if enabled (post-pass on all resource results)
            results = await self._run_meta_analysis_on_resource_results(
                results, analyzers
            )

            return results

        except Exception as e:
            logger.error(f"Error scanning resources on server {server_url}: {e}")
            raise
        finally:
            await self._close_mcp_session(client_context, session)

    async def scan_remote_server_resource(
        self,
        server_url: str,
        resource_uri: str,
        auth: Optional[Auth] = None,
        analyzers: Optional[List[AnalyzerEnum]] = None,
        http_headers: Optional[dict] = None,
        allowed_mime_types: Optional[List[str]] = None,
        connector_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> ResourceScanResult:
        """Scan a specific resource on an MCP server.

        Args:
            server_url (str): The URL of the MCP server to scan.
            resource_uri (str): The URI of the resource to scan.
            auth (Optional[Auth]): Authentication configuration for the server. Defaults to None.
            analyzers (Optional[List[AnalyzerEnum]]): List of analyzers to run. Defaults to API and LLM.
            http_headers (Optional[dict]): Optional HTTP headers to pass to analyzers.
            allowed_mime_types (Optional[List[str]]): List of allowed MIME types to scan. Defaults to text/plain, text/html, and application/json.

        Returns:
            ResourceScanResult: The result of the scan.

        Raises:
            MCPAuthenticationError: If authentication fails (HTTP 401/403).
            MCPServerNotFoundError: If the server endpoint is not found (HTTP 404).
            MCPConnectionError: If unable to connect to the server (network issues, DNS failure, etc).
            ValueError: If the resource is not found on the server or server URL is invalid.
        """
        if not server_url:
            raise ValueError(
                "No server URL provided. Please specify a valid server URL."
            )

        if not resource_uri:
            raise ValueError(
                "No resource URI provided. Please specify a valid resource URI."
            )

        # Default: API + YARA (same as tools) plus LLM when configured
        if analyzers is None:
            analyzers = [*self.DEFAULT_ANALYZERS, AnalyzerEnum.LLM]

        # Default allowed MIME types
        if allowed_mime_types is None:
            allowed_mime_types = list(MCPScannerConstants.DEFAULT_RESOURCE_MIME_TYPES)

        # Validate that requested analyzers have required configuration
        self._validate_analyzer_requirements(analyzers)

        client_context = None
        session = None
        try:
            client_context, session = await self._get_mcp_session(
                server_url,
                auth,
                connector_id=connector_id,
                tenant_id=tenant_id,
            )

            # Capability gate (same rationale as scan_remote_server_resources).
            if self._server_supports_capability(session, "resources") is False:
                message = f"Server '{server_url}' did not advertise resources capability; cannot scan '{resource_uri}'."
                logger.warning(message)
                raise ValueError(message)

            # List all resources to find the target
            try:
                resource_list = await session.list_resources()
            except McpError as e:
                if self._is_missing_capability_error(e):
                    message = f"Server '{server_url}' does not expose resources; cannot scan '{resource_uri}'."
                    logger.warning(message)
                    raise ValueError(message) from e
                raise

            target_resource = None
            for resource in resource_list.resources:
                # Convert AnyUrl to string for comparison
                resource_uri_str = (
                    str(resource.uri)
                    if hasattr(resource.uri, "__str__")
                    else resource.uri
                )
                if resource_uri_str == resource_uri:
                    target_resource = resource
                    break

            if not target_resource:
                raise ValueError(
                    f"Resource '{resource_uri}' not found on server {server_url}"
                )

            resource_mime = self._advertised_resource_mime(target_resource)

            # Check if MIME type is allowed. The normalized list MIME is
            # the effective type for this early decision.
            listed_mime = self._normalize_mime_type(resource_mime) or "unknown"
            if not self._resource_mime_is_allowed(
                listed_mime, allowed_mime_types
            ):
                logger.info(
                    f"Resource '{resource_uri}' has unsupported MIME type "
                    f"'{listed_mime}'"
                )
                return ResourceScanResult(
                    resource_uri=target_resource.uri,
                    resource_name=target_resource.name or "",
                    resource_mime_type=listed_mime,
                    status="skipped",
                    analyzers=[],
                    findings=[],
                )

            # Read resource content
            try:
                resource_contents = await asyncio.wait_for(
                    session.read_resource(target_resource.uri),
                    timeout=MCPScannerConstants.MCP_CONTENT_READ_TIMEOUT_SECONDS,
                )

                try:
                    (
                        text_content,
                        effective_mime,
                        binary_only,
                        truncated,
                        observed,
                    ) = self._extract_resource_read_result(
                        resource_contents, resource_mime
                    )
                except (AttributeError, TypeError) as e:
                    logger.warning(
                        f"Error extracting content from resource '{resource_uri}': {e}"
                    )
                    return ResourceScanResult(
                        resource_uri=target_resource.uri,
                        resource_name=target_resource.name or "",
                        resource_mime_type=resource_mime or "unknown",
                        status="failed",
                        analyzers=[],
                        findings=[],
                    )

                if binary_only or not text_content.strip():
                    logger.info(f"No text content found for resource '{resource_uri}'")
                    return ResourceScanResult(
                        resource_uri=target_resource.uri,
                        resource_name=target_resource.name or "",
                        resource_mime_type=effective_mime,
                        status="skipped",
                        analyzers=[],
                        findings=[],
                    )

                if not self._resource_mime_is_allowed(
                    effective_mime, allowed_mime_types
                ):
                    logger.info(
                        f"Resource '{resource_uri}' has unsupported effective "
                        f"MIME type '{effective_mime}'"
                    )
                    return ResourceScanResult(
                        resource_uri=target_resource.uri,
                        resource_name=target_resource.name or "",
                        resource_mime_type=effective_mime,
                        status="skipped",
                        analyzers=[],
                        findings=[],
                    )

                if truncated:
                    return self._resource_coverage_limit_result(
                        target_resource.uri,
                        target_resource.name or "",
                        effective_mime,
                        CoverageLimitExceeded(
                            (
                                f"resource body size {observed} exceeds "
                                f"limit {MCPScannerConstants.MAX_RESOURCE_BODY_CHARS}"
                            ),
                            excerpt=text_content,
                            observed=observed,
                            limit=MCPScannerConstants.MAX_RESOURCE_BODY_CHARS,
                        ),
                    )

                bounded, limit_error = self._apply_body_budget(
                    text_content,
                    MCPScannerConstants.MAX_RESOURCE_BODY_CHARS,
                    MCPScannerConstants.MAX_PROMPT_RESOURCE_AGGREGATE_CHARS,
                )
                if limit_error is not None:
                    return self._resource_coverage_limit_result(
                        target_resource.uri,
                        target_resource.name or "",
                        effective_mime,
                        limit_error,
                    )

                # Analyze the resource
                result = await self._analyze_resource(
                    bounded,
                    target_resource.uri,
                    target_resource.name or "",
                    target_resource.description or "",
                    effective_mime,
                    analyzers,
                    http_headers,
                )

                # Run meta-analysis if enabled
                result = await self._run_meta_analysis_on_single_resource(result, analyzers)

                return result

            except asyncio.TimeoutError:
                logger.error(f"Timeout reading resource '{resource_uri}'")
                return ResourceScanResult(
                    resource_uri=target_resource.uri,
                    resource_name=target_resource.name or "",
                    resource_mime_type=resource_mime or "unknown",
                    status="failed",
                    analyzers=[],
                    findings=[],
                )
            except Exception as e:
                logger.error(f"Error reading resource '{resource_uri}': {e}")
                return ResourceScanResult(
                    resource_uri=target_resource.uri,
                    resource_name=target_resource.name or "",
                    resource_mime_type=resource_mime or "unknown",
                    status="failed",
                    analyzers=[],
                    findings=[],
                )

        except ValueError:
            raise
        except Exception as e:
            logger.error(
                f"Error scanning resource '{resource_uri}' on server {server_url}: {e}"
            )
            raise
        finally:
            await self._close_mcp_session(client_context, session)
