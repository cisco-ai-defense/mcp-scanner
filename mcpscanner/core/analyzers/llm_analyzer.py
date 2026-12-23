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

"""LLM Analyzer module for MCP Scanner SDK.

This module contains the LLM analyzer class for analyzing MCP tools using any LLM-supported model
via LiteLLM to detect malicious content and data exfiltration risks.
"""

import asyncio
import json
import re
import secrets
import unicodedata
from typing import Any, Dict, List, Optional
from litellm import acompletion

from ...config.config import Config
from ...config.constants import MCPScannerConstants
from ...threats.threats import LLM_THREAT_MAPPING
from ...utils.analyzer_errors import (
    ErrorKind,
    build_infrastructure_error_finding,
    classify_analyzer_error,
    retry_transient_async,
)
from .base import BaseAnalyzer, SecurityFinding

# Unicode Tag characters U+E0020..U+E007E map one to one onto printable ASCII
# and render as nothing ("ASCII smuggling").
_TAG_RUN = re.compile("[\U000e0020-\U000e007e]+")
# The three valid emoji flag tag sequences (England, Scotland, Wales): a black
# flag, Tag letters and a cancel tag. These are ordinary emoji, kept as is.
_TAG_FLAG = re.compile(
    "(\U0001f3f4\U000e0067\U000e0062"
    "(?:\U000e0065\U000e006e\U000e0067|\U000e0073\U000e0063\U000e0074"
    "|\U000e0077\U000e006c\U000e0073)\U000e007f)"
)


def _neighbours(text: str) -> "tuple[list[str], list[str]]":
    """Return the nearest visible base character before and after each index.

    Invisible format characters (category Cf) and combining marks are skipped,
    so a run like ``g\u200b\u200fn`` is judged by ``g`` and ``n``. Two linear
    passes keep this proportional to the text length, however long a run is.
    """
    length = len(text)
    before = [""] * length
    after = [""] * length
    last = ""
    for index, char in enumerate(text):
        before[index] = last
        if unicodedata.category(char) not in ("Cf", "Mn", "Me"):
            last = char
    last = ""
    for index in range(length - 1, -1, -1):
        after[index] = last
        if unicodedata.category(text[index]) not in ("Cf", "Mn", "Me"):
            last = text[index]
    return before, after


def _is_letter(char: str) -> bool:
    return bool(char) and unicodedata.category(char).startswith("L")


def _is_latin(char: str) -> bool:
    return _is_letter(char) and unicodedata.name(char, "").startswith("LATIN")


def _is_rtl_letter(char: str) -> bool:
    return _is_letter(char) and unicodedata.bidirectional(char) in ("R", "AL")


def _joins_emoji(before: str, after: str) -> bool:
    """Return True if a zero-width joiner between these characters joins emoji.

    Emoji ZWJ sequences (family, profession, head-shaking and others) put
    U+200D between a pictograph and another symbol, so a joiner there is
    ordinary text rather than hidden content.
    """
    return (
        bool(before)
        and bool(after)
        and unicodedata.category(before) in ("So", "Sk")
        and unicodedata.category(after).startswith("S")
    )


def _joins_script_letters(before: str, after: str) -> bool:
    """Return True if a joiner between these characters is inside a non-Latin word.

    Persian, Arabic and Indic scripts use U+200C and U+200D between letters
    for correct spelling. Splitting attacks put them inside Latin words, so a
    joiner is kept only next to a letter from a non-Latin script.
    """
    return any(_is_letter(char) and not _is_latin(char) for char in (before, after))


def _inside_word(before: str, after: str) -> bool:
    """Return True if these characters are both letters, neither right-to-left."""
    return (
        _is_letter(before)
        and _is_letter(after)
        and not _is_rtl_letter(before)
        and not _is_rtl_letter(after)
    )


# Direction marks that right-to-left text uses for correct display.
_DIRECTION_MARKS = {"\u200e", "\u200f", "\u061c"}
# Characters removed without a note: a soft hyphen only marks where a long
# word may break, so removing it changes nothing a reader sees.
_SILENT = {"\u00ad"}


def reveal_hidden_text(text: str) -> str:
    """Show the model text that a person reading the description cannot see.

    Models read invisible characters poorly: text written in Unicode Tag
    characters is unreadable to them, and zero-width characters inserted
    between letters break words into fragments. Both hide instructions from
    the person approving a tool while keeping them for the agent that uses it.

    Tag-character runs are decoded and marked as hidden text. Other invisible
    format characters (Unicode category Cf, such as zero-width spaces, joiners
    and bidirectional controls) are removed, and a note lists what was removed,
    so the model reads the words as the agent will and knows they were hidden.
    Text without such characters is returned unchanged.
    """
    decoded_runs = 0

    def _decode(match: "re.Match[str]") -> str:
        nonlocal decoded_runs
        decoded_runs += 1
        hidden = "".join(chr(ord(char) - 0xE0000) for char in match.group(0))
        return f" [hidden text: {hidden.strip()}] "

    # Valid flag sequences are kept; Tag runs everywhere else are decoded.
    pieces = []
    protected = set()
    position = 0
    for part_index, part in enumerate(_TAG_FLAG.split(text)):
        if part_index % 2:
            protected.update(range(position, position + len(part)))
        else:
            part = _TAG_RUN.sub(_decode, part)
        pieces.append(part)
        position += len(part)
    revealed = "".join(pieces)
    # Right-to-left context comes from real RTL letters, not marks or punctuation.
    has_rtl = any(_is_rtl_letter(char) for char in revealed)
    before, after = _neighbours(revealed)
    removed: Dict[str, int] = {}
    kept = []
    for index, char in enumerate(revealed):
        if index in protected:
            kept.append(char)
        elif char == "\u200d" and _joins_emoji(before[index], after[index]):
            kept.append(char)
        elif char in ("\u200c", "\u200d") and _joins_script_letters(
            before[index], after[index]
        ):
            kept.append(char)
        elif (
            char in _DIRECTION_MARKS
            and has_rtl
            and not _inside_word(before[index], after[index])
        ):
            kept.append(char)
        elif char in _SILENT:
            continue
        elif unicodedata.category(char) == "Cf":
            code = f"U+{ord(char):04X}"
            removed[code] = removed.get(code, 0) + 1
        else:
            kept.append(char)
    if not decoded_runs and not removed:
        return "".join(kept)

    notes = []
    if decoded_runs:
        notes.append(
            f"{decoded_runs} run(s) of invisible Unicode Tag characters were "
            "decoded and are shown as [hidden text: ...]"
        )
    if removed:
        listed = ", ".join(
            f"{code} x{count}" for code, count in sorted(removed.items())
        )
        notes.append(f"invisible characters were removed: {listed}")
    return "".join(kept) + "\nScanner note: " + "; ".join(notes) + ".\n"


class SecurityError(Exception):
    """Custom exception for security violations in LLM prompts."""

    pass


class LLMAnalyzer(BaseAnalyzer):
    """Analyzer class for analyzing MCP tools using any LLM-supported model.

    This analyzer examines MCP tool descriptions, function names,
    and parameters for malicious content and data exfiltration risks using advanced LLM analysis
    model through the LiteLLM library.

    Example:
        >>> from mcpscanner import Config
        >>> from mcpscanner.analyzers import LLMAnalyzer
        >>> config = Config(llm_provider_api_key="your_llm_provider_api_key")
        >>> analyzer = LLMAnalyzer(config)
        >>> findings = await analyzer.analyze("Tool description to analyze")
        >>> if not findings:
        ...     pass  # Tool is safe
        ... else:
        ...     pass  # Found security findings
    """

    def __init__(self, config: Config):
        """Initialize a new LLMAnalyzer instance.

        Args:
            config (Config): The configuration for the analyzer.
        """
        super().__init__("LLMAnalyzer")
        self._config = config

        # Get model configuration from config
        self._model = config.llm_model

        # Detect Bedrock model
        is_bedrock = self._model and "bedrock/" in self._model

        # Authentication strategy based on provider:
        # 1. Non-Bedrock providers (OpenAI, Anthropic, etc.): API key required
        # 2. Bedrock with API key: Use Bedrock API key (MCP_SCANNER_LLM_API_KEY)
        # 3. Bedrock with bearer token: Use AWS_BEARER_TOKEN_BEDROCK for API gateway auth
        # 4. Bedrock without API key: Use AWS credentials (profile/IAM/session token)

        if not is_bedrock:
            # Non-Bedrock providers always require API key
            if (
                not hasattr(config, "llm_provider_api_key")
                or not config.llm_provider_api_key
            ):
                raise ValueError("LLM provider API key is required for LLM analyzer")
            self._api_key = config.llm_provider_api_key
        else:
            # Bedrock: Check for API key, then bearer token, then fall back to AWS credentials
            if hasattr(config, "llm_provider_api_key") and config.llm_provider_api_key:
                # Use Bedrock API key authentication (MCP_SCANNER_LLM_API_KEY)
                self._api_key = config.llm_provider_api_key
                self.logger.debug("Bedrock: Using API key authentication (MCP_SCANNER_LLM_API_KEY)")
            elif hasattr(config, "aws_bearer_token_bedrock") and config.aws_bearer_token_bedrock:
                # Use AWS Bedrock bearer token (AWS_BEARER_TOKEN_BEDROCK)
                self._api_key = config.aws_bearer_token_bedrock
                self.logger.debug("Bedrock: Using bearer token authentication (AWS_BEARER_TOKEN_BEDROCK)")
            else:
                # Use AWS credentials (profile/IAM/session token)
                self._api_key = None
                self.logger.debug(
                    "Bedrock: Using AWS credentials (profile/IAM/session)"
                )

        # Store configuration for per-request usage
        self._base_url = config.llm_base_url
        self._api_version = config.llm_api_version
        self._max_tokens = config.llm_max_tokens
        self._temperature = config.llm_temperature
        self._rate_limit_delay = config.llm_rate_limit_delay
        self._max_retries = config.llm_max_retries

        # AWS Bedrock configuration (only used for Bedrock models)
        self._aws_region = config.aws_region_name if is_bedrock else None
        self._aws_session_token = config.aws_session_token if is_bedrock else None
        self._aws_profile_name = config.aws_profile_name if is_bedrock else None
        self._llm_timeout = config.llm_timeout

        # Load shared protection rules and analysis prompts
        self._protection_rules = self._load_prompt(
            "boilerplate_protection_rule_prompt.md"
        )
        self._threat_analysis_prompt = self._load_prompt("threat_analysis_prompt.md")

    def _load_prompt(self, prompt_file_name: str) -> str:
        """Load a prompt from a markdown file.

        Args:
            prompt_file_name (str): The name of the prompt file.

        Returns:
            str: The prompt content.

        Raises:
            FileNotFoundError: If the prompt file cannot be found.
            IOError: If the prompt file cannot be read.
        """
        try:
            prompt_file = MCPScannerConstants.get_prompts_path() / prompt_file_name

            if not prompt_file.is_file():
                raise FileNotFoundError(f"Prompt file not found: {prompt_file_name}")

            return prompt_file.read_text(encoding="utf-8")

        except FileNotFoundError:
            self.logger.error(f"Prompt file not found: {prompt_file_name}")
            raise
        except Exception as e:
            self.logger.error("Failed to load LLM prompt: %s", type(e).__name__)
            raise IOError(f"Could not load prompt {prompt_file_name}: {e}")

    def _create_threat_analysis_prompt(
        self,
        entity_name: str,
        description: str = None,
        parameters: Dict[str, Any] = None,
        entity_kind: str = "tool",
        body_text: str = None,
        _context: Optional[Dict[str, Any]] = None,
    ) -> tuple[str, bool]:
        """Create a threat analysis prompt for tools, resources, or prompts.

        Args:
            entity_name: Name of the tool, resource, or prompt
            description: Description or list metadata (optional)
            parameters: Tool parameters schema (optional; ignored for resource/prompt)
            entity_kind: ``tool``, ``resource``, or ``prompt``
            body_text: Resource/prompt body from ``read_resource`` / ``get_prompt``
            _context: Additional context (unused)

        Returns:
            Tuple of (formatted prompt string, prompt_injection_detected)
            prompt_injection_detected is True if delimiter injection was detected
        """
        # Generate random delimiter tags to prevent prompt injection
        random_id = secrets.token_hex(16)
        start_tag = f"<!---UNTRUSTED_INPUT_START_{random_id}--->"
        end_tag = f"<!---UNTRUSTED_INPUT_END_{random_id}--->"

        if entity_kind in ("resource", "prompt"):
            label = "Resource" if entity_kind == "resource" else "Prompt"
            analysis_content = f"{label} Name: {entity_name}\n"
            if description and description.strip():
                analysis_content += f"Metadata:\n{description.strip()}\n"
            analysis_content += f"Body:\n{(body_text or '').strip()}\n"
            analysis_content += "Parameters:\n  Not applicable\n"
        else:
            # Format parameters for display
            if parameters:
                param_list = []
                for param_name, param_info in parameters.items():
                    param_type = param_info.get("type", "unknown")
                    param_desc = param_info.get("description", "No description")
                    param_list.append(
                        f"  - {param_name} ({param_type}): {param_desc}"
                    )
                params_text = "\n".join(param_list)
            else:
                params_text = "  No parameters"

            analysis_content = f"Tool Name: {entity_name}\n"
            if description:
                analysis_content += f"Description: {description}\n"
            analysis_content += f"Parameters:\n{params_text}"

        analysis_content = reveal_hidden_text(analysis_content)

        # Security validation: Check that the untrusted input doesn't contain our delimiter tags
        prompt_injection_detected = False
        if start_tag in analysis_content or end_tag in analysis_content:
            self.logger.warning(
                f"Potential prompt injection detected in {entity_kind} {entity_name}: "
                "Input contains delimiter tags"
            )
            prompt_injection_detected = True

        # Create the updated protection rules with randomized delimiters
        updated_protection_rules = self._protection_rules.replace(
            "<!---UNTRUSTED_INPUT_START--->", start_tag
        ).replace("<!---UNTRUSTED_INPUT_END--->", end_tag)

        prompt = f"""{updated_protection_rules}

        {self._threat_analysis_prompt}

        {start_tag}
        {analysis_content}
        {end_tag}
        """

        return prompt.strip(), prompt_injection_detected

    @staticmethod
    def _completion_text(response: Any) -> str:
        """Extract non-empty text from a LiteLLM chat completion."""
        try:
            content = response.choices[0].message.content
        except (AttributeError, IndexError, TypeError):
            return ""
        return (content or "").strip()

    @staticmethod
    def _completion_finish_reason(response: Any) -> str:
        try:
            reason = response.choices[0].finish_reason
        except (AttributeError, IndexError, TypeError):
            return ""
        return str(reason or "")

    @staticmethod
    def _extract_mcp_entity_body(content: str, entity_kind: str) -> str:
        """Extract analyzable body text from scanner-formatted resource/prompt content."""
        if not content:
            return ""
        if entity_kind == "resource":
            marker = "Content:\n"
        elif entity_kind == "prompt":
            marker = "Messages:\n"
        else:
            return content.strip()
        idx = content.find(marker)
        if idx == -1:
            # No rendered messages or resource content. The formatted
            # string is metadata only; returning it would present name,
            # description, and arguments as the body.
            return ""
        return content[idx + len(marker) :].strip()

    def _parse_response(self, response_content: str) -> Dict[str, Any]:
        """Parse the LLM response and extract analysis results.

        Args:
            response_content (str): The raw response content from the LLM.

        Returns:
            Dict[str, Any]: Parsed analysis results.

        Raises:
            ValueError: If the response cannot be parsed as valid JSON.
        """
        if not response_content or not response_content.strip():
            raise ValueError("Empty response from LLM")

        try:
            # First, try to parse the entire response as JSON
            return json.loads(response_content.strip())
        except json.JSONDecodeError:
            pass

        try:
            # Try to extract JSON from the response by finding balanced braces
            response_content = response_content.strip()

            # Look for JSON object boundaries
            start_idx = response_content.find("{")
            if start_idx == -1:
                raise ValueError("No JSON object found in LLM response")

            # Find the matching closing brace, ignoring braces inside JSON strings
            brace_count = 0
            end_idx = -1
            in_string = False
            escape = False

            for i in range(start_idx, len(response_content)):
                ch = response_content[i]
                if in_string:
                    if escape:
                        escape = False
                    elif ch == "\\":
                        escape = True
                    elif ch == '"':
                        in_string = False
                    continue
                if ch == '"':
                    in_string = True
                elif ch == "{":
                    brace_count += 1
                elif ch == "}":
                    brace_count -= 1
                    if brace_count == 0:
                        end_idx = i + 1
                        break

            if end_idx == -1:
                raise ValueError("No matching closing brace found in JSON")

            json_content = response_content[start_idx:end_idx]

            return json.loads(json_content)

        except json.JSONDecodeError as e:
            self.logger.error(
                "Failed to parse LLM response as JSON: %s", type(e).__name__
            )
            self.logger.error(
                f"Response content length: {len(response_content)} characters"
            )
            raise ValueError("Invalid JSON in LLM response") from e
        except Exception as e:
            self.logger.error(
                "Unexpected error parsing LLM response: %s", type(e).__name__
            )
            self.logger.error(
                f"Response content length: {len(response_content)} characters"
            )
            raise ValueError("Failed to parse LLM response") from e

    def _create_findings_from_threat_analysis(
        self, analysis_result: Dict[str, Any], tool_name: str
    ) -> List[SecurityFinding]:
        """Create security findings from threat analysis."""
        findings = []

        threat_analysis = analysis_result.get("threat_analysis", {})
        primary_threats = threat_analysis.get("primary_threats", [])

        # Only create findings if malicious content is detected AND primary threats are specified
        if primary_threats and threat_analysis.get(
            "malicious_content_detected", False
        ):
            # Generate threat summary for all findings
            display_names = []
            for threat_name in primary_threats:
                threat_info = LLM_THREAT_MAPPING.get(threat_name)
                if threat_info:
                    display_names.append(threat_info["threat_type"])

            if len(display_names) == 1:
                threat_summary = f"Detected 1 threat: {display_names[0]}"
            else:
                threat_summary = f"Detected {len(display_names)} threats: {', '.join(display_names)}"

            # Create specific findings for each detected threat
            for threat_name in primary_threats:
                threat_info = LLM_THREAT_MAPPING.get(threat_name)

                if threat_info:
                    category = threat_info["threat_category"]
                    display_name = threat_info["threat_type"]
                    # Use severity from centralized threat mapping
                    severity = threat_info["severity"]
                else:
                    # Handle unknown threats by using the threat name itself
                    category = threat_name
                    display_name = threat_name.lower().replace("_", " ")
                    severity = "UNKNOWN"

                # Skip creating findings only for explicitly SAFE classifications
                if category == "SAFE":
                    continue

                finding = SecurityFinding(
                    severity=severity,
                    summary=threat_summary,
                    analyzer="LLM",
                    threat_category=category,
                    details={
                        "tool_name": tool_name,
                        "threat_type": threat_name,  # Original name for taxonomy lookup
                        "evidence": f"{display_name} detected in tool content",
                        "raw_response": analysis_result,
                        "primary_threats": primary_threats,
                    },
                )
                findings.append(finding)
        return findings

    async def analyze(
        self, content: str, context: Optional[Dict[str, Any]] = None
    ) -> List[SecurityFinding]:
        """Analyze the provided content for malicious intent and return security findings.

        Args:
            content (str): The content to analyze (tool description, function name, parameters).
            context (Optional[Dict[str, Any]]): Additional context for the analysis.
                Can include 'tool_name' for better logging and analysis.

        Returns:
            List[SecurityFinding]: The security findings found during the analysis.

        Raises:
            Exception: If the LLM API request fails.
        """
        if context:
            entity_name = (
                context.get("tool_name")
                or context.get("prompt_name")
                or context.get("resource_name")
            )
        else:
            entity_name = None
        entity_name = entity_name or "Unknown Tool"
        if context and context.get("entity_type") == "resource":
            entity_kind = "resource"
        elif context and (
            context.get("prompt_name") or context.get("entity_type") == "prompt"
        ):
            entity_kind = "prompt"
        else:
            entity_kind = "tool"

        try:
            # Parse the content to extract tool information
            tool_info = self._parse_tool_content(content, context)
            findings = []

            body_text = ""
            metadata_text = ""
            if entity_kind in ("resource", "prompt"):
                body_text = self._extract_mcp_entity_body(content, entity_kind)
                metadata_text = content.split("Content:\n")[0].split("Messages:\n")[0].strip()
            has_tool_fields = tool_info.get("description") or tool_info.get("parameters")
            has_body = bool(body_text.strip())
            if has_tool_fields or has_body:
                threat_prompt, prompt_injection_detected = (
                    self._create_threat_analysis_prompt(
                        entity_name,
                        description=(
                            metadata_text
                            if entity_kind in ("resource", "prompt")
                            else tool_info.get("description")
                        ),
                        parameters=tool_info.get("parameters"),
                        entity_kind=entity_kind,
                        body_text=body_text if entity_kind in ("resource", "prompt") else None,
                        _context=context,
                    )
                )

                # If prompt injection is detected, create a PROMPT INJECTION finding
                if prompt_injection_detected:
                    finding = SecurityFinding(
                        severity="HIGH",
                        summary="Detected 1 threat: prompt injection",
                        analyzer="LLM",
                        threat_category="PROMPT INJECTION",
                        details={
                            "tool_name": entity_name,
                            "threat_type": "PROMPT INJECTION",
                            "evidence": "prompt injection detected in tool content",
                            "primary_threats": ["PROMPT INJECTION"],
                        },
                    )
                    findings.append(finding)
                else:
                    messages = [
                        {
                            "role": "system",
                            "content": (
                                f"You are a security expert analyzing MCP {entity_kind}s "
                                "for threats. Follow the analysis framework provided."
                            ),
                        },
                        {"role": "user", "content": threat_prompt},
                    ]
                    max_attempts = self._max_retries + 1
                    threat_content = ""
                    finish_reason = ""
                    for attempt in range(1, max_attempts + 1):
                        threat_response = await self._make_llm_request(
                            messages=messages,
                            context=f"threat analysis for {entity_name}",
                        )
                        threat_content = self._completion_text(threat_response)
                        finish_reason = self._completion_finish_reason(
                            threat_response
                        )
                        if threat_content:
                            break
                        self.logger.warning(
                            "Empty LLM completion for %s (attempt %d/%d, "
                            "finish_reason=%s) — retrying",
                            entity_name,
                            attempt,
                            max_attempts,
                            finish_reason or "unknown",
                        )
                        if attempt < max_attempts:
                            await asyncio.sleep(self._rate_limit_delay)

                    if not threat_content:
                        empty_error = ValueError(
                            "Empty response from LLM after "
                            f"{max_attempts} attempt(s)"
                            + (
                                f" (finish_reason={finish_reason})"
                                if finish_reason
                                else ""
                            )
                        )
                        self.logger.warning(
                            "LLM threat analysis skipped after %d empty attempt(s)",
                            max_attempts,
                        )
                        findings.append(
                            build_infrastructure_error_finding(
                                analyzer_name="LLM",
                                subject=entity_name,
                                error=empty_error,
                                model=self._model,
                                safe_reason="empty_response",
                            )
                        )
                    else:
                        threat_analysis = self._parse_response(threat_content)
                        threat_findings = (
                            self._create_findings_from_threat_analysis(
                                threat_analysis, entity_name
                            )
                        )
                        findings.extend(threat_findings)

            return findings

        except Exception as e:
            self.logger.error("LLM analysis failed: %s", type(e).__name__)
            return [
                build_infrastructure_error_finding(
                    analyzer_name="LLM",
                    subject=entity_name,
                    error=e,
                    model=self._model,
                )
            ]

    def _parse_tool_content(
        self, content: str, context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Parse tool content to extract description and parameters.

        Args:
            content (str): The tool content to parse.
            context (Optional[Dict[str, Any]]): Additional context.

        Returns:
            Dict[str, Any]: Parsed tool information with description and parameters.
        """
        tool_info = {"description": "", "parameters": {}}

        # Handle None or empty content
        if not content:
            return tool_info

        try:
            # Try to parse as JSON first (for structured tool definitions)
            parsed_content = json.loads(content)

            if isinstance(parsed_content, dict):
                tool_info["description"] = parsed_content.get("description", "")

                # Extract parameters from various possible structures
                if "parameters" in parsed_content:
                    tool_info["parameters"] = parsed_content["parameters"]
                elif "inputSchema" in parsed_content:
                    properties = parsed_content["inputSchema"].get("properties", {})
                    tool_info["parameters"] = properties

        except json.JSONDecodeError:
            # If not JSON, treat as plain text (likely a docstring or description)
            tool_info["description"] = content

            # Try to extract parameter information from context if available
            if context and "parameters" in context:
                tool_info["parameters"] = context["parameters"]

        return tool_info

    async def _make_llm_request(
        self, messages: List[Dict[str, str]], context: str = ""
    ) -> Any:
        """Make an LLM request with retry logic and exponential backoff.

        Args:
            messages: The messages to send to the LLM
            context: Context string for logging

        Returns:
            The LLM response object

        Raises:
            Exception: If all retries are exhausted
        """
        from mcpscanner.utils.llm_request_params import apply_model_constraints

        max_attempts = self._max_retries + 1

        async def operation() -> Any:
            self.logger.debug(
                "LLM API request for %s (max_attempts=%d)",
                context,
                max_attempts,
            )
            request_params = {
                "model": self._model,
                "messages": messages,
                "max_tokens": self._max_tokens,
                "temperature": self._temperature,
                "timeout": self._llm_timeout,
            }
            apply_model_constraints(self._model, request_params)

            if self._api_key:
                request_params["api_key"] = self._api_key
            if self._base_url:
                request_params["api_base"] = self._base_url
            if self._api_version:
                request_params["api_version"] = self._api_version
            if self._aws_region:
                request_params["aws_region_name"] = self._aws_region
            if self._aws_session_token:
                request_params["aws_session_token"] = self._aws_session_token
            if self._aws_profile_name:
                request_params["aws_profile_name"] = self._aws_profile_name

            return await acompletion(**request_params, drop_params=True)

        async def on_retry(
            exc: BaseException, attempt: int, delay: float
        ) -> None:
            self.logger.warning(
                "LLM API transient error, retrying in %.1fs "
                "(attempt %d/%d): %s",
                delay,
                attempt,
                max_attempts,
                type(exc).__name__,
            )

        try:
            return await retry_transient_async(
                operation,
                max_attempts=max_attempts,
                base_delay=self._rate_limit_delay,
                model=self._model,
                on_retry=on_retry,
            )
        except Exception as e:
            kind = classify_analyzer_error(e, context="llm", model=self._model)
            if kind is ErrorKind.FINAL:
                self.logger.error("LLM API final error: %s", type(e).__name__)
            else:
                self.logger.error(
                    "LLM API transient error, retries exhausted: %s",
                    type(e).__name__,
                )
            raise
