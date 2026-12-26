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

"""Alignment Response Validator for Semantic Verification.

This module validates and parses LLM responses from semantic alignment verification queries.

The validator:
- Parses JSON responses from LLM
- Validates response schema and required fields
- Creates SecurityFinding objects for mismatches
- Handles parsing errors gracefully
"""

import json
import logging
import re
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from ...base import SecurityFinding
from .....threats.threats import ThreatMapping
from .....utils.log_format import truncate
from ....static_analysis.context_extractor import FunctionContext
from ....static_analysis.taint.patterns import TAINT_PATTERNS
from .json_utils import parse_json_from_llm


# Internal sentinel key used on per-item batch results to signal that
# the LLM did *not* successfully analyse the corresponding function
# (short-padding, non-dict item, missing field, or malformed mismatch).
# The orchestrator routes any slot carrying this key to
# ``errored_function_names`` instead of ``no_mismatch``.
#
# It MUST NOT survive on an LLM-supplied dict: a model could otherwise
# coerce its own clean responses into the "errored" bucket simply by
# emitting ``"_unanalysed": true``. ``validate()`` and ``_validate_items``
# both strip this key from every passthrough item via
# :func:`_strip_unanalysed`.
#
# Cross-module callers should prefer :func:`is_unanalysed` over reading
# the raw key so we can swap implementations later without churning
# every consumer.
_UNANALYSED_KEY = "_unanalysed"


def _unanalysed_sentinel() -> Dict[str, Any]:
    """Return a fresh per-slot sentinel marking a non-analysed function."""
    return {"mismatch_detected": False, _UNANALYSED_KEY: True}


def is_unanalysed(result: Any) -> bool:
    """Return True iff ``result`` is a sentinel from
    :func:`_unanalysed_sentinel` (or otherwise carries the internal
    sentinel key). Safe to call on arbitrary objects."""
    return isinstance(result, dict) and bool(result.get(_UNANALYSED_KEY))


# The alignment prompt asks the model to declare which class a finding
# belongs to, so that "an MCP parameter reaches a shell" (reachability)
# is never conflated with "the author hid a backdoor" (intent).
FINDING_CLASS_MALICIOUS = "MALICIOUS_BEHAVIOR"
FINDING_CLASS_CAPABILITY = "CAPABILITY_RISK"
FINDING_CLASS_DOCUMENTATION = "DOCUMENTATION_MISMATCH"
FINDING_CLASS_UNSPECIFIED = "UNSPECIFIED"

_VALID_FINDING_CLASSES = frozenset(
    {
        FINDING_CLASS_MALICIOUS,
        FINDING_CLASS_CAPABILITY,
        FINDING_CLASS_DOCUMENTATION,
    }
)


def normalize_finding_class(value: Any) -> str:
    """Coerce an LLM-supplied ``finding_class`` to a known value.

    Anything absent or unrecognised becomes ``UNSPECIFIED`` rather than
    defaulting to a security class: a missing declaration is not evidence
    of intent, and inventing one would put words in the model's mouth.
    ``UNSPECIFIED`` is ours, never accepted from the model.
    """
    if not isinstance(value, str):
        return FINDING_CLASS_UNSPECIFIED
    candidate = value.strip().upper().replace("-", "_").replace(" ", "_")
    if candidate in _VALID_FINDING_CLASSES:
        return candidate
    return FINDING_CLASS_UNSPECIFIED


def _normalize_call_name(value: str) -> str:
    """Normalize a call/sink name by stripping whitespace and call arguments."""
    name = value.strip()
    if "(" in name:
        name = name.split("(", 1)[0].strip()
    return name.lower()


def _build_known_external_sinks() -> Set[str]:
    """Build normalized sink names from the repo's taint pattern catalog.

    Used only as a fallback when a flow dict marks ``reaches_external=True``
    without an explicit per-call ``external_calls`` list.
    """
    sinks: Set[str] = set()
    for category_map in (
        TAINT_PATTERNS.COMMAND_SINKS,
        TAINT_PATTERNS.SQL_SINKS,
        TAINT_PATTERNS.EVAL_SINKS,
        TAINT_PATTERNS.FILE_SINKS,
        TAINT_PATTERNS.NETWORK_SINKS,
        TAINT_PATTERNS.DESERIALIZATION_SINKS,
    ):
        for lang_sinks in category_map.values():
            for sink in lang_sinks:
                norm = sink.replace("::", ".").replace("->", ".").strip().lower()
                if norm:
                    sinks.add(norm)
    return sinks


_KNOWN_EXTERNAL_SINKS = frozenset(_build_known_external_sinks())


def _extract_local_bindings(func_context: FunctionContext) -> Set[str]:
    """Return lowercased parameter and local-variable names bound in the handler."""
    bound: Set[str] = set()

    params = getattr(func_context, "parameters", None)
    if isinstance(params, (list, tuple, set)):
        for param in params:
            if isinstance(param, str) and param.strip():
                bound.add(param.strip().lower())
            elif isinstance(param, dict):
                name = param.get("name")
                if isinstance(name, str) and name.strip():
                    bound.add(name.strip().lower())

    assignments = getattr(func_context, "assignments", None)
    if isinstance(assignments, (list, tuple, set)):
        for assign in assignments:
            if isinstance(assign, dict):
                name = (
                    assign.get("variable")
                    or assign.get("target")
                    or assign.get("name")
                )
                if isinstance(name, str) and name.strip():
                    bound.add(name.strip().lower())

    return bound


def _extract_namespace_aliases(func_context: FunctionContext) -> Dict[str, str]:
    """Extract unshadowed module namespace aliases from ``func_context.imports``.

    Supports JS/TS (``import * as disk from "fs"``,
    ``const disk = require("fs")``) and Python (``import subprocess as sp``).
    Aliases rebound by a handler parameter or local assignment are skipped.
    """
    aliases: Dict[str, str] = {}
    imports = getattr(func_context, "imports", None)
    if not isinstance(imports, (list, tuple, set)):
        return aliases

    shadowed = _extract_local_bindings(func_context)

    js_ns = re.compile(
        r"""import\s+\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s+["']([^"']+)["']"""
    )
    js_req = re.compile(
        r"""(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*["']([^"']+)["']\s*\)"""
    )
    py_alias = re.compile(
        r"""^\s*import\s+([A-Za-z_][\w.]*)\s+as\s+([A-Za-z_]\w*)\b"""
    )

    for entry in imports:
        if not isinstance(entry, str):
            continue
        m = js_ns.search(entry)
        if m:
            alias = m.group(1).lower()
            if alias not in shadowed:
                aliases[alias] = m.group(2).removeprefix("node:").lower()
            continue
        m = js_req.search(entry)
        if m:
            alias = m.group(1).lower()
            if alias not in shadowed:
                aliases[alias] = m.group(2).removeprefix("node:").lower()
            continue
        m = py_alias.search(entry)
        if m:
            alias = m.group(2).lower()
            if alias not in shadowed:
                aliases[alias] = m.group(1).lower()
    return aliases


def _is_known_external_sink(
    call_name: str,
    aliases: Optional[Dict[str, str]] = None,
) -> bool:
    """Return True if ``call_name`` matches a known external/dangerous sink.

    Matches exact normalized names or dotted-suffix boundaries (resolving
    namespace import aliases when provided) so benign calls like
    ``logger.info`` or ``unrelated.readFileSync`` are not treated as sinks.
    """
    norm = call_name.replace("::", ".").replace("->", ".").strip().lower()
    if not norm:
        return False

    candidates = [norm]
    if aliases and "." in norm:
        root, rest = norm.split(".", 1)
        if root in aliases:
            candidates.append(f"{aliases[root]}.{rest}")

    for candidate in candidates:
        if candidate in _KNOWN_EXTERNAL_SINKS:
            return True
        if "." in candidate:
            if any(
                candidate.endswith("." + sink) for sink in _KNOWN_EXTERNAL_SINKS
            ):
                return True
        elif any(
            sink.rsplit(".", 1)[-1] == candidate for sink in _KNOWN_EXTERNAL_SINKS
        ):
            return True
    return False


def _normalize_external_calls(
    flow: Dict[str, Any],
    aliases: Optional[Dict[str, str]] = None,
) -> Set[str]:
    """Extract normalized external sink call names from a single flow dict.

    When ``external_calls`` is explicitly present, trust only that
    producer-verified list (fail closed if empty). Otherwise fall back to
    filtering ``reaches_calls`` through :func:`_is_known_external_sink`
    (preserving the actual call spelling for evidence matching).
    """
    if "external_calls" in flow:
        raw_external = flow.get("external_calls")
        if not isinstance(raw_external, (list, tuple, set)):
            return set()
        return {
            norm
            for c in raw_external
            if isinstance(c, str) and (norm := _normalize_call_name(c))
        }

    raw_calls = flow.get("reaches_calls")
    if not isinstance(raw_calls, (list, tuple, set)):
        return set()
    return {
        norm
        for c in raw_calls
        if isinstance(c, str)
        and (norm := _normalize_call_name(c))
        and _is_known_external_sink(norm, aliases=aliases)
    }


def _extract_external_param_flows(
    func_context: FunctionContext,
) -> Dict[str, Set[str]]:
    """Return ``{param_name: {normalized_sink_call, ...}}`` for deterministic
    MCP parameter flows that reach an external/dangerous sink.

    Reads ``func_context.parameter_flows`` (supporting both ``parameter``
    from Python ``ContextExtractor`` and ``parameter_name`` from
    ``NativeAnalyzer``) and falls back to
    ``func_context.dataflow_summary["param_flows"]`` when ``parameter_flows``
    is absent or empty.
    """
    external_flows: Dict[str, Set[str]] = {}
    aliases = _extract_namespace_aliases(func_context)

    raw_flows = getattr(func_context, "parameter_flows", None)
    if isinstance(raw_flows, list) and raw_flows:
        for flow in raw_flows:
            if not isinstance(flow, dict) or flow.get("reaches_external") is not True:
                continue
            param = flow.get("parameter_name") or flow.get("parameter")
            if not isinstance(param, str) or not param.strip():
                continue
            calls = _normalize_external_calls(flow, aliases=aliases)
            if calls:
                external_flows.setdefault(param.strip(), set()).update(calls)
        return external_flows

    summary = getattr(func_context, "dataflow_summary", None)
    if isinstance(summary, dict):
        param_flows = summary.get("param_flows")
        if isinstance(param_flows, dict):
            for param, info in param_flows.items():
                if (
                    not isinstance(param, str)
                    or not param.strip()
                    or not isinstance(info, dict)
                    or info.get("reaches_external") is not True
                ):
                    continue
                calls = _normalize_external_calls(info, aliases=aliases)
                if calls:
                    external_flows.setdefault(param.strip(), set()).update(calls)

    return external_flows


def _find_call_spans(text: str, call_name: str) -> List[Tuple[int, int]]:
    """Return ``(start, end)`` spans where ``call_name`` appears as a complete
    call token, rejecting qualified-name continuations like
    ``subprocess.run.capture`` while keeping ``(``, whitespace, and sentence
    punctuation (including a terminal period)."""
    pattern = rf"(?<![A-Za-z0-9_.]){re.escape(call_name)}(?![A-Za-z0-9_]|\.[A-Za-z_])"
    return [m.span() for m in re.finditer(pattern, text, flags=re.IGNORECASE)]


def _mentions_param_outside_spans(
    text: str,
    param_name: str,
    excluded_spans: Sequence[Tuple[int, int]],
) -> bool:
    """Return True if ``param_name`` appears as a whole identifier outside
    every ``(start, end)`` span in ``excluded_spans``."""
    pattern = rf"(?<![A-Za-z0-9_]){re.escape(param_name)}(?![A-Za-z0-9_])"
    for match in re.finditer(pattern, text):
        m_start, m_end = match.span()
        if not any(s <= m_start and m_end <= e for s, e in excluded_spans):
            return True
    return False


def validate_capability_risk_evidence(
    analysis: Any,
    func_context: Optional[FunctionContext] = None,
) -> Tuple[bool, str]:
    """Validate that a ``CAPABILITY_RISK`` mismatch is backed by evidence.

    Non-``CAPABILITY_RISK`` results and clean results (``mismatch_detected``
    is falsy) always pass this check. For ``CAPABILITY_RISK`` mismatches:

    - ``dataflow_evidence`` must be either a non-empty string or a dict with
      non-empty string ``parameter`` and ``sink`` fields.
    - When ``func_context`` is provided, the evidence must tie a specific MCP
      parameter to a sink call recorded in that same parameter's deterministic
      external flow (``reaches_external=True`` and non-empty
      ``reaches_calls``). Prose mentioning a sink without parameter
      reachability is rejected.

    Returns:
        ``(is_valid, reason)`` where ``reason`` is empty when valid.
    """
    if not isinstance(analysis, dict) or not analysis.get("mismatch_detected"):
        return True, ""

    if normalize_finding_class(analysis.get("finding_class")) != FINDING_CLASS_CAPABILITY:
        return True, ""

    evidence = analysis.get("dataflow_evidence")
    if isinstance(evidence, dict):
        param = evidence.get("parameter")
        sink = evidence.get("sink")
        if not isinstance(param, str) or not param.strip():
            return False, "missing_structured_parameter"
        if not isinstance(sink, str) or not sink.strip():
            return False, "missing_structured_sink"
        norm_param = param.strip()
        norm_sink = _normalize_call_name(sink)
        if not norm_sink:
            return False, "missing_structured_sink"
        if func_context is None:
            return True, ""
        external_flows = _extract_external_param_flows(func_context)
        if not external_flows:
            return False, "no_deterministic_external_parameter_flow"
        if norm_param not in external_flows:
            return False, "parameter_not_externally_reachable"
        if norm_sink not in external_flows[norm_param]:
            return False, "sink_not_in_parameter_flow"
        return True, ""

    if isinstance(evidence, str):
        stripped = evidence.strip()
        if not stripped:
            return False, "empty_dataflow_evidence"
        if func_context is None:
            return True, ""
        external_flows = _extract_external_param_flows(func_context)
        if not external_flows:
            return False, "no_deterministic_external_parameter_flow"
        for param_name, calls in external_flows.items():
            for call in calls:
                call_spans = _find_call_spans(stripped, call)
                if call_spans and _mentions_param_outside_spans(
                    stripped, param_name, call_spans
                ):
                    return True, ""
        return False, "evidence_missing_supported_param_to_sink_path"

    return False, "missing_or_invalid_dataflow_evidence"


class AlignmentResponseValidator:
    """Validates alignment verification responses from LLM.

    Ensures LLM responses are properly formatted JSON with required
    alignment check fields and converts them to SecurityFindings.
    """

    def __init__(self):
        """Initialize the alignment response validator."""
        self.logger = logging.getLogger(__name__)

    def _strip_unanalysed(
        self, item: Dict[str, Any], *, context: str, idx: int = -1
    ) -> Dict[str, Any]:
        """Return ``item`` with any adversarial ``_unanalysed`` key
        removed. Per-call site emits a DEBUG breadcrumb; aggregation
        into one WARNING is the caller's responsibility.

        Args:
            item: LLM-supplied dict (mutated copy returned; original
                is never modified).
            context: Free-form label for log breadcrumbs (e.g.
                ``"single"`` or ``"batch"``).
            idx: Batch index, or ``-1`` for single-shot.

        Returns:
            ``item`` unchanged if the sentinel is absent, else a fresh
            dict with the sentinel removed.
        """
        if _UNANALYSED_KEY not in item:
            return item
        self.logger.debug(
            "validator %s llm_supplied_sentinel idx=%d -- stripping '%s'",
            context,
            idx,
            _UNANALYSED_KEY,
        )
        return {k: v for k, v in item.items() if k != _UNANALYSED_KEY}

    def validate(
        self,
        response: str,
        func_context: Optional[FunctionContext] = None,
    ) -> Optional[Dict[str, Any]]:
        """Parse and validate alignment check response.

        Args:
            response: JSON response from LLM
            func_context: Optional function context used to verify
                ``CAPABILITY_RISK`` claims against deterministic parameter flows

        Returns:
            Parsed alignment check result or None if invalid
        """
        response_length = len(response) if response else 0
        if not response or not response.strip():
            self.logger.warning(
                "validator empty_response response_length=%d", response_length
            )
            return None

        try:
            data = parse_json_from_llm(response)

            if data is None:
                self.logger.warning(
                    "validator invalid_json response_length=%d", response_length
                )
                self.logger.debug(
                    "validator raw_response_prefix=%r", response[:500]
                )
                return None

            # Validate it's a dictionary
            if not isinstance(data, dict):
                self.logger.warning(
                    "validator not_a_json_object response_length=%d got_type=%s",
                    response_length,
                    type(data).__name__,
                )
                return None

            if not self._has_required_fields(data):
                keys = sorted(data.keys())
                if len(keys) > 25:
                    keys = keys[:25] + ["...(truncated)"]
                self.logger.warning(
                    "validator missing_required_fields response_length=%d keys=%s",
                    response_length,
                    keys,
                )
                return None

            evidence_ok, evidence_reason = validate_capability_risk_evidence(
                data, func_context
            )
            if not evidence_ok:
                self.logger.warning(
                    "validator single capability_risk_unsupported_evidence "
                    "reason=%s function=%s",
                    evidence_reason,
                    getattr(func_context, "name", "<unknown>")
                    if func_context is not None
                    else "<none>",
                )
                return None

            # Defence in depth: the LLM must not be able to inject our
            # private sentinel into a single-shot result. Same rule
            # applies in ``_validate_items``.
            stripped = _UNANALYSED_KEY in data
            data = self._strip_unanalysed(data, context="single")
            if stripped:
                self.logger.warning(
                    "validator single llm_supplied_sentinel stripped=1 "
                    "-- adversarial '%s' key removed from single-shot result",
                    _UNANALYSED_KEY,
                )

            self.logger.debug(
                "validator ok response_length=%d mismatch_detected=%s threat_name=%s",
                response_length,
                data.get("mismatch_detected"),
                data.get("threat_name", "<unset>"),
            )
            return data

        except Exception as e:
            self.logger.error(
                "validator unexpected_error response_length=%d error_type=%s error=%s",
                response_length,
                type(e).__name__,
                truncate(e),
            )
            return None

    def _has_required_fields(self, data: Dict[str, Any]) -> bool:
        """Check if response has all required alignment check fields.

        Args:
            data: Parsed JSON response

        Returns:
            True if all required fields present
        """
        required_fields = ["mismatch_detected"]

        # Check required fields
        if not all(field in data for field in required_fields):
            return False

        # If mismatch detected, check for additional required fields
        # Note: severity is no longer required from LLM - it's determined by threat classification system
        # threat_name is required because downstream uses it to map severity and taxonomy
        if data.get("mismatch_detected"):
            mismatch_required = ["threat_name", "summary"]
            if not all(field in data for field in mismatch_required):
                return False

        return True

    def create_security_finding(
        self, analysis: Dict[str, Any], func_context: FunctionContext
    ) -> SecurityFinding:
        """Create SecurityFinding from alignment check result.

        Args:
            analysis: Validated alignment check result from LLM
            func_context: Function context that was analyzed

        Returns:
            SecurityFinding object
        """
        # Use severity from centralized threat mapping only
        threat_name = analysis.get("threat_name", "").upper()
        try:
            threat_info = ThreatMapping.get_threat_mapping("behavioral", threat_name)
            severity = threat_info["severity"]
        except (ValueError, KeyError):
            severity = "UNKNOWN"

        # Format threat summary to show comparison: Claims vs Reality
        description_claims = analysis.get("description_claims", "")
        actual_behavior = analysis.get("actual_behavior", "")

        # Include line number in the summary for easy reference
        line_info = f"Line {func_context.line_number}: "

        if description_claims and actual_behavior:
            threat_summary = f"{line_info}Description claims: '{description_claims}' | Actual behavior: {actual_behavior}"
        else:
            # Fallback to security implications if comparison fields are missing
            threat_summary = f"{line_info}{analysis.get('security_implications', f'Mismatch detected in {func_context.name}')}"

        # If summary provided directly, use that
        if "summary" in analysis:
            threat_summary = f"{line_info}{analysis['summary']}"

        finding = SecurityFinding(
            severity=severity,
            summary=threat_summary,
            analyzer="Behavioural",
            threat_category="DESCRIPTION_MISMATCH",
            details={
                "function_name": func_context.name,
                "decorator_type": (
                    func_context.decorator_types[0]
                    if func_context.decorator_types
                    else "unknown"
                ),
                "line_number": func_context.line_number,
                "finding_class": normalize_finding_class(analysis.get("finding_class")),
                "mismatch_type": analysis.get("mismatch_type"),
                "description_claims": description_claims,
                "actual_behavior": actual_behavior,
                "security_implications": analysis.get("security_implications"),
                "confidence": analysis.get("confidence"),
                "dataflow_evidence": analysis.get("dataflow_evidence"),
                "parameter_flows": func_context.parameter_flows,
            },
        )

        return finding

    def validate_batch(
        self,
        response: str,
        expected_count: int,
        func_contexts: Optional[Sequence[FunctionContext]] = None,
    ) -> Optional[List[Dict[str, Any]]]:
        """Parse and validate batched alignment check response.

        Args:
            response: JSON array response from LLM
            expected_count: Expected number of function results
            func_contexts: Optional per-slot function contexts used to verify
                ``CAPABILITY_RISK`` claims against deterministic parameter flows

        Returns:
            List of parsed alignment check results or None if invalid
        """
        response_length = len(response) if response else 0
        if not response or not response.strip():
            self.logger.warning(
                "validator batch empty_response response_length=%d expected_count=%d",
                response_length,
                expected_count,
            )
            return None

        try:
            data = self._parse_batch_payload(response)
            if data is None:
                data = self._extract_json_array_from_markdown(response)
            if data is None:
                self.logger.warning(
                    "validator batch unparseable response_length=%d expected_count=%d",
                    response_length,
                    expected_count,
                )
                return None

        except json.JSONDecodeError as e:
            self.logger.warning(
                "validator batch invalid_json response_length=%d expected_count=%d "
                "error=%s -- trying markdown fallback",
                response_length,
                expected_count,
                truncate(e),
            )
            data = self._extract_json_array_from_markdown(response)
            if data is None:
                self.logger.warning(
                    "validator batch markdown_fallback_failed response_length=%d "
                    "expected_count=%d",
                    response_length,
                    expected_count,
                )
                return None
        except Exception as e:
            self.logger.error(
                "validator batch unexpected_error response_length=%d expected_count=%d "
                "error_type=%s error=%s",
                response_length,
                expected_count,
                type(e).__name__,
                truncate(e),
            )
            return None

        return self._validate_items(
            data, expected_count, response_length, func_contexts=func_contexts
        )

    @staticmethod
    def _coerce_batch_list(data: Any) -> Optional[List[Any]]:
        """Normalize batch LLM payloads to a list of per-function results.

        Accepts a bare JSON array (legacy) or a json_object-mode wrapper
        such as ``{"results": [...]}`` that Bedrock returns when
        ``response_format={"type": "json_object"}`` is enabled.
        """
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            for key in ("results", "analyses", "functions"):
                value = data.get(key)
                if isinstance(value, list):
                    return value
        return None

    def _parse_batch_payload(self, response: str) -> Optional[List[Any]]:
        """Parse a batch response string into a list of result dicts."""
        response_length = len(response) if response else 0
        parsed = parse_json_from_llm(response)
        if parsed is None:
            try:
                parsed = json.loads(response)
            except json.JSONDecodeError:
                return None

        data = self._coerce_batch_list(parsed)
        if data is not None:
            return data

        if isinstance(parsed, dict):
            self.logger.warning(
                "validator batch not_a_json_array got_type=dict response_length=%d "
                "keys=%s",
                response_length,
                sorted(parsed.keys())[:10],
            )
        else:
            self.logger.warning(
                "validator batch not_a_json_array got_type=%s response_length=%d",
                type(parsed).__name__,
                response_length,
            )
        return None

    def _validate_items(
        self,
        data: List[Any],
        expected_count: int,
        response_length: int,
        func_contexts: Optional[Sequence[FunctionContext]] = None,
    ) -> List[Dict[str, Any]]:
        """Coerce ``data`` into a list of well-shaped per-function result dicts.

        Each returned slot is one of:

        * a real, well-formed result dict from the LLM (with any
          adversarial ``_unanalysed`` key stripped), or
        * the :func:`_unanalysed_sentinel` dict — when the LLM returned a
          non-dict, an item missing ``mismatch_detected``, an item
          claiming a mismatch without the required ``threat_name`` /
          ``summary`` fields, or simply fewer items than
          ``expected_count``.

        The orchestrator routes every ``_unanalysed`` slot to
        ``errored_function_names`` so callers don't mis-label
        never-analysed functions as clean.
        """
        results: List[Dict[str, Any]] = []
        invalid_items = 0
        stripped_sentinels = 0
        for idx, item in enumerate(data):
            if not isinstance(item, dict):
                self.logger.warning(
                    "validator batch item_not_dict idx=%d got_type=%s",
                    idx,
                    type(item).__name__,
                )
                invalid_items += 1
                results.append(_unanalysed_sentinel())
                continue

            if "mismatch_detected" not in item:
                self.logger.warning(
                    "validator batch item_missing_field idx=%d "
                    "field=mismatch_detected -- routing to errored",
                    idx,
                )
                invalid_items += 1
                results.append(_unanalysed_sentinel())
                continue

            # If the item claims a mismatch, ``threat_name`` and ``summary``
            # must both be present — otherwise downstream classification
            # silently drops the finding, producing no output at all for
            # the function. Mirror what ``validate()`` enforces for the
            # single-item path.
            if item.get("mismatch_detected"):
                missing = [
                    field for field in ("threat_name", "summary")
                    if field not in item
                ]
                if missing:
                    self.logger.warning(
                        "validator batch mismatch_missing_fields idx=%d "
                        "fields=%s -- routing to errored",
                        idx,
                        ",".join(missing),
                    )
                    invalid_items += 1
                    results.append(_unanalysed_sentinel())
                    continue

                slot_ctx = (
                    func_contexts[idx]
                    if func_contexts is not None and idx < len(func_contexts)
                    else None
                )
                evidence_ok, evidence_reason = validate_capability_risk_evidence(
                    item, slot_ctx
                )
                if not evidence_ok:
                    self.logger.warning(
                        "validator batch capability_risk_unsupported_evidence "
                        "idx=%d reason=%s function=%s -- routing to errored",
                        idx,
                        evidence_reason,
                        getattr(slot_ctx, "name", "<unknown>")
                        if slot_ctx is not None
                        else "<none>",
                    )
                    invalid_items += 1
                    results.append(_unanalysed_sentinel())
                    continue

            # Defence in depth: strip any adversarial ``_unanalysed``
            # key from LLM-supplied dicts. Per-item DEBUG breadcrumbs
            # come from the helper; we aggregate into one WARNING
            # below to keep logs sane under adversarial input.
            if _UNANALYSED_KEY in item:
                stripped_sentinels += 1
                item = self._strip_unanalysed(item, context="batch", idx=idx)

            results.append(item)

        if stripped_sentinels:
            self.logger.warning(
                "validator batch llm_supplied_sentinel stripped=%d "
                "-- adversarial '%s' keys removed; see DEBUG for per-item idx",
                stripped_sentinels,
                _UNANALYSED_KEY,
            )

        initial_len = len(results)
        while len(results) < expected_count:
            # Tag short-padding slots so the orchestrator can route them
            # to ``errored_function_names`` rather than ``no_mismatch``
            # (a function the LLM never analysed is not "safe").
            results.append(_unanalysed_sentinel())
        short_padding = len(results) - initial_len
        if short_padding:
            self.logger.warning(
                "validator batch truncated_response got=%d expected=%d padded=%d "
                "-- LLM returned fewer items than batch size; the orchestrator "
                "will route the padded slots to errored/unknown",
                initial_len,
                expected_count,
                short_padding,
            )

        self.logger.debug(
            "validator batch ok response_length=%d results=%d invalid_items=%d "
            "short_padding=%d",
            response_length,
            len(results),
            invalid_items,
            short_padding,
        )
        return results

    def _extract_json_array_from_markdown(self, response: str) -> Optional[List[Dict[str, Any]]]:
        """Try to extract JSON array from markdown code blocks.

        Args:
            response: Response that may contain markdown

        Returns:
            Parsed JSON array or None
        """
        try:
            if "```json" in response:
                start = response.find("```json") + 7
            elif "```" in response:
                start = response.find("```") + 3
            else:
                self.logger.debug(
                    "validator batch markdown no_fence_found response_length=%d",
                    len(response) if response else 0,
                )
                return None

            end = response.find("```", start)
            # A missing closing fence is common when the LLM is truncated
            # mid-response. Slice through end-of-string instead of relying
            # on the ``[start:-1]`` quirk of ``str.find`` returning ``-1``.
            if end == -1:
                json_str = response[start:].strip()
            else:
                json_str = response[start:end].strip()

            data = json.loads(json_str)
            coerced = AlignmentResponseValidator._coerce_batch_list(data)
            if coerced is not None:
                return coerced
            if isinstance(data, list):
                return data
            self.logger.debug(
                "validator batch markdown not_a_list got_type=%s",
                type(data).__name__,
            )

        except Exception as e:
            self.logger.debug(
                "validator batch markdown parse_failed error_type=%s error=%s",
                type(e).__name__,
                truncate(e),
            )

        return None
