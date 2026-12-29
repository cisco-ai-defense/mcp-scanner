# Copyright 2025 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0
"""Model-specific LiteLLM request parameter adjustments."""

import re

# Claude models that reject sampling parameters such as ``temperature``.
# Fable and Mythos only count when ``claude-`` starts the model name, so that
# derivatives such as ``qwythos-9b-claude-mythos-5`` keep ``temperature``.
_NO_TEMPERATURE_RE = re.compile(
    r"opus-4[-.][7-9]|opus-[5-9]|(?<![a-z0-9-])claude-(?:fable|mythos)"
    r"|sonnet-[5-9]|haiku-[5-9]"
)


def supports_temperature(model: str) -> bool:
    """Return whether ``temperature`` may be sent for this model.

    Opus 4.7 and later Claude models (Opus 4.8+, Opus 5.x, Sonnet 5.x,
    Haiku 5.x, Fable, Mythos) reject ``temperature`` with a 400 (``temperature is
    deprecated for this model``) on every provider that serves them
    (Anthropic, Vertex AI, Bedrock), so the knob is omitted for them.
    """
    return not _NO_TEMPERATURE_RE.search((model or "").lower())


def apply_model_constraints(model: str, params: dict) -> None:
    """Adjust completion params for models with stricter API rules."""
    if not supports_temperature(model):
        params.pop("temperature", None)
    model_name = model.lower()
    is_luna = model_name in ("gpt-6-luna", "openai/gpt-6-luna")
    if not is_luna and "gpt-5" not in model_name:
        return
    if "max_tokens" in params:
        params["max_completion_tokens"] = params.pop("max_tokens")
    if is_luna:
        # It reasons by default, which uses up the reply budget and rules out a
        # custom temperature.
        params["reasoning_effort"] = "none"
        # LiteLLM 1.93.2 drops reasoning_effort for this model unless allowed.
        params["allowed_openai_params"] = ["reasoning_effort"]
    else:
        params["temperature"] = 1
