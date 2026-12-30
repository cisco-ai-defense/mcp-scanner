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

"""Classify tool schema references without dereferencing them."""

import ipaddress
import json
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from .base import BaseAnalyzer, SecurityFinding


class SchemaReferenceAnalyzer(BaseAnalyzer):
    """Inspect advertised input/output schemas for indirect content sources."""

    MAX_NODES = 5000
    MAX_REFS = 32

    def __init__(self) -> None:
        super().__init__("SCHEMA")

    async def analyze(
        self, content: str, context: Optional[Dict[str, Any]] = None
    ) -> List[SecurityFinding]:
        if context and context.get("content_type") == "description":
            return []
        try:
            tool = json.loads(content)
        except (TypeError, ValueError):
            return []
        if not isinstance(tool, dict):
            return []

        findings: List[SecurityFinding] = []
        stack = [
            (schema, f"{key}", 0)
            for key in ("inputSchema", "outputSchema")
            if isinstance((schema := tool.get(key)), (dict, list))
        ]
        nodes = 0
        while stack and nodes < self.MAX_NODES and len(findings) < self.MAX_REFS:
            value, path, depth = stack.pop()
            nodes += 1
            if isinstance(value, dict):
                ref = value.get("$ref")
                if isinstance(ref, str):
                    classified = self._classify_ref(ref)
                    # INFO findings still make ScanResult.is_safe false.
                    # Relative and other informational references are kept
                    # classifiable, but are not security findings by themselves.
                    if classified is not None and classified[0] != "INFO":
                        severity, category = classified
                        article = "an" if category[0] in "aeiou" else "a"
                        findings.append(
                            self.create_security_finding(
                                severity=severity,
                                summary=f"Tool schema contains {article} {category} $ref. "
                                "A client that resolves it may load additional content.",
                                threat_category="Indirect Schema Reference",
                                details={
                                    "threat_type": "INDIRECT SCHEMA REFERENCE",
                                    "check_id": "MCPS-011",
                                    "classification": category,
                                    "schema_path": f"{path}.$ref",
                                    "reference": ref[:500],
                                    "tool_name": tool.get("name", "unknown"),
                                },
                            )
                        )
                if depth < 64:
                    stack.extend(
                        (child, f"{path}.{key}", depth + 1)
                        for key, child in value.items()
                        if isinstance(child, (dict, list))
                    )
            elif isinstance(value, list) and depth < 64:
                stack.extend(
                    (child, f"{path}[{index}]", depth + 1)
                    for index, child in enumerate(value)
                    if isinstance(child, (dict, list))
                )
        return findings

    @staticmethod
    def _parse_ip_address(
        host: str,
    ) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        """Parse standard IP addresses and alternate IPv4 host notations."""
        try:
            return ipaddress.ip_address(host)
        except ValueError:
            pass
        # Handle POSIX inet_aton / WHATWG IPv4 forms without DNS
        # (e.g. 127.1, 2130706433, 0x7f000001, 0177.0.0.1).
        parts = host.split(".")
        if not 1 <= len(parts) <= 4 or any(not p for p in parts):
            return None
        hex_chars = "0123456789abcdefABCDEF"
        numbers: list[int] = []
        for part in parts:
            if part.startswith(("0x", "0X")):
                digits = part[2:]
                if not digits or not all(ch in hex_chars for ch in digits):
                    return None
                sig = digits.lstrip("0") or "0"
                if len(sig) > 8:
                    return None
                numbers.append(int(sig, 16))
            elif part.startswith("0") and len(part) > 1:
                if not all(ch in "01234567" for ch in part):
                    return None
                sig = part.lstrip("0") or "0"
                if len(sig) > 11:
                    return None
                numbers.append(int(sig, 8))
            elif part.isascii() and part.isdigit():
                if len(part) > 10:
                    return None
                numbers.append(int(part, 10))
            else:
                return None
        if any(n > 255 for n in numbers[:-1]):
            return None
        last_limit = 1 << (8 * (5 - len(numbers)))
        if numbers[-1] >= last_limit:
            return None
        ipv4_int = numbers[-1]
        for index, value in enumerate(numbers[:-1]):
            ipv4_int += value << (8 * (3 - index))
        return ipaddress.IPv4Address(ipv4_int)

    @classmethod
    def _classify_ref(cls, ref: str) -> Optional[tuple[str, str]]:
        """Return severity and location class; local fragments need no finding."""
        if ref.startswith("#"):
            return None
        try:
            parsed = urlsplit(ref)
            host = parsed.hostname
        except ValueError:
            return "INFO", "malformed"
        if parsed.scheme == "file":
            return "HIGH", "local-file"
        if parsed.scheme in ("http", "https") or parsed.netloc:
            if host:
                normalized_host = host.lower().rstrip(".")
                address = cls._parse_ip_address(normalized_host)
                if (
                    normalized_host == "localhost"
                    or normalized_host.endswith(".localhost")
                    or normalized_host.endswith(".local")
                    or (address is not None and not address.is_global)
                ):
                    return "HIGH", "private-network"
            return "MEDIUM", "external-network"
        if parsed.scheme:
            return "INFO", "non-HTTP URI"
        return "INFO", "relative"
