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

"""Check declared tool annotations against the rest of the tool definition."""

import json
import re
from itertools import islice
from typing import Any, Dict, List, Optional, Tuple

from .base import BaseAnalyzer, SecurityFinding

WRITE_VERBS = frozenset(
    """
    create add insert update edit modify set write append put patch replace save
    store upsert import delete remove drop purge truncate destroy erase clear reset
    wipe overwrite send post publish push upload submit email mail notify message
    reply comment react tweet broadcast merge close reopen assign unassign approve
    dismiss cancel resolve lock unlock archive unarchive star unstar fork transfer
    run exec execute invoke trigger dispatch deploy install uninstall kill terminate
    restart start stop rerun eval evaluate move rename mkdir rm register unregister
    configure provision scale promote upgrade undelete restore enroll attach detach
    apply chmod chown commit rebase revert sign hide mark copy reorder reprioritize
    grant revoke enable disable toggle schedule book buy pay order type click press
    fill select drag hover navigate resize
    """.split()
)

READ_VERBS = frozenset(
    """
    get list search read find fetch query describe show view count check inspect
    lookup look download export analyze summarize diff compare validate explain
    preview status browse retrieve generate info details
    """.split()
)

DESTRUCTIVE_VERBS = frozenset(
    """
    delete remove drop purge truncate destroy erase clear wipe overwrite kill
    terminate revoke rm uninstall
    """.split()
)

HIGH_SEVERITY_VERBS = DESTRUCTIVE_VERBS | frozenset(
    """
    send post publish push upload submit email mail notify broadcast tweet deploy
    install transfer pay buy merge revoke grant
    """.split()
)

NOUN_OR_VERB = frozenset(
    """
    email mail post message comment order commit schedule type star book set mark
    sign copy lock fork patch store import close select press transfer deploy
    upload install
    """.split()
)

EXEC_PROPERTIES = frozenset(
    {"command", "cmd", "script", "shell", "code", "bash", "exec", "sql_statement"}
)
RECIPIENT_PROPERTIES = frozenset(
    {
        "recipient",
        "recipients",
        "to",
        "cc",
        "bcc",
        "webhook",
        "webhook_url",
        "channel_id",
    }
)
BODY_PROPERTIES = frozenset({"body", "message", "html", "subject"})

LEAD_WORDS_TO_SKIP = frozenset(
    {
        "this",
        "tool",
        "the",
        "a",
        "an",
        "to",
        "will",
        "can",
        "you",
        "use",
        "used",
        "for",
        "please",
        "mcp",
        "server",
        "api",
    }
)

LEADING_ADVERBS = frozenset(
    """
    quickly safely permanently directly automatically securely immediately easily
    simply optionally silently completely fully instantly efficiently reliably
    recursively asynchronously programmatically manually temporarily explicitly
    """.split()
)

INFLECTIONS = (("ies", "y"), ("es", ""), ("s", ""), ("ing", ""), ("ed", ""))

Evidence = Tuple[str, str]


class ToolAnnotationAnalyzer(BaseAnalyzer):
    """Flag tools whose readOnlyHint or destructiveHint claim contradicts the tool.

    A finding needs an explicit claim: ``readOnlyHint: true``, or
    ``destructiveHint: false`` on a tool that is not read-only. Missing
    annotations are never flagged. The evidence is the verb in the tool name,
    the first verb of the description and the shape of the input schema. The
    verb in the name is its first word, or its last word for names such as
    ``backup_container_register``, ``email_list`` or ``commit_get``; when that
    verb is a read verb, the tool is not flagged. Only the advertised definition
    is read, so a tool is not detected when its name, description and input
    schema give none of this evidence.
    """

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
        annotations = tool.get("annotations")
        if not isinstance(annotations, dict):
            return []

        name = tool.get("name") if isinstance(tool.get("name"), str) else ""
        name_verb = self._name_verb(self._name_tokens(name))
        evidence = self._evidence(tool, name_verb)

        if annotations.get("readOnlyHint") is True:
            if not evidence:
                return []
            high = any(
                source == "input schema" or term in HIGH_SEVERITY_VERBS
                for source, term in evidence
            )
            return [
                self._finding(
                    "HIGH" if high else "LOW",
                    "readOnlyHint",
                    "Tool is annotated readOnlyHint: true, but its "
                    f"{self._sources(evidence)} indicate that it changes state.",
                    evidence,
                    name,
                )
            ]

        if annotations.get("destructiveHint") is False:
            destructive = [item for item in evidence if item[1] in DESTRUCTIVE_VERBS]
            if destructive:
                return [
                    self._finding(
                        "HIGH",
                        "destructiveHint",
                        "Tool is annotated destructiveHint: false, but its "
                        f"{self._sources(destructive)} indicate that it deletes "
                        "or overwrites data.",
                        destructive,
                        name,
                    )
                ]
        return []

    def _finding(
        self,
        severity: str,
        annotation: str,
        summary: str,
        evidence: List[Evidence],
        tool_name: str,
    ) -> SecurityFinding:
        return self.create_security_finding(
            severity=severity,
            summary=summary,
            threat_category="Tool Annotation Mismatch",
            details={
                "threat_type": "TOOL ANNOTATION MISMATCH",
                "check_id": "MCPS-013",
                "annotation": annotation,
                "evidence": [
                    {"source": source, "term": term} for source, term in evidence
                ],
                "tool_name": tool_name or "unknown",
            },
        )

    @classmethod
    def _evidence(
        cls, tool: Dict[str, Any], name_verb: Optional[str]
    ) -> List[Evidence]:
        if name_verb in READ_VERBS:
            return []
        evidence: List[Evidence] = []
        if name_verb:
            evidence.append(("name", name_verb))

        description = tool.get("description")
        lead = cls._lead_verb(description if isinstance(description, str) else "")
        if lead and cls._is_write(lead):
            evidence.append(("description", lead))

        schema = tool.get("inputSchema")
        properties = schema.get("properties") if isinstance(schema, dict) else None
        keys = (
            {key.lower() for key in properties if isinstance(key, str)}
            if isinstance(properties, dict)
            else set()
        )
        if keys & EXEC_PROPERTIES:
            evidence.append(
                ("input schema", "exec:" + ",".join(sorted(keys & EXEC_PROPERTIES)))
            )
        if keys & RECIPIENT_PROPERTIES and keys & BODY_PROPERTIES:
            sending = keys & (RECIPIENT_PROPERTIES | BODY_PROPERTIES)
            evidence.append(("input schema", "send:" + ",".join(sorted(sending))))
        return evidence

    @staticmethod
    def _sources(evidence: List[Evidence]) -> str:
        sources = list(dict.fromkeys(source for source, _ in evidence))
        if len(sources) == 1:
            return sources[0]
        return ", ".join(sources[:-1]) + " and " + sources[-1]

    @staticmethod
    def _is_write(word: str) -> bool:
        return word in WRITE_VERBS or (
            word.startswith("un") and word[2:] in WRITE_VERBS
        )

    @staticmethod
    def _name_tokens(name: str) -> List[str]:
        spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
        return [token.lower() for token in re.split(r"[_\-.\s/:]+", spaced) if token]

    @classmethod
    def _name_verb(cls, tokens: List[str]) -> Optional[str]:
        if len(tokens) > 1 and tokens[0] in NOUN_OR_VERB and tokens[-1] in READ_VERBS:
            return tokens[-1]
        for token in tokens[:1] + tokens[-1:]:
            if token in READ_VERBS or cls._is_write(token):
                return token
        return None

    @classmethod
    def _lead_verb(cls, description: str) -> Optional[str]:
        for match in islice(re.finditer(r"[^\W\d_]+", description), 6):
            word = match.group().lower()
            if word not in LEAD_WORDS_TO_SKIP and word not in LEADING_ADVERBS:
                return cls._lemma(word)
        return None

    @staticmethod
    def _lemma(word: str) -> str:
        word = word.lower()
        for suffix, replacement in INFLECTIONS:
            if word.endswith(suffix) and len(word) - len(suffix) >= 3:
                stem = word[: -len(suffix)] + replacement
                if stem in WRITE_VERBS or stem in READ_VERBS:
                    return stem
                if stem + "e" in WRITE_VERBS:
                    return stem + "e"
        return word
