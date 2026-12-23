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

"""Check declared tool annotations against the rest of the tool definition."""

import json
import re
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

NOUN_LIKE_READ_VERBS = frozenset({"list", "search", "query", "view", "export"})

CLEAR_READ_VERBS = READ_VERBS - NOUN_LIKE_READ_VERBS

EXECUTION_VERBS = frozenset({"run", "exec", "execute", "eval", "evaluate", "invoke"})

RESULT_NOUNS = frozenset(
    """
    status info details preview history metrics stats statistics summary logs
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

TRAILING_NOUNS = NOUN_OR_VERB - {"commit", "transfer", "deploy", "upload", "install"}

EXEC_PROPERTIES = frozenset(
    {"command", "cmd", "script", "shell", "bash", "exec", "sql_statement"}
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

INFLECTIONS = (("ies", "y"), ("es", ""), ("s", ""), ("ing", ""))

Evidence = Tuple[str, str]


class ToolAnnotationAnalyzer(BaseAnalyzer):
    """Flag tools whose readOnlyHint or destructiveHint claim contradicts the tool.

    A finding needs an explicit claim: ``readOnlyHint: true``, or
    ``destructiveHint: false`` on a tool that is not read-only. Missing
    annotations are never flagged. The evidence is the verb in the tool name,
    the first verb of the description and the shape of the input schema.

    The verb in the name is its first word when that is a verb that is rarely
    a noun, as in ``delete_issue``. Otherwise:

    - A name that is or ends in a word such as ``status``, ``details``,
      ``history`` or ``logs`` reads as a read, so ``pr_merge_status`` is not
      flagged. The exception is a description that starts with a write verb
      found in the name, or with a delete-type verb when the name has one,
      and is not followed by that last word: ``loki_delete_logs`` described
      as "Delete log lines" reads as ``delete``, ``bulk_delete_status``
      described as "Delete status of a bulk job" as a read.
    - A last word that is a clear read verb or a delete-type verb is the
      verb, and so is another HIGH-severity write verb such as ``send``,
      ``merge`` or ``upload`` unless a clear read verb comes before it:
      ``gitlab_merge_request_get`` reads as ``get``, ``mailchimp_list_delete``
      as ``delete``, ``mailchimp_list_upload`` as ``upload`` and
      ``github_get_deploy`` as ``get``.
    - Otherwise the verb is the first one after the first word that is rarely
      a noun, so ``github_get_commit`` reads as ``get``. ``list``, ``search``,
      ``query``, ``view`` and ``export`` there give way to a later write verb
      that is not a HIGH-severity verb in the middle of the name, so
      ``trello_list_archive`` reads as ``archive`` and
      ``gitlab_list_merge_requests`` as ``list``. A write verb other than a
      delete-type verb that is found in the middle of the name is weak
      evidence.
    - Failing that, a word that is often a noun, such as ``email`` or
      ``post``, is used when it starts or ends the name. It is weak evidence
      when it starts a name of three or more words or ends the name (except
      ``commit``, ``deploy``, ``install``, ``transfer`` and ``upload``).

    For ``readOnlyHint: true``, weak evidence gives LOW, and it is ignored
    when the description starts with a read verb, so ``user_email`` described
    as "Get the email address of a user" is not flagged.

    The description's first verb skips a few common adverbs, and a first word
    ending in "-ed", as in "Deleted items in the trash", is read as an
    adjective. A ``code`` property counts as execution only together with an
    execution verb such as run, exec or eval. When the name reads as a read,
    only a command, shell, script or similar property counts, and the finding
    is LOW. Only the advertised definition is read, so a tool is not detected
    when its name, description and input schema give none of this evidence.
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
        description = tool.get("description")
        lead, after_lead = self._lead_words(
            description if isinstance(description, str) else ""
        )
        name_verb, weak_name_verb = self._name_verb(
            self._name_tokens(name), lead, after_lead
        )
        evidence = self._evidence(tool, name_verb, weak_name_verb, lead)
        read_name = self._is_read_name(name_verb)

        if annotations.get("readOnlyHint") is True:
            if not evidence:
                return []
            high = not read_name and any(
                source == "input schema"
                or (
                    term in HIGH_SEVERITY_VERBS
                    and not (source == "name" and weak_name_verb)
                )
                for source, term in evidence
            )
            return [
                self._finding(
                    "HIGH" if high else "LOW",
                    "readOnlyHint",
                    "Tool is annotated readOnlyHint: true, but its "
                    f"{self._sources(evidence)} that it changes state.",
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
                        f"{self._sources(destructive)} that it deletes "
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
        cls,
        tool: Dict[str, Any],
        name_verb: Optional[str],
        weak_name_verb: bool,
        lead: Optional[str],
    ) -> List[Evidence]:
        schema = tool.get("inputSchema")
        properties = schema.get("properties") if isinstance(schema, dict) else None
        keys = (
            {key.lower() for key in properties if isinstance(key, str)}
            if isinstance(properties, dict)
            else set()
        )
        executed = keys & EXEC_PROPERTIES
        if "code" in keys and {name_verb, lead} & EXECUTION_VERBS:
            executed = executed | {"code"}
        executes: List[Evidence] = []
        if executed:
            executes.append(("input schema", "exec:" + ",".join(sorted(executed))))
        if cls._is_read_name(name_verb):
            return executes

        evidence: List[Evidence] = []
        if name_verb and not (weak_name_verb and lead in READ_VERBS):
            evidence.append(("name", name_verb))
        if lead and cls._is_write(lead):
            evidence.append(("description", lead))
        evidence.extend(executes)

        recipients = keys & RECIPIENT_PROPERTIES
        if "from" in keys and (keys & BODY_PROPERTIES) == {"message"}:
            recipients -= {"to"}
        if recipients and keys & BODY_PROPERTIES:
            sending = recipients | (keys & BODY_PROPERTIES)
            evidence.append(("input schema", "send:" + ",".join(sorted(sending))))
        return evidence

    @staticmethod
    def _sources(evidence: List[Evidence]) -> str:
        sources = list(dict.fromkeys(source for source, _ in evidence))
        if len(sources) == 1:
            return sources[0] + " indicates"
        return ", ".join(sources[:-1]) + " and " + sources[-1] + " indicate"

    @classmethod
    def _is_verb(cls, word: str) -> bool:
        return word in READ_VERBS or cls._is_write(word)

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
    def _name_verb(
        cls, tokens: List[str], lead: Optional[str], after_lead: Optional[str]
    ) -> Tuple[Optional[str], bool]:
        if not tokens:
            return None, False
        first, rest = tokens[0], tokens[1:]
        if cls._is_name_verb(first) and first not in NOUN_OR_VERB:
            return first, False
        if not rest:
            if first in RESULT_NOUNS or cls._is_name_verb(first):
                return first, False
            return None, False
        last = rest[-1]
        if last in RESULT_NOUNS:
            if (
                lead
                and cls._is_write(lead)
                and lead not in NOUN_OR_VERB
                and after_lead != last
            ):
                if lead in tokens:
                    return lead, False
                if lead in DESTRUCTIVE_VERBS:
                    for token in tokens:
                        if token in DESTRUCTIVE_VERBS:
                            return token, False
            return last, False
        if (
            last in CLEAR_READ_VERBS
            or last in DESTRUCTIVE_VERBS
            or (
                last in HIGH_SEVERITY_VERBS
                and last not in TRAILING_NOUNS
                and not CLEAR_READ_VERBS & set(rest[:-1])
            )
        ):
            return last, False
        middle = [t for t in rest if cls._is_name_verb(t) and t not in NOUN_OR_VERB]
        if middle:
            verb = middle[0]
            if verb in NOUN_LIKE_READ_VERBS:
                later = [
                    t
                    for t in middle[1:]
                    if t not in READ_VERBS
                    and (t == last or t not in HIGH_SEVERITY_VERBS)
                ]
                if later:
                    return later[0], later[0] != last
            return verb, verb not in (READ_VERBS | DESTRUCTIVE_VERBS) and verb != last
        if cls._is_name_verb(first):
            return first, len(tokens) > 2
        if cls._is_name_verb(last):
            return last, last in TRAILING_NOUNS
        return None, False

    @staticmethod
    def _is_read_name(name_verb: Optional[str]) -> bool:
        return name_verb in READ_VERBS or name_verb in RESULT_NOUNS

    @classmethod
    def _is_name_verb(cls, token: str) -> bool:
        return token not in RESULT_NOUNS and cls._is_verb(token)

    @classmethod
    def _lead_words(cls, description: str) -> Tuple[Optional[str], Optional[str]]:
        words = [m.group().lower() for m in re.finditer(r"[^\W\d_]+", description)]
        for index, word in enumerate(words[:6]):
            if word not in LEAD_WORDS_TO_SKIP and word not in LEADING_ADVERBS:
                following = words[index + 1] if index + 1 < len(words) else None
                return cls._lemma(word), following
        return None, None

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
                if (
                    suffix == "ing"
                    and stem[-1] == stem[-2]
                    and (stem[:-1] in WRITE_VERBS or stem[:-1] in READ_VERBS)
                ):
                    return stem[:-1]
        return word
