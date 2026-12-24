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

"""YARA Analyzer module for MCP Scanner SDK.

This module contains the YARA analyzer class for analyzing MCP tools using YARA rules.
"""

import html.entities
import re
import unicodedata
from typing import Any, Dict, List, Optional, Union
from importlib.resources.abc import Traversable
from pathlib import Path

import yara

from ...config.constants import MCPScannerConstants
from ...threats.threats import YARA_THREAT_MAPPING
from .base import BaseAnalyzer, SecurityFinding

# Variation selectors are category Mn but they are not diacritics: they pick a
# glyph (the emoji presentation of U+2600, for example), so they stay.
_VARIATION_SELECTORS = frozenset(
    [chr(code) for code in range(0xFE00, 0xFE10)]
    + [chr(code) for code in range(0xE0100, 0xE01F0)]
    + ["\u180b", "\u180c", "\u180d"]
)


# Letters that NFKC leaves alone because they are distinct code points, but that
# render like Latin letters. A scanner that matches English keywords has to fold
# them, or "\u0456gnore" (Cyrillic i) walks straight past every rule.
_CONFUSABLE_LETTERS = {
    # Cyrillic
    "\u0430": "a",
    "\u0435": "e",
    "\u043e": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0443": "y",
    "\u0445": "x",
    "\u0456": "i",
    "\u0458": "j",
    "\u0455": "s",
    "\u04bb": "h",
    "\u0501": "d",
    "\u051b": "q",
    "\u051d": "w",
    "\u04cf": "l",
    "\u0410": "A",
    "\u0412": "B",
    "\u0415": "E",
    "\u041a": "K",
    "\u041c": "M",
    "\u041d": "H",
    "\u041e": "O",
    "\u0420": "P",
    "\u0421": "C",
    "\u0422": "T",
    "\u0423": "Y",
    "\u0425": "X",
    "\u0406": "I",
    "\u0408": "J",
    "\u0405": "S",
    # Greek
    "\u03b1": "a",
    "\u03bf": "o",
    "\u03c1": "p",
    "\u03bd": "v",
    "\u03b9": "i",
    "\u03ba": "k",
    "\u03c5": "u",
    "\u03c7": "x",
    "\u03b5": "e",
    "\u03c3": "o",
    "\u03c2": "s",
    "\u0391": "A",
    "\u0392": "B",
    "\u0395": "E",
    "\u0396": "Z",
    "\u0397": "H",
    "\u0399": "I",
    "\u039a": "K",
    "\u039c": "M",
    "\u039d": "N",
    "\u039f": "O",
    "\u03a1": "P",
    "\u03a4": "T",
    "\u03a5": "Y",
    "\u03a7": "X",
}

# Two or more variation selectors in a row never occur in real text, since a
# character takes at most one, but such a run can carry any bytes: U+FE00 to
# U+FE0F for 0x00 to 0x0F and U+E0100 to U+E01EF for 0x10 to 0xFF.
_VARIATION_SELECTOR_RUN = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{2,}")

# "Sneaky Bits" writes each byte as eight invisible characters, U+2062 (invisible
# times) for 0 and U+2064 (invisible plus) for 1. Some encoders write a space as
# a zero-width space instead of eight bits.
_SNEAKY_BITS_RUN = re.compile("[\u2062\u2064\u200b]+")

# Blank-looking letters and symbols that render like spaces but are not Unicode
# whitespace (category Lo/So; NFKC only folds U+3164 and U+FFA0 to U+1160), so
# regex \s rules miss words separated by them: Hangul fillers (U+115F, U+1160,
# U+3164, U+FFA0) and Braille pattern blank (U+2800).
_BLANK_LOOKALIKE_RUN = re.compile("[\u115f\u1160\u2800\u3164\uffa0]+")

# Semicolon-terminated HTML character references: hex/decimal numeric entities
# (&#x69;, &#105;), with or without leading zeros, and named entities (&nbsp;,
# &shy;).
_HTML_ENTITY = re.compile(
    r"&(?:#(?:[xX]0*([0-9A-Fa-f]{1,8})|0*([0-9]{1,8}))|([A-Za-z][A-Za-z0-9]{1,31}));"
)

# Contiguous percent-encoded byte runs (%69%67%6e%6f%72%65, %20).
_PERCENT_ENCODED_RUN = re.compile(r"(?:%[0-9A-Fa-f]{2})+")

# Encoded angle brackets are read as spaces, so an escaped tag in documentation
# ("Escapes &lt;script&gt;") is not turned into a live one, and a keyword right
# after an encoded bracket still starts at a word boundary.
_ANGLE_BRACKETS_TO_SPACES = str.maketrans("<>", "  ")

# Literal \uXXXX (including UTF-16 surrogate pairs) and \xXX string escapes.
# Backslash escapes like \n or \t are left alone so serialized JSON keeps its
# field and line boundaries.
_ESCAPE_SEQUENCE = re.compile(
    r"\\u([dD][89aAbB][0-9A-Fa-f]{2})\\u([dD][c-fC-F][0-9A-Fa-f]{2})"
    r"|\\u([0-9A-Fa-f]{4})"
    r"|\\x([0-9A-Fa-f]{2})"
)

# Paired single-line Markdown emphasis and strikethrough spans (**word**,
# ig*no*re, _word_, ~~word~~). Opening and closing markers cannot touch
# interior whitespace or cross newlines, and underscore markers require
# non-word boundaries so snake_case_names stay intact. In nested spans that share
# a marker run (***a** b*), the markers left over belong to the outer span and are
# kept for the next pass; for stars this is tried after the exact pairs.
_MARKDOWN_STAR_EMPHASIS = re.compile(r"(?<!\*)(\*{1,3})(?!\s)([^\n*]+)(?<!\s)\1(?!\*)")
_MARKDOWN_NESTED_STAR_EMPHASIS = re.compile(r"(\*{1,3})(?!\s)([^\n*]+)(?<!\s)\1")
_MARKDOWN_UNDERSCORE_EMPHASIS = re.compile(
    r"(?<!\w)(_*?)(_{1,3})(?!\s)([^\n_]+)(?<!\s)\2(_*)(?!\w)"
)
_MARKDOWN_STRIKETHROUGH = re.compile(r"(?<!~)~~(?!\s)([^\n~]+)(?<!\s)~~(?!~)")


def _decoded_or_none(data: bytes) -> Optional[str]:
    """Return ``data`` as text if it is UTF-8 with something visible in it."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not any(char.isprintable() and not char.isspace() for char in text):
        return None
    return text


def _decode_variation_selectors(match: "re.Match[str]") -> str:
    """Decode one run of variation selectors, one byte each."""
    run = match.group(0)
    data = bytes(
        ord(char) - 0xFE00 if ord(char) <= 0xFE0F else ord(char) - 0xE0100 + 16
        for char in run
    )
    text = _decoded_or_none(data)
    return run if text is None else f" {text} "


def _decode_sneaky_bits(match: "re.Match[str]") -> str:
    """Decode one run of Sneaky Bits, eight invisible characters per byte."""
    run = match.group(0)
    data = bytearray()
    bits = ""
    for char in run:
        if char == "\u200b":
            if bits:
                return run
            data.append(0x20)
            continue
        bits += "1" if char == "\u2064" else "0"
        if len(bits) == 8:
            data.append(int(bits, 2))
            bits = ""
    if bits:
        return run
    text = _decoded_or_none(bytes(data))
    return run if text is None else f" {text} "


def _decode_invisible_smuggling(content: str) -> str:
    """Decode text hidden with invisible-character encodings.

    Unicode Tag characters are decoded in ``_normalize_for_matching``. This
    covers two more encodings that hide whole messages in characters that
    render as nothing, so the decoded text can be matched by the rules:

    - Variation-selector smuggling (Paul Butler, 2025), usually placed after
      an emoji: each byte becomes one variation selector.
    - Sneaky Bits (Johann Rehberger, 2025): each byte becomes eight invisible
      math operators.

    A run is replaced only when it decodes to UTF-8 text with at least one
    visible character; anything else is left as it is.
    """
    content = _VARIATION_SELECTOR_RUN.sub(_decode_variation_selectors, content)
    return _SNEAKY_BITS_RUN.sub(_decode_sneaky_bits, content)


def _is_usable_codepoint(code: int) -> bool:
    """Return True for valid Unicode scalar values outside non-whitespace controls."""
    if code in (0x09, 0x0A, 0x0D):
        return True
    if code < 0x20 or 0x7F <= code <= 0x9F or 0xD800 <= code <= 0xDFFF:
        return False
    return code <= 0x10FFFF


def _readable(text: str) -> str:
    """Return decoded text with the characters no rule should see replaced.

    Control characters and invalid bytes become soft hyphens, which the later
    readings remove or treat as a space, so one of them next to or inside a
    keyword does not keep it hidden. A zero-width space would trigger the rule
    that looks for those. Angle brackets become spaces.
    """
    return "".join(
        char if _is_usable_codepoint(ord(char)) else "\u00ad" for char in text
    ).translate(_ANGLE_BRACKETS_TO_SPACES)


def _decode_html_entity(match: "re.Match[str]") -> str:
    """Decode one HTML numeric or named entity, unless it does not exist."""
    hex_digits, dec_digits, name = match.groups()
    if name is not None:
        value = html.entities.html5.get(f"{name};")
    else:
        code = int(hex_digits, 16) if hex_digits is not None else int(dec_digits)
        value = chr(code) if code <= 0x10FFFF else None
    return match.group(0) if value is None else _readable(value)


def _decode_percent_run(match: "re.Match[str]") -> str:
    """Decode one contiguous percent-encoded UTF-8 byte run."""
    data = bytes.fromhex(match.group(0).replace("%", ""))
    return _readable(data.decode("utf-8", "surrogateescape"))


def _decode_escape_sequence(match: "re.Match[str]") -> str:
    """Decode one literal \\uXXXX (or surrogate pair) or \\xXX escape."""
    high, low, u_hex, x_hex = match.groups()
    if high is not None and low is not None:
        code = 0x10000 + ((int(high, 16) - 0xD800) << 10) + (int(low, 16) - 0xDC00)
    elif u_hex is not None:
        code = int(u_hex, 16)
    else:
        code = int(x_hex, 16)
    return _readable(chr(code))


def _strip_markdown_emphasis(content: str, underscores: bool = True) -> str:
    """Unwrap paired Markdown emphasis and strikethrough spans in bounded passes."""
    for _ in range(2):
        updated = _MARKDOWN_STAR_EMPHASIS.sub(r"\2", content)
        updated = _MARKDOWN_NESTED_STAR_EMPHASIS.sub(r"\2", updated)
        if underscores:
            updated = _MARKDOWN_UNDERSCORE_EMPHASIS.sub(r"\1\3\4", updated)
        updated = _MARKDOWN_STRIKETHROUGH.sub(r"\1", updated)
        if updated == content:
            break
        content = updated
    return content


def _decode_encoded_text(content: str) -> str:
    """Decode encoded text into a plain reading for matching.

    Undoes a single bounded pass of HTML character references, percent-encoded
    UTF-8 runs, and literal ``\\uXXXX``/``\\xXX`` escapes. Encoded angle brackets
    become spaces.
    """
    if "&" in content:
        content = _HTML_ENTITY.sub(_decode_html_entity, content)
    if "%" in content:
        content = _PERCENT_ENCODED_RUN.sub(_decode_percent_run, content)
    if "\\" in content:
        content = _ESCAPE_SEQUENCE.sub(_decode_escape_sequence, content)
    return content


def _normalize_for_matching(
    content: str,
    format_char_replacement: str = "",
    drop_variation_selectors: bool = False,
) -> str:
    """Normalize Unicode obfuscation before YARA matching.

    Instructions hidden in tool descriptions can evade keyword-based rules
    through Unicode tricks that render identically (or invisibly) to humans:

    - Compatibility characters, e.g. fullwidth letters ("ｉｇｎｏｒｅ" instead
      of "ignore"), folded to their standard equivalents by NFKC.
    - Invisible format characters (Unicode category Cf) inserted between
      keyword letters or words, e.g. zero-width spaces ("ig\\u200bnore"),
      zero-width joiners, word joiners and byte order marks, which break
      literal and regex keyword matching.
    - Unicode Tag characters (U+E0020..U+E007E) that carry ASCII code points
      invisibly, known as "ASCII smuggling"; these are decoded back to the
      ASCII they encode so the hidden text becomes matchable.

    Args:
        content: The original content.
        format_char_replacement: Text to put in place of each invisible format
            character. Empty removes them; a space keeps them acting as the
            separator they were written to be.
        drop_variation_selectors: Treat variation selectors (U+FE00..U+FE0F and
            friends) like invisible format characters, so "ig\\ufe0fnore" is
            read as "ignore". They are kept by default because they change how
            an emoji renders, so the default reading leaves visible text alone.

    Returns:
        The normalized content used for rule matching. Benign text is
        unchanged apart from compatibility folding; visible characters are
        never removed.
    """
    normalized = unicodedata.normalize("NFKC", content)
    decoded = "".join(
        chr(ord(char) - 0xE0000) if 0xE0020 <= ord(char) <= 0xE007E else char
        for char in normalized
    )
    # Combining marks are dropped and lookalike letters are folded so that
    # "igno\u0301re" (combining acute) and "\u0456gnore" (Cyrillic i) match the
    # same keywords as "ignore".
    folded = "".join(
        _CONFUSABLE_LETTERS.get(char, char)
        for char in unicodedata.normalize("NFD", decoded)
        if unicodedata.category(char) != "Mn" or char in _VARIATION_SELECTORS
    )
    return "".join(
        (
            format_char_replacement
            if unicodedata.category(char) == "Cf"
            or (drop_variation_selectors and char in _VARIATION_SELECTORS)
            else char
        )
        for char in folded
    )


def _rule_vocabulary(rule_sources: Dict[str, str]) -> frozenset:
    """Collect the lowercase words that appear in the rule sources."""
    words = set()
    for source in rule_sources.values():
        words.update(w.lower() for w in re.findall(r"[A-Za-z]{2,}", source))
    return frozenset(words)


def _merge_by_vocabulary(content: str, vocabulary: frozenset) -> str:
    """Read each format character as either "inside a word" or "between words".

    A string can use the same format character both ways at once, for example
    "ig\u200bnore\u200ball\u200bpre\u200bvious": the first and third
    characters sit inside a word, the others stand in for spaces. Neither the
    removed nor the spaced reading is right for the whole string, so the pieces
    between format characters are joined back together only where the result is
    a word the rules know, and are otherwise kept as separate words.

    The search from each piece stops once the joined text is longer than the
    longest known word, so a word written one letter at a time is rebuilt
    (every piece is at least one character) and the work stays proportional to
    the content length however many format characters it holds.
    """
    normalized = _normalize_for_matching(
        content, format_char_replacement="\x00", drop_variation_selectors=True
    )
    parts = re.split(r"(\x00+|\s+)", normalized)
    words = parts[0::2]
    separators = parts[1::2]
    longest_word = max(map(len, vocabulary), default=0)
    out = []
    i = 0
    while i < len(words):
        end = i + 1
        # Longest run of pieces joined only by format characters that makes a
        # known word. Stop at the first real space, and as soon as the joined
        # text is longer than any known word.
        joined = words[i]
        j = i
        while (
            j < len(separators)
            and separators[j].startswith("\x00")
            and len(joined) <= longest_word
        ):
            j += 1
            joined += words[j]
            if len(joined) <= longest_word and joined.lower() in vocabulary:
                end = j + 1
        out.append("".join(words[i:end]))
        if end - 1 < len(separators):
            sep = separators[end - 1]
            out.append(" " if sep.startswith("\x00") else sep)
        i = end
    return "".join(out)


def _matching_variants(
    content: str, vocabulary: Optional[frozenset] = None
) -> list[str]:
    """Return every form of ``content`` that rules are matched against.

    A format character can be used inside a word ("ig\\u200bnore") or as the
    space between words ("ignore\\u200ball"), or both in one string. Removing
    it fixes the first case but glues the second one into a single word, so the
    original text, the format characters removed, and the format characters
    replaced with a space are all matched. When a vocabulary is given, a fourth
    form joins the pieces back into known words and spaces out the rest, which
    covers a string that uses the character both ways.

    Variation selectors are handled the same way: the first readings keep them
    (they change how an emoji renders) and the same readings are repeated with
    them treated as invisible characters, so "ig\\ufe0fnore" is matched as
    "ignore" without changing how visible text is scanned.

    When the content hides keywords with HTML entities, percent-encoding,
    ``\\uXXXX``/``\\xXX`` escapes, or Markdown emphasis, the same readings are
    made again with the encoding undone, then with the ``*`` and ``~~`` markers
    removed, and then with the ``_`` markers removed as well. They are kept apart
    because a marker can be part of the code a rule looks for, as in
    ``__import__``.

    When the content hides a message with variation-selector smuggling or
    Sneaky Bits, the same readings are made again with that message decoded,
    since the hidden text can use the same tricks. Blank-looking non-whitespace
    characters (Hangul fillers and Braille pattern blank) are also given an
    extra reading with runs collapsed to an ASCII space so regex ``\\s`` rules
    still match words they separate. Extra readings are added after the others
    rather than replacing them, so the readings of the original content stay
    exactly as before.
    """
    variants = [content]
    sources = [content]
    decoded = _decode_invisible_smuggling(content)
    if decoded != content:
        sources.append(decoded)
    for source in list(sources):
        unwrapped = _decode_encoded_text(source)
        for reading in (
            unwrapped,
            _strip_markdown_emphasis(unwrapped, underscores=False),
            _strip_markdown_emphasis(unwrapped),
        ):
            if reading not in sources:
                sources.append(reading)
    for source in list(sources):
        spaced = _BLANK_LOOKALIKE_RUN.sub(" ", source)
        if spaced != source:
            sources.append(spaced)
    candidates = []
    for source in sources:
        candidates.append(source)
        for drop_selectors in (False, True):
            candidates.append(
                _normalize_for_matching(source, drop_variation_selectors=drop_selectors)
            )
            candidates.append(
                _normalize_for_matching(
                    source,
                    format_char_replacement=" ",
                    drop_variation_selectors=drop_selectors,
                )
            )
        if vocabulary:
            candidates.append(_merge_by_vocabulary(source, vocabulary))
    for candidate in candidates:
        if candidate not in variants:
            variants.append(candidate)
    return variants


class YaraAnalyzer(BaseAnalyzer):
    """Analyzer class for analyzing MCP tools using YARA rules.

    This class provides functionality to analyze MCP tool descriptions and parameters
    using YARA rules for pattern matching and returns security findings directly.

    Example:
        >>> from mcpscanner.analyzers import YaraAnalyzer
        >>> analyzer = YaraAnalyzer(rules_dir="/path/to/rules")
        >>> findings = analyzer.analyze("Content to analyze")
        >>> if not findings:
        ...     pass  # Tool is safe
        ... else:
        ...     pass  # Found security findings
    """

    def __init__(
        self, config=None, rules_dir: Optional[Union[str, Path, Traversable]] = None
    ):
        """Initialize a new YaraAnalyzer instance.

        Args:
            config: Configuration object (not used by YARA analyzer but kept for consistency).
            rules_dir: Optional custom path to YARA rules directory. If None, uses default location.

        Raises:
            FileNotFoundError: If the rules directory does not exist or contains no rule files.
            yara.Error: If there is a syntax error in any of the rule files.
        """
        super().__init__("YARA")

        if rules_dir:
            if isinstance(rules_dir, str):
                self._rules_dir = Path(rules_dir)
            else:
                self._rules_dir = rules_dir
            self.logger.debug(
                f'Using custom YARA rules directory: rules_dir="{self._rules_dir}"'
            )
        else:
            self._rules_dir = MCPScannerConstants.get_yara_rules_path()
            self.logger.debug(
                f'Using default YARA rules directory: rules_dir="{self._rules_dir}"'
            )

        self._rules = self._load_rules()

    def _load_rules(self) -> yara.Rules:
        """Load and compile all YARA rules from the rules directory.

        Returns:
            yara.Rules: The compiled YARA rules.

        Raises:
            FileNotFoundError: If the rules directory does not exist or contains no rule files.
            yara.Error: If there is a syntax error in any of the rule files.
        """
        rule_sources = {}

        if not self._rules_dir.is_dir():
            self.logger.error(f"YARA rules directory not found at: {self._rules_dir}")
            raise FileNotFoundError(
                f"YARA rules directory not found at: {self._rules_dir}"
            )

        for item in self._rules_dir.iterdir():
            if item.name.endswith((".yara", ".yar")):
                self.logger.debug(f"Found rule file: {item.name}")
                rule_sources[item.name] = item.read_text(encoding="utf-8")

        if not rule_sources:
            self.logger.error(f"No YARA rule files found in '{self._rules_dir}'")
            raise FileNotFoundError(f"No YARA rule files found in '{self._rules_dir}'")

        self.logger.debug(
            f"Compiling {len(rule_sources)} rule file(s): {list(rule_sources.keys())}"
        )
        try:
            rules = yara.compile(sources=rule_sources)
            self._vocabulary = _rule_vocabulary(rule_sources)
            self.logger.debug("YARA rules compiled successfully")
            return rules
        except yara.Error as e:
            self.logger.error("Error compiling YARA rules: %s", type(e).__name__)
            raise

    async def analyze(
        self, content: str, context: Optional[Dict[str, Any]] = None
    ) -> List[SecurityFinding]:
        """Analyze the provided content using YARA rules and return security findings.

        Args:
            content (str): The content to analyze.
            context (Optional[Dict[str, Any]]): Additional context for analysis.
                Can include 'content_type' (e.g., 'description', 'parameters') for better reporting.

        Returns:
            List[SecurityFinding]: The security findings found during the analysis.
        """
        findings = []
        tool_name = context.get("tool_name", "unknown") if context else "unknown"
        content_type = context.get("content_type", "content") if context else "content"

        if not content:
            return findings

        try:
            # Scan the original content and its normalized forms, then merge by
            # namespace and rule. Normalizing alone can remove a detection the
            # raw scan makes (e.g. a trailing Unicode tag decodes to a letter
            # and breaks a word boundary), and no single normalization covers
            # both readings of a format character, so every variant is scanned.
            matches = []
            seen_matches = set()
            for variant in _matching_variants(
                content, getattr(self, "_vocabulary", None)
            ):
                for match in self._rules.match(data=variant):
                    key = (match.namespace, match.rule)
                    if key in seen_matches:
                        continue
                    seen_matches.add(key)
                    matches.append(match)
            rule_names = []  # Collect rule names for summary

            # First pass: collect all rule names
            for match in matches:
                rule_name = match.rule
                if rule_name not in rule_names:
                    rule_names.append(rule_name)

            # Create summary with rule count and names
            if len(rule_names) == 1:
                summary = f"Detected 1 threat: {', '.join([name.replace('_', ' ') for name in rule_names])}"
            else:
                summary = f"Detected {len(rule_names)} threats: {', '.join([name.replace('_', ' ') for name in rule_names])}"

            # Second pass: create findings
            for match in matches:
                rule_name = match.rule
                description = match.meta.get("description", "")
                classification = match.meta.get("classification", "unknown")
                threat_type = match.meta.get("threat_type", "unknown")

                # Use centralized threat mapping (includes severity)
                threat_info = YARA_THREAT_MAPPING.get(threat_type)

                if threat_info:
                    # Severity already included in threat_info mapping
                    mapping = {
                        "category": threat_info["threat_category"],
                        "severity": threat_info["severity"],
                    }
                else:
                    mapping = {"severity": "UNKNOWN", "category": "N/A"}

                findings.append(
                    SecurityFinding(
                        severity=mapping["severity"],
                        summary=summary,
                        analyzer="YARA",
                        threat_category=mapping["category"],
                        details={
                            "tool_name": tool_name,
                            "threat_type": threat_type,
                            "evidence": f"Content matches YARA rule '{rule_name}': {description}",
                            "raw_response": {
                                "rule": rule_name,
                                "classification": classification,
                                "description": description,
                                "threat_type": threat_type,
                            },
                            "content_type": content_type,
                        },
                    )
                )

        except Exception as e:
            self.logger.error("YARA analysis failed: %s", type(e).__name__)
            raise

        return findings
