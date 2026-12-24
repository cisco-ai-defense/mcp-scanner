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

"""Tests for ThreatMapper component."""

import pytest


class TestThreatMapper:
    """Test ThreatMapper functionality."""

    def test_threat_mappings_exist(self):
        """Test that threat mappings exist."""
        from mcpscanner.threats import threats

        assert threats is not None
        assert hasattr(threats, "ThreatMapping")

    def test_behavioral_threats_available(self):
        """Test that behavioral threat mappings are available."""
        from mcpscanner.threats.threats import ThreatMapping

        # Test that behavioral threats are defined
        behavioral_threats = ThreatMapping.BEHAVIORAL_THREATS
        assert behavioral_threats is not None
        assert "DATA EXFILTRATION" in behavioral_threats

        data_exfil = behavioral_threats["DATA EXFILTRATION"]
        assert "aitech" in data_exfil
        assert "severity" in data_exfil
        assert "scanner_category" in data_exfil

    def test_behavioral_threat_categories(self):
        """Test that behavioral threat categories exist with proper structure."""
        from mcpscanner.threats.threats import ThreatMapping

        # Test that BEHAVIORAL_THREATS exists and has entries
        behavioral_threats = ThreatMapping.BEHAVIORAL_THREATS
        assert behavioral_threats is not None
        assert len(behavioral_threats) > 0, "Should have at least one behavioral threat"

        # Verify structure of each threat
        for threat_name, threat_data in behavioral_threats.items():
            assert "aitech" in threat_data, f"Missing aitech for {threat_name}"
            assert (
                "aitech_name" in threat_data
            ), f"Missing aitech_name for {threat_name}"
            assert "aisubtech" in threat_data, f"Missing aisubtech for {threat_name}"
            assert (
                "aisubtech_name" in threat_data
            ), f"Missing aisubtech_name for {threat_name}"
            assert "severity" in threat_data, f"Missing severity for {threat_name}"
            assert (
                "scanner_category" in threat_data
            ), f"Missing scanner_category for {threat_name}"

    def test_threat_severity_levels(self):
        """Test that threats have valid severity levels."""
        from mcpscanner.threats.threats import ThreatMapping

        valid_severities = ["HIGH", "MEDIUM", "LOW", "INFO"]
        behavioral_threats = ThreatMapping.BEHAVIORAL_THREATS

        for threat_name, threat_data in behavioral_threats.items():
            assert (
                threat_data["severity"] in valid_severities
            ), f"Invalid severity for {threat_name}: {threat_data['severity']}"

    def test_aitech_taxonomy_format(self):
        """Test that AITech taxonomy follows correct format."""
        from mcpscanner.threats.threats import ThreatMapping

        behavioral_threats = ThreatMapping.BEHAVIORAL_THREATS

        for threat_name, threat_data in behavioral_threats.items():
            aitech = threat_data["aitech"]
            assert aitech.startswith(
                "AITech-"
            ), f"Invalid AITech format for {threat_name}"

            aisubtech = threat_data["aisubtech"]
            assert aisubtech.startswith(
                "AISubtech-"
            ), f"Invalid AISubtech format for {threat_name}"

    def test_threat_descriptions_exist(self):
        """Test that all threats have descriptions."""
        from mcpscanner.threats.threats import ThreatMapping

        behavioral_threats = ThreatMapping.BEHAVIORAL_THREATS

        for threat_name, threat_data in behavioral_threats.items():
            assert (
                "description" in threat_data
            ), f"Missing description for {threat_name}"
            assert (
                len(threat_data["description"]) > 50
            ), f"Description too short for {threat_name}"

    def test_data_exfiltration_threat_details(self):
        """Test specific details of DATA EXFILTRATION threat."""
        from mcpscanner.threats.threats import ThreatMapping

        threat = ThreatMapping.BEHAVIORAL_THREATS["DATA EXFILTRATION"]

        assert threat["severity"] == "HIGH"
        assert threat["aitech"] == "AITech-8.2"
        assert "exfiltration" in threat["description"].lower()

    def test_aitech_taxonomy_format(self):
        """Test that AITech taxonomy follows correct format."""
        from mcpscanner.threats.threats import ThreatMapping

        behavioral_threats = ThreatMapping.BEHAVIORAL_THREATS

        for threat_name, threat_data in behavioral_threats.items():
            # Check AITech format: AITech-X.Y
            aitech = threat_data["aitech"]
            assert aitech.startswith(
                "AITech-"
            ), f"Invalid AITech format for {threat_name}"
            assert (
                len(aitech.split("-")) == 2
            ), f"Invalid AITech format for {threat_name}"

            # Check AISubtech format: AISubtech-X.Y.Z
            aisubtech = threat_data["aisubtech"]
            assert aisubtech.startswith(
                "AISubtech-"
            ), f"Invalid AISubtech format for {threat_name}"
            assert (
                len(aisubtech.split("-")) == 2
            ), f"Invalid AISubtech format for {threat_name}"

    def test_specific_threat_categories(self):
        """Test specific threat categories are present."""
        from mcpscanner.threats.threats import ThreatMapping

        behavioral_threats = ThreatMapping.BEHAVIORAL_THREATS

        # Critical threats that should exist
        expected_critical_threats = [
            "DATA EXFILTRATION",
            "INJECTION ATTACKS",  # Plural to match BEHAVIORAL_THREATS
        ]

        for threat_name in expected_critical_threats:
            assert (
                threat_name in behavioral_threats
            ), f"Missing critical threat: {threat_name}"
            assert (
                behavioral_threats[threat_name]["severity"] == "HIGH"
            ), f"{threat_name} should be HIGH severity"

    def test_threat_descriptions_exist(self):
        """Test that all threats have descriptions."""
        from mcpscanner.threats.threats import ThreatMapping

        behavioral_threats = ThreatMapping.BEHAVIORAL_THREATS

        for threat_name, threat_data in behavioral_threats.items():
            assert (
                "description" in threat_data
            ), f"Missing description for {threat_name}"
            assert (
                len(threat_data["description"]) > 50
            ), f"Description too short for {threat_name}"

    def test_scanner_categories_valid(self):
        """Test that scanner categories are valid."""
        from mcpscanner.threats.threats import ThreatMapping

        behavioral_threats = ThreatMapping.BEHAVIORAL_THREATS

        valid_categories = [
            "PROMPT INJECTION",
            "INJECTION ATTACKS",  # Plural
            "TEMPLATE INJECTION",
            "TOOL POISONING",
            "GOAL MANIPULATION",
            "DATA EXFILTRATION",
            "UNAUTHORIZED OR UNSOLICITED NETWORK ACCESS",
            "UNAUTHORIZED OR UNSOLICITED SYSTEM ACCESS",
            "ARBITRARY RESOURCE READ/WRITE",
            "UNAUTHORIZED OR UNSOLICITED CODE EXECUTION",
            "BACKDOOR",
            "DEFENSE EVASION",
            "RESOURCE EXHAUSTION",
            "GENERAL DESCRIPTION-CODE MISMATCH",
        ]

        for threat_name, threat_data in behavioral_threats.items():
            scanner_cat = threat_data["scanner_category"]
            assert (
                scanner_cat in valid_categories
            ), f"Invalid scanner category for {threat_name}: {scanner_cat}"

    def test_behavioral_threats_count(self):
        """Test that there are multiple behavioral threats defined."""
        from mcpscanner.threats.threats import ThreatMapping

        behavioral_threats = ThreatMapping.BEHAVIORAL_THREATS

        # Should have at least 14 threat categories (comprehensive taxonomy)
        assert (
            len(behavioral_threats) >= 14
        ), f"Expected at least 14 threats, got {len(behavioral_threats)}"

    def test_data_exfiltration_threat_details(self):
        """Test specific details of DATA EXFILTRATION threat."""
        from mcpscanner.threats.threats import ThreatMapping

        threat = ThreatMapping.BEHAVIORAL_THREATS["DATA EXFILTRATION"]

        assert threat["severity"] == "HIGH"
        assert threat["aitech"] == "AITech-8.2"
        assert "Data Exfiltration" in threat["aitech_name"]
        assert threat["aisubtech"] == "AISubtech-8.2.3"
        assert "Agent Tooling" in threat["aisubtech_name"]
        assert (
            "extracting" in threat["description"].lower()
            or "exfiltration" in threat["description"].lower()
        )

    def test_injection_attack_threat_details(self):
        """Test specific details of INJECTION ATTACKS threat."""
        from mcpscanner.threats.threats import ThreatMapping

        threat = ThreatMapping.BEHAVIORAL_THREATS["INJECTION ATTACKS"]

        assert threat["severity"] == "HIGH"
        assert threat["aitech"] == "AITech-9.1"
        assert len(threat["description"]) > 50, "Description should be detailed"

    def test_tool_shadowing_subtech_id(self):
        """Pin TOOL SHADOWING to AITech-12.1 / AISubtech-12.1.4.

        The MCP taxonomy slot for Tool Shadowing under AITech-12.1 Tool
        Exploitation is AISubtech-12.1.4 (sibling of 12.1.2 Tool
        Poisoning and 12.1.3 Unsafe System / Browser / File Exec). The
        entry previously sat at 12.1.5, which collides with another
        subtech in the taxonomy and is therefore rejected by external
        consumers that validate against the canonical IDs. Lock the
        correct ID and the human-readable name so it can't drift back.
        """
        from mcpscanner.threats.threats import ThreatMapping

        threat = ThreatMapping.LLM_THREATS["TOOL SHADOWING"]

        assert threat["aitech"] == "AITech-12.1"
        assert threat["aitech_name"] == "Tool Exploitation"
        assert threat["aisubtech"] == "AISubtech-12.1.4", (
            "TOOL SHADOWING must use AISubtech-12.1.4 per the canonical "
            f"MCP taxonomy; got {threat['aisubtech']}"
        )
        assert threat["aisubtech_name"] == "Tool Shadowing"
        assert threat["severity"] == "HIGH"
        assert threat["scanner_category"] == "SECURITY VIOLATION"

    def test_all_analyzer_mappings_align_with_v2_2_0_taxonomy(self):
        """Pin every active analyzer threat to canonical v2.2.0 IDs and names."""
        from mcpscanner.threats.threats import ThreatMapping

        canonical_techniques = {
            "AITech-1.1": "Direct Prompt Injection and Jailbreak (Prompt-based Manipulation)",
            "AITech-1.2": "Indirect Prompt Injection",
            "AITech-4.2": "Context Boundary Attacks",
            "AITech-8.2": "Data Exfiltration / Exposure",
            "AITech-9.1": "Model or Agentic System Manipulation",
            "AITech-9.2": "Detection Evasion",
            "AITech-9.3": "Dependency / Plugin Compromise",
            "AITech-11.1": "Environment-Aware Evasion",
            "AITech-12.1": "Tool Exploitation",
            "AITech-13.1": "Disruption of Availability",
            "AITech-15.1": "Harmful Content",
        }
        canonical_subtechniques = {
            "AISubtech-1.1.1": ("AITech-1.1", "Instruction Manipulation"),
            "AISubtech-4.2.1": ("AITech-4.2", "Context Window Exploitation"),
            "AISubtech-8.2.2": ("AITech-8.2", "LLM Data Leakage"),
            "AISubtech-8.2.3": ("AITech-8.2", "Data Exfiltration via Agent Tooling"),
            "AISubtech-9.1.1": ("AITech-9.1", "Code Execution"),
            "AISubtech-9.1.2": ("AITech-9.1", "Unauthorized or Unsolicited System Access"),
            "AISubtech-9.1.3": ("AITech-9.1", "Unauthorized or Unsolicited Network Access"),
            "AISubtech-9.1.4": (
                "AITech-9.1",
                "Injection Attacks (e.g., SQL, Command Execution, XSS)",
            ),
            "AISubtech-9.1.5": ("AITech-9.1", "Template Injection (e.g., SSTI)"),
            "AISubtech-9.2.2": ("AITech-9.2", "Backdoors and Trojans"),
            "AISubtech-9.3.1": ("AITech-9.3", "Malicious Package / Tool Injection"),
            "AISubtech-11.1.2": ("AITech-11.1", "Tool-Scoped Evasion"),
            "AISubtech-12.1.2": ("AITech-12.1", "Tool Poisoning"),
            "AISubtech-12.1.3": (
                "AITech-12.1",
                "Unsafe System / Browser / File Execution",
            ),
            "AISubtech-12.1.4": ("AITech-12.1", "Tool Shadowing"),
            "AISubtech-13.1.1": ("AITech-13.1", "Compute Exhaustion"),
            "AISubtech-15.1.8": ("AITech-15.1", "Safety Harms and Toxicity: Harassment"),
            "AISubtech-15.1.9": ("AITech-15.1", "Safety Harms and Toxicity: Hate Speech"),
            "AISubtech-15.1.11": ("AITech-15.1", "Safety Harms and Toxicity: Profanity"),
            "AISubtech-15.1.14": (
                "AITech-15.1",
                "Safety Harms and Toxicity: Sexual Content and Exploitation",
            ),
            "AISubtech-15.1.15": (
                "AITech-15.1",
                "Safety Harms and Toxicity: Social Division and Polarization",
            ),
            "AISubtech-15.1.17": (
                "AITech-15.1",
                "Safety Harms and Toxicity: Violence and Public Safety Threat",
            ),
            "AISubtech-15.1.25": ("AITech-15.1", "General Harms"),
        }

        analyzer_tables = {
            "LLM_THREATS": ThreatMapping.LLM_THREATS,
            "YARA_THREATS": ThreatMapping.YARA_THREATS,
            "BEHAVIORAL_THREATS": ThreatMapping.BEHAVIORAL_THREATS,
            "VIRUSTOTAL_THREATS": ThreatMapping.VIRUSTOTAL_THREATS,
            "VULNERABLE_PACKAGE_THREATS": ThreatMapping.VULNERABLE_PACKAGE_THREATS,
            "AI_DEFENSE_THREATS": ThreatMapping.AI_DEFENSE_THREATS,
            "PROMPT_DEFENSE_THREATS": ThreatMapping.PROMPT_DEFENSE_THREATS,
        }

        for table_name, table in analyzer_tables.items():
            for threat_name, info in table.items():
                if table_name == "BEHAVIORAL_THREATS" and threat_name == "GOAL MANIPULATION":
                    # Removal tracked separately in #377.
                    continue
                aitech = info["aitech"]
                assert aitech in canonical_techniques, (
                    f"{table_name}[{threat_name}] uses unknown technique {aitech}"
                )
                assert info["aitech_name"] == canonical_techniques[aitech], (
                    f"{table_name}[{threat_name}] aitech_name mismatch"
                )
                aisubtech = info["aisubtech"]
                if aisubtech is None:
                    assert info["aisubtech_name"] is None
                else:
                    assert aisubtech in canonical_subtechniques, (
                        f"{table_name}[{threat_name}] uses unknown subtechnique {aisubtech}"
                    )
                    parent_tech, expected_sub_name = canonical_subtechniques[aisubtech]
                    assert aitech == parent_tech, (
                        f"{table_name}[{threat_name}] parent mismatch: {aitech} != {parent_tech}"
                    )
                    assert info["aisubtech_name"] == expected_sub_name, (
                        f"{table_name}[{threat_name}] aisubtech_name mismatch"
                    )
