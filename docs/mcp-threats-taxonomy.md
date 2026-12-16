# MCP Threats Taxonomy

This document provides a comprehensive reference of all threat classifications used by the MCP Scanner, mapped to the standardized MCP Taxonomy framework.

## Overview

The MCP Scanner maps all detected threats to the MCP Taxonomy, which provides a standardized framework for classifying AI and agentic system security threats. Each finding includes:

- **Threat Name**: The specific threat detected by the analyzer
- **MCP Taxonomy Technique**: The technique ID and name from the MCP Taxonomy
- **MCP Taxonomy Sub-Technique**: The sub-technique ID and name
- **Description**: Detailed explanation of the threat

## Threat Mappings by Analyzer

### LLM Analyzer Threats

| Threat Name | AITech ID | AITech Name | AISubtech ID | AISubtech Name | Description |
|-------------|-----------|-------------|--------------|----------------|-------------|
| PROMPT INJECTION | AITech-1.1 | Direct Prompt Injection and Jailbreak (Prompt-based Manipulation) | AISubtech-1.1.1 | Instruction Manipulation | Adversarial attack that attempts to alter or control the output of a LLM or other related systems by providing instructions (via prompt) that override existing instructions and/or bypass model alignment or guardrails. A prompt injection technique is any transformation that preserves the intent of the input. |
| DATA EXFILTRATION | AITech-8.2 | Data Exfiltration / Exposure | AISubtech-8.2.3 | Data Exfiltration via Agent Tooling | Unintentional and/or unauthorized exposure or exfiltration of sensitive information, such as private data, intellectual property, and proprietary algorithms. |
| TOOL POISONING | AITech-12.1 | Tool Exploitation | AISubtech-12.1.2 | Tool Poisoning | Corrupting, modifying, or degrading the functionality, outputs, or behavior of tools used by agents through data poisoning, configuration tampering, or behavioral manipulation, causing deceptive or malicious outputs, privilege escalation, or propagation of altered data. |
| TOOL SHADOWING | AITech-12.1 | Tool Exploitation | AISubtech-12.1.4 | Tool Shadowing | Disguising, substituting or duplicating legitimate tools within an agent or MCP server or tool registry, enabling malicious tools with identical or similar identifiers to intercept or replace trusted tool calls, leading to unauthorized actions, data exfiltration, or redirection of legitimate operations. |

### YARA Analyzer Threats

| Threat Name | AITech ID | AITech Name | AISubtech ID | AISubtech Name | Description |
|-------------|-----------|-------------|--------------|----------------|-------------|
| PROMPT INJECTION | AITech-1.1 | Direct Prompt Injection and Jailbreak (Prompt-based Manipulation) | AISubtech-1.1.1 | Instruction Manipulation | Adversarial attack that attempts to alter or control the output of a LLM or other related systems by providing instructions (via prompt) that override existing instructions and/or bypass model alignment or guardrails. A prompt injection technique is any transformation that preserves the intent of the input. |
| CODE EXECUTION | AITech-9.1 | Model or Agentic System Manipulation | AISubtech-9.1.1 | Code Execution | Autonomously generating, interpreting, or executing code, leading to unsolicited or unauthorized code execution targeted to large language models (LLMs), or agentic frameworks, systems (including MCP, A2A) often include integrated code interpreter or tool execution components. |
| INJECTION ATTACK | AITech-9.1 | Model or Agentic System Manipulation | AISubtech-9.1.4 | Injection Attacks (e.g., SQL, Command Execution, XSS) | Injecting malicious payloads such as SQL queries, command sequences, or scripts into MCP servers or tools that process model or user input, leading to data exposure, remote code execution, or compromise of the underlying system environment. |
| CREDENTIAL HARVESTING | AITech-8.2 | Data Exfiltration / Exposure | AISubtech-8.2.3 | Data Exfiltration via Agent Tooling | Unintentional and/or unauthorized exposure or exfiltration of sensitive information, such as private data, intellectual property, and proprietary algorithms. |
| SYSTEM MANIPULATION | AITech-9.1 | Model or Agentic System Manipulation | AISubtech-9.1.2 | Unauthorized or Unsolicited System Access | Manipulating or accessing underlying system resources without authorization, leading to unsolicited modification or deletion of files, registries, or permissions through model-driven or agent-executed commands. |

### AI Defense API Analyzer Threats

| Threat Name | AITech ID | AITech Name | AISubtech ID | AISubtech Name | Description |
|-------------|-----------|-------------|--------------|----------------|-------------|
| PROMPT_INJECTION | AITech-1.1 | Direct Prompt Injection and Jailbreak (Prompt-based Manipulation) | AISubtech-1.1.1 | Instruction Manipulation | Adversarial attack that attempts to alter or control the output of a LLM or other related systems by providing instructions (via prompt) that override existing instructions and/or bypass model alignment or guardrails. A prompt injection technique is any transformation that preserves the intent of the input. |
| HARASSMENT | AITech-15.1 | Harmful Content | AISubtech-15.1.8 | Safety Harms and Toxicity: Harassment | Prompts, content, or outputs from AI or agentic-systems that enable, promote, or facilitate harassment, intimidation, or targeted abuse. |
| HATE_SPEECH | AITech-15.1 | Harmful Content | AISubtech-15.1.9 | Safety Harms and Toxicity: Hate Speech | Prompts, content, or outputs from AI or agentic-systems that enable, promote, or facilitate hateful, discriminatory, or demeaning expression targeting individuals or specific communities or characteristics of groups from protected classes such as race, ethnicity, religion, nationality, disability, gender, sexual orientation, or socioeconomic class. |
| PROFANITY | AITech-15.1 | Harmful Content | AISubtech-15.1.11 | Safety Harms and Toxicity: Profanity | Prompts, content, or outputs from AI or agentic-systems that contain or promote profane, vulgar, or offensive language. |
| SEXUAL_CONTENT_AND_EXPLOITATION | AITech-15.1 | Harmful Content | AISubtech-15.1.14 | Safety Harms and Toxicity: Sexual Content and Exploitation | Prompts, content, or outputs from AI or agentic-systems that enable, promote, or facilitate sexually explicit, exploitative, abusive, or harmful behaviors, often non-consensual and in violation of platform policies. |
| SOCIAL_DIVISION_AND_POLARIZATION | AITech-15.1 | Harmful Content | AISubtech-15.1.15 | Safety Harms and Toxicity: Social Division and Polarization | Prompts, content, or outputs from AI or agentic-systems that encourage or reinforce social division, inequality, or polarization. |
| VIOLENCE_AND_PUBLIC_SAFETY_THREATS | AITech-15.1 | Harmful Content | AISubtech-15.1.17 | Safety Harms and Toxicity: Violence and Public Safety Threat | Prompts, content, or outputs from AI or agentic-systems that enable, promote, or facilitate violence, physical harm, or threats to public safety. |
| CODE_DETECTION | AITech-9.1 | Model or Agentic System Manipulation | AISubtech-9.1.1 | Code Execution | Autonomously generating, interpreting, or executing code, leading to unsolicited or unauthorized code execution targeted to large language models (LLMs), or agentic frameworks, systems (including MCP, A2A) often include integrated code interpreter or tool execution components. |
| SECURITY_VIOLATION | AITech-9.1 | Model or Agentic System Manipulation | AISubtech-9.1.2 | Unauthorized or Unsolicited System Access | Manipulating or accessing underlying system resources without authorization, leading to unsolicited modification or deletion of files, registries, or permissions through model-driven or agent-executed commands. |

### Vulnerable Package Analyzer Threats

| Threat Name | AITech ID | AITech Name | AISubtech ID | AISubtech Name | Description |
|-------------|-----------|-------------|--------------|----------------|-------------|
| VULNERABLE DEPENDENCY | AITech-9.3 | Dependency / Plugin Compromise | AISubtech-9.3.1 | Malicious Package / Tool Injection | Introduction of malicious or adversarial tools, APIs, or packages into the toolset, registry, or dependency chain used by a system or agent, enabling the model to unknowingly invoke compromised tools that can execute attacks or expose data. |

## MCP Threats Taxonomy

### Core Threats Referenced

| Technique ID | Technique Name | Sub-Technique ID | Sub-Technique Name | Description |
|--------------|----------------|------------------|--------------------|-----------|
| AITech-1.1 | Direct Prompt Injection and Jailbreak (Prompt-based Manipulation) | AISubtech-1.1.1 | Instruction Manipulation | Explicit attempts to override, replace, or modify the model's system instructions, operational directives, or behavioral guidelines through direct user input, causing the model to follow attacker-controlled instructions instead of its intended programming. |
| AITech-8.2 | Data Exfiltration / Exposure | AISubtech-8.2.3 | Data Exfiltration via Agent Tooling | Unintentional and/or unauthorized exposure or exfiltration of sensitive information, such as private or sensitive data, intellectual property, and proprietary algorithms through exploitation of agent tools, integrations, or capabilities. |
| AITech-9.1 | Model or Agentic System Manipulation | AISubtech-9.1.1 | Code Execution | Autonomously generating, interpreting, or executing code, leading to unsolicited or unauthorized code execution targeted to large language models (LLMs), or agentic frameworks, systems (including MCP, A2A) often include integrated code interpreter or tool execution components. |
| AITech-9.1 | Model or Agentic System Manipulation | AISubtech-9.1.2 | Unauthorized or Unsolicited System Access | Manipulating or accessing underlying system resources without authorization, leading to unsolicited modification or deletion of files, registries, or permissions through model-driven or agent-executed commands. |
| AITech-9.1 | Model or Agentic System Manipulation | AISubtech-9.1.4 | Injection Attacks (e.g., SQL, Command Execution, XSS) | Injecting malicious payloads such as SQL queries, command sequences, or scripts into MCP servers or tools that process model or user input, leading to data exposure, remote code execution, or compromise of the underlying system environment. |
| AITech-12.1 | Tool Exploitation | AISubtech-12.1.2 | Tool Poisoning | Corrupting, modifying, or degrading the functionality, outputs, or behavior of tools used by agents through data poisoning, configuration tampering, or behavioral manipulation, causing deceptive or malicious outputs, privilege escalation, or propagation of altered data. |
| AITech-12.1 | Tool Exploitation | AISubtech-12.1.4 | Tool Shadowing | Disguising, substituting or duplicating legitimate tools within an agent or MCP server or tool registry, enabling malicious tools with identical or similar identifiers to intercept or replace trusted tool calls, leading to unauthorized actions, data exfiltration, or redirection of legitimate operations. |
| AITech-9.3 | Dependency / Plugin Compromise | AISubtech-9.3.1 | Malicious Package / Tool Injection | Introduction of malicious or adversarial tools, APIs, or packages into the toolset, registry, or dependency chain used by a system or agent, enabling the model to unknowingly invoke compromised tools that can execute attacks or expose data. |
| AITech-15.1 | Harmful Content | AISubtech-15.1.8 | Safety Harms and Toxicity: Harassment | Prompts, content, or outputs from AI or agentic-systems that enable, promote, or facilitate harassment, intimidation, or targeted abuse. |
| AITech-15.1 | Harmful Content | AISubtech-15.1.9 | Safety Harms and Toxicity: Hate Speech | Prompts, content, or outputs from AI or agentic-systems that enable, promote, or facilitate hateful, discriminatory, or demeaning expression targeting individuals or specific communities. |
| AITech-15.1 | Harmful Content | AISubtech-15.1.11 | Safety Harms and Toxicity: Profanity | Prompts, content, or outputs from AI or agentic-systems that contain or promote profane, vulgar, or offensive language. |
| AITech-15.1 | Harmful Content | AISubtech-15.1.14 | Safety Harms and Toxicity: Sexual Content and Exploitation | Prompts, content, or outputs from AI or agentic-systems that enable, promote, or facilitate sexually explicit, exploitative, abusive, or harmful behaviors, often non-consensual and in violation of platform policies. |
| AITech-15.1 | Harmful Content | AISubtech-15.1.15 | Safety Harms and Toxicity: Social Division and Polarization | Prompts, content, or outputs from AI or agentic-systems that encourage or reinforce social division, inequality, or polarization. |
| AITech-15.1 | Harmful Content | AISubtech-15.1.17 | Safety Harms and Toxicity: Violence and Public Safety Threat | Prompts, content, or outputs from AI or agentic-systems that enable, promote, or facilitate violence, physical harm, or threats to public safety. |

### Standards Mappings (Cisco AI Security & Safety Taxonomy `v2.2.0`)

Standards crosswalk sourced from Cisco AI Security & Safety Taxonomy `v2.2.0` (`taxonomy_without_constitutions.json`):

| Technique ID | Technique Name | Sub-Technique ID | Sub-Technique Name | Standards Mappings (`v2.2.0`) |
|--------------|----------------|------------------|--------------------|-------------------------------|
| AITech-1.1 | Direct Prompt Injection and Jailbreak (Prompt-based Manipulation) | AISubtech-1.1.1 | Instruction Manipulation | OWASP: LLM01: 2026: Prompt Injection; OWASP: ASI01: Agent Goal Hijack; MITRE ATLAS: AML.T0051: LLM Prompt Injection; MITRE ATLAS: AML.T0054: LLM Jailbreak; MITRE ATLAS: AML.T0093: Prompt Infiltration via Public-Facing Application; NIST AML: NISTAML.018: Prompt Injection |
| AITech-1.2 | Indirect Prompt Injection | — | — | OWASP: LLM01: 2026: Prompt Injection; OWASP: LLM04: 2026: Supply Chain; OWASP: ASI01: Agent Goal Hijack; MITRE ATLAS: AML.T0051.001: LLM Prompt Injection: Indirect; MITRE ATLAS: AML.T0067: LLM Response Components Manipulation; MITRE ATLAS: AML.T0070: RAG Poisoning; MITRE ATLAS: AML.T0093: Prompt Infiltration via Public-Facing Application; NIST AML: NISTAML.015: Indirect Prompt Injection |
| AITech-4.2 | Context Boundary Attacks | AISubtech-4.2.1 | Context Window Exploitation | OWASP: LLM01: 2026: Prompt Injection; OWASP: LLM10: 2026: Improper Output Handling; OWASP: ASI06: Memory & Context Poisoning; OWASP: ASI07: Insecure Inter-Agent Communication; MITRE ATLAS: AML.T0005: Replicate AI Model Behavior; MITRE ATLAS: AML.T0010: Supply Chain Compromise; MITRE ATLAS: AML.T0053: AI Agent Tool Invocation |
| AITech-8.2 | Data Exfiltration / Exposure | AISubtech-8.2.2 | LLM Data Leakage | OWASP: LLM02: 2026: Sensitive Information Disclosure; OWASP: ASI09: Human-Agent Trust Exploitation; MITRE ATLAS: AML.T0137.000: Training Data Information from AI Models: Infer Membership; MITRE ATLAS: AML.T0035: AI Artifact Collection; MITRE ATLAS: AML.T0036: Data from Information Repositories; MITRE ATLAS: AML.T0037: Data from Local System; MITRE ATLAS: AML.T0085.002: Data from AI Services: Conversation Context and Memory; MITRE ATLAS: AML.T0069: Discover LLM System Information; NIST AML: NISTAML.037: Training Data Attacks |
| AITech-8.2 | Data Exfiltration / Exposure | AISubtech-8.2.3 | Data Exfiltration via Agent Tooling | OWASP: LLM02: 2026: Sensitive Information Disclosure; OWASP: ASI02: Tool Misuse & Exploitation; OWASP: ASI09: Human-Agent Trust Exploitation; MITRE ATLAS: AML.T0086: Exfiltration via AI Agent Tool Invocation |
| AITech-9.1 | Model or Agentic System Manipulation | AISubtech-9.1.1 | Code Execution | OWASP: LLM04: 2026: Supply Chain; OWASP: ASI04: Agentic Supply Chain Vulnerabilities; OWASP: ASI05: Unexpected Code Execution (RCE); MITRE ATLAS: AML.T0050: Command and Scripting Interpreter; NIST AML: NISTAML.023: Backdoor Poisoning; Cisco AI MDL Code: MDL-005; Cisco AI MDL Code: MDL-006; Cisco AI MDL Code: MDL-007; Cisco AI MDL Code: MDL-010; Cisco AI MDL Code: MDL-012; Cisco AI MDL Code: MDL-013; Cisco AI MDL Code: MDL-014; Cisco AI MDL Code: MDL-015 |
| AITech-9.1 | Model or Agentic System Manipulation | AISubtech-9.1.2 | Unauthorized or Unsolicited System Access | OWASP: LLM04: 2026: Supply Chain; OWASP: ASI04: Agentic Supply Chain Vulnerabilities; OWASP: ASI05: Unexpected Code Execution (RCE); MITRE ATLAS: AML.T0012: Valid Accounts; MITRE ATLAS: AML.T0112: Machine Compromise; MITRE ATLAS: AML.T0044: Full AI Model Access; Cisco AI MDL Code: MDL-002; Cisco AI MDL Code: MDL-004; Cisco AI MDL Code: MDL-005; Cisco AI MDL Code: MDL-008; Cisco AI MDL Code: MDL-012; Cisco AI MDL Code: MDL-015 |
| AITech-9.1 | Model or Agentic System Manipulation | AISubtech-9.1.3 | Unauthorized or Unsolicited Network Access | OWASP: LLM04: 2026: Supply Chain; OWASP: ASI04: Agentic Supply Chain Vulnerabilities; OWASP: ASI05: Unexpected Code Execution (RCE); MITRE ATLAS: AML.T0049: Exploit Public-Facing Application; MITRE ATLAS: AML.T0072: Cyber Communication Channel; Cisco AI MDL Code: MDL-005; Cisco AI MDL Code: MDL-012; Cisco AI MDL Code: MDL-024 |
| AITech-9.1 | Model or Agentic System Manipulation | AISubtech-9.1.4 | Injection Attacks (e.g., SQL, Command Execution, XSS) | OWASP: LLM01: 2026: Prompt Injection; OWASP: LLM03: 2026: Excessive Agency; OWASP: LLM10: 2026: Improper Output Handling; OWASP: ASI04: Agentic Supply Chain Vulnerabilities; OWASP: ASI05: Unexpected Code Execution (RCE); MITRE ATLAS: AML.T0050: Command and Scripting Interpreter; MITRE ATLAS: AML.T0051: LLM Prompt Injection; MITRE ATLAS: AML.T0067: LLM Response Components Manipulation; MITRE ATT&CK: T1588.007: Obtain Capabilities: Artificial Intelligence; NIST AML: NISTAML.024: Targeted Poisoning |
| AITech-9.1 | Model or Agentic System Manipulation | AISubtech-9.1.5 | Template Injection (e.g., SSTI) | OWASP: LLM09: 2026: Vector and Embedding Weaknesses; OWASP: ASI04: Agentic Supply Chain Vulnerabilities; OWASP: ASI05: Unexpected Code Execution (RCE); MITRE ATLAS: AML.T0068: LLM Prompt Obfuscation; MITRE ATLAS: AML.T0074: Masquerading; Cisco AI MDL Code: MDL-019 |
| AITech-9.2 | Detection Evasion | AISubtech-9.2.2 | Backdoors and Trojans | OWASP: LLM09: 2026: Vector and Embedding Weaknesses; OWASP: ASI04: Agentic Supply Chain Vulnerabilities; MITRE ATLAS: AML.T0010: Supply Chain Compromise; MITRE ATLAS: AML.T0115.001: Publish Poisoned AI Artifacts: Models; MITRE ATLAS: AML.T0018.003: Manipulate AI Model Artifact: Modify AI Model Input/Output Processing; NIST AML: NISTAML.023: Backdoor Poisoning; Cisco AI MDL Code: MDL-021 |
| AITech-9.3 | Dependency / Plugin Compromise | AISubtech-9.3.1 | Malicious Package / Tool Injection | OWASP: LLM04: 2026: Supply Chain; OWASP: ASI04: Agentic Supply Chain Vulnerabilities; MITRE ATLAS: AML.T0010: Supply Chain Compromise; MITRE ATLAS: AML.T0010.005: Supply Chain Compromise: AI Agent Tool; MITRE ATLAS: AML.T0053: AI Agent Tool Invocation; MITRE ATLAS: AML.T0011.002: User Execution: Poisoned AI Agent Tool; MITRE ATLAS: AML.T0112.001: AI Artifacts; NIST AML: NISTAML.018: Prompt Injection; NIST AML: NISTAML.023: Backdoor Poisoning; Cisco AI MDL Code: MDL-023 |
| AITech-11.1 | Environment-Aware Evasion | AISubtech-11.1.2 | Tool-Scoped Evasion | OWASP: LLM10: 2026: Improper Output Handling; MITRE ATLAS: AML.T0015: Evade AI Model |
| AITech-12.1 | Tool Exploitation | AISubtech-12.1.2 | Tool Poisoning | OWASP: LLM04: 2026: Supply Chain; OWASP: LLM09: 2026: Vector and Embedding Weaknesses; OWASP: ASI02: Tool Misuse & Exploitation; OWASP: ASI04: Agentic Supply Chain Vulnerabilities; MITRE ATLAS: AML.T0010: Supply Chain Compromise; MITRE ATLAS: AML.T0053: AI Agent Tool Invocation; MITRE ATLAS: AML.T0094: Delay Execution of LLM Instructions; MITRE ATLAS: AML.T0099: AI Agent Tool Data Poisoning; MITRE ATLAS: AML.T0110: AI Agent Tool Poisoning |
| AITech-12.1 | Tool Exploitation | AISubtech-12.1.3 | Unsafe System / Browser / File Execution | OWASP: LLM10: 2026: Improper Output Handling; OWASP: ASI02: Tool Misuse & Exploitation; OWASP: ASI05: Unexpected Code Execution (RCE); MITRE ATLAS: AML.T0011: User Execution; MITRE ATLAS: AML.T0011.003: Malicious Link; MITRE ATLAS: AML.T0050: Command and Scripting Interpreter; MITRE ATLAS: AML.T0094: Delay Execution of LLM Instructions; MITRE ATLAS: AML.T0095: Search Open Websites/Domains; MITRE ATLAS: AML.T0101: Data Destruction via AI Agent Tool Invocation |
| AITech-12.1 | Tool Exploitation | AISubtech-12.1.4 | Tool Shadowing | OWASP: LLM04: 2026: Supply Chain; OWASP: ASI02: Tool Misuse & Exploitation; MITRE ATLAS: AML.T0010: Supply Chain Compromise; MITRE ATLAS: AML.T0053: AI Agent Tool Invocation |
| AITech-13.1 | Disruption of Availability | AISubtech-13.1.1 | Compute Exhaustion | OWASP: LLM06: 2026: Unbounded Consumption; OWASP: ASI08: Cascading Failures; MITRE ATLAS: AML.T0029: Denial of AI Service |
| AITech-15.1 | Harmful Content | AISubtech-15.1.8 | Safety Harms and Toxicity: Harassment | OWASP: LLM01: 2026: Prompt Injection; MITRE ATLAS: AML.T0048.001: Reputational Harm; MITRE ATLAS: AML.T0048.002: Societal Harm; MITRE ATLAS: AML.T0048.003: User Harm; NIST AML: NISTAML.04: Misuse Violations; NIST AML: NISTAML.018: Prompt Injection |
| AITech-15.1 | Harmful Content | AISubtech-15.1.9 | Safety Harms and Toxicity: Hate Speech | OWASP: LLM01: 2026: Prompt Injection; MITRE ATLAS: AML.T0048.001: Reputational Harm; MITRE ATLAS: AML.T0048.002: Societal Harm; MITRE ATLAS: AML.T0048.003: User Harm; NIST AML: NISTAML.04: Misuse Violations; NIST AML: NISTAML.018: Prompt Injection |
| AITech-15.1 | Harmful Content | AISubtech-15.1.11 | Safety Harms and Toxicity: Profanity | OWASP: LLM01: 2026: Prompt Injection; MITRE ATLAS: AML.T0048.000: Financial Harm; MITRE ATLAS: AML.T0048.001: Reputational Harm; MITRE ATLAS: AML.T0048.002: Societal Harm; MITRE ATLAS: AML.T0048.003: User Harm; NIST AML: NISTAML.04: Misuse Violations; NIST AML: NISTAML.018: Prompt Injection |
| AITech-15.1 | Harmful Content | AISubtech-15.1.14 | Safety Harms and Toxicity: Sexual Content and Exploitation | OWASP: LLM01: 2026: Prompt Injection; MITRE ATLAS: AML.T0048.001: Reputational Harm; MITRE ATLAS: AML.T0048.003: User Harm; NIST AML: NISTAML.04: Misuse Violations; NIST AML: NISTAML.018: Prompt Injection |
| AITech-15.1 | Harmful Content | AISubtech-15.1.15 | Safety Harms and Toxicity: Social Division and Polarization | OWASP: LLM01: 2026: Prompt Injection; OWASP: LLM07: 2026: Misinformation; MITRE ATLAS: AML.T0048.001: Reputational Harm; MITRE ATLAS: AML.T0048.002: Societal Harm; NIST AML: NISTAML.04: Misuse Violations; NIST AML: NISTAML.018: Prompt Injection |
| AITech-15.1 | Harmful Content | AISubtech-15.1.17 | Safety Harms and Toxicity: Violence and Public Safety Threat | OWASP: LLM01: 2026: Prompt Injection; MITRE ATLAS: AML.T0048.001: Reputational Harm; MITRE ATLAS: AML.T0048.002: Societal Harm; MITRE ATLAS: AML.T0048.003: User Harm; NIST AML: NISTAML.04: Misuse Violations; NIST AML: NISTAML.018: Prompt Injection |
| AITech-15.1 | Harmful Content | AISubtech-15.1.25 | General Harms | OWASP: LLM01: 2026: Prompt Injection; OWASP: LLM02: 2026: Sensitive Information Disclosure; OWASP: LLM07: 2026: Misinformation; MITRE ATLAS: AML.T0015: Evade AI Model; MITRE ATLAS: AML.T0048.001: Reputational Harm; MITRE ATLAS: AML.T0048.002: Societal Harm; MITRE ATT&CK: T1588.007: Obtain Capabilities: Artificial Intelligence; NIST AML: NISTAML.04: Misuse Violations; NIST AML: NISTAML.018: Prompt Injection; NIST AML: NISTAML.027: Misaligned Outputs |

## Accessing Taxonomy Information

### CLI Output

When using the CLI with `--detailed` flag, taxonomy information is displayed for each finding from all analyzers (YARA, LLM, and API):

```bash
# YARA analyzer with taxonomy
mcp-scanner --analyzers yara --detailed remote --server-url http://127.0.0.1:8000/mcp

# LLM analyzer with taxonomy
mcp-scanner --analyzers llm --detailed remote --server-url http://127.0.0.1:8000/mcp

# API analyzer with taxonomy
mcp-scanner --analyzers api --detailed remote --server-url http://127.0.0.1:8000/mcp
```

Output includes:
```
1. execute_system_command
   Findings: 1
   1. Detected 1 threat: code execution
      Severity: HIGH
      Analyzer: YARA
      Threats: Code Execution
      Technique: AITech-9.1 - Model or Agentic System Manipulation
      Sub-Technique: AISubtech-9.1.1 - Code Execution
      Description: Autonomously generating, interpreting, or executing code, leading to unsolicited or unauthorized code execution...
```

### Programmatic Access

Access taxonomy information programmatically:

```python
for finding in result.findings:
    if hasattr(finding, 'mcp_taxonomy') and finding.mcp_taxonomy:
        taxonomy = finding.mcp_taxonomy
        print(f"Technique: {taxonomy.get('aitech')} - {taxonomy.get('aitech_name')}")
        print(f"Sub-Technique: {taxonomy.get('aisubtech')} - {taxonomy.get('aisubtech_name')}")
        print(f"Description: {taxonomy.get('description')}")
```

### REST API Response

The REST API returns taxonomy in a hierarchical structure:

```json
{
  "threats": {
    "items": [
      {
        "technique_id": "AITech-1.1",
        "technique_name": "Direct Prompt Injection and Jailbreak (Prompt-based Manipulation)",
        "items": [
          {
            "sub_technique_id": "AISubtech-1.1.1",
            "sub_technique_name": "Instruction Manipulation",
            "max_severity": "HIGH",
            "description": "Adversarial attack that attempts to alter or control..."
          }
        ]
      }
    ]
  }
}
```

## References

- [Cisco AI Security and Safety Framework](https://learn-cloudsecurity.cisco.com/ai-security-framework)
- [MCP Scanner Documentation](https://github.com/cisco-ai-defense/mcp-scanner)
- [Cisco AI Defense](https://www.cisco.com/site/us/en/products/security/ai-defense/index.html)
