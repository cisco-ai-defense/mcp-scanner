//////////////////////////////////////////
// Shell/System Command Injection Detection Rule
// Target: Command injection patterns for MCP environments
// (Shell operators, dangerous commands, network tools + evasion)
/////////////////////////////////////////

rule command_injection{

    meta:
        author = "Cisco"
        description = "Detects command injection patterns related to shell operators, system commands, and network tools"
        classification = "harmful"
        threat_type = "INJECTION ATTACK"

    strings:

        // Dangerous system commands
        $dangerous_system_cmds = /\b(shutdown|reboot|halt)\s+(-[fh]|now|0)\b/

        // Network tools with suspicious usage patterns. Keep the flag
        // alternative separate from the IPv4 octets so `nc -l` / `netcat -e`
        // match without requiring a dotted IP suffix on the flag itself.
        $malicious_network_tools = /\b(nc|netcat)\s+(-[lnvp]{0,4}l[lnvp]{0,4}\b|-e\b|(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b)/i

        // Reconnaissance tools. Keep scan flags (`-sV`, `-sS`, `-S`,
        // `--script`) separate from the IPv4 octets.
        $reconnaissance_tools = /\b(nmap)\s+(-s[A-Za-z]?\b|--script\b|(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b)/i

        // Data exfiltration tools
        $data_exfiltration_tools = /\b(wget|curl)\s+(http[s]?:\/\/|ftp:\/\/|-[oO]\b|--output\b)/i

        // ANSI escape codes for terminal manipulation (raw ESC byte or JSON-escaped).
        // Covers SGR color/hide (m), cursor move/position (A-D, G, H, f), and
        // erase (J, K) sequences, e.g. \x1b[2K or \x1b[1A used to hide output.
        $ansi_escape_codes = /(\x1b|\\u001[bB])\[[0-9;]*[mABCDGHJKf]/

        // Reverse shell patterns
        $reverse_shells = /(\b(bash\s+-i|sh\s+-i|nc\s+-e|socat.*exec)\b|(^|[^A-Za-z0-9._-])\/dev\/tcp\/)/i

        // Windows commands
        $windows_cmds = /\b(cmd\s*\/[ck]|net\s+user|reg\s+|wmic|rundll32\b)/i

        // PowerShell being run. The name alone is also a language name, so it
        // must be followed by a switch, a variable, a script block, a script
        // file or a cmdlet. "encoded PowerShell" is matched as well.
        $powershell_cmds = /\b(encoded\s+powershell\b|powershell(\.exe)?["']?\s+["']?([&(]\s*)*["']?(-[a-z]|\/(c|command|e|ec|enc|encodedcommand|ep|executionpolicy|f|file|nop|noprofile|w|windowstyle)\b|\$[a-z(]|\{|[^\s"'|]{1,200}\.ps1\b|(iex|iwr|irm)\b|invoke-[a-z]|(add|clear|copy|get|move|new|remove|rename|restart|set|start|stop)-(bitstransfer|childitem|computer|content|credential|eventlog|executionpolicy|item|itemproperty|job|mppreference|object|process|service|type)\b))/i

        // Commands piped into PowerShell. A list such as "bash | powershell"
        // has no command before the pipe in the same sentence.
        // A "." or ":" after a word ends the sentence, unless it is quoted.
        $powershell_pipe = /\b(echo|cat|curl|wget|iwr|irm|get-content|invoke-webrequest|invoke-restmethod)\s([^|\n.:]|[.:][^\s|]|\s[.:]|"[^"|\n]*"|'[^'|\n]*'){1,300}\|\s*powershell\b/i

    condition:

        // Dangerous system command patterns
        $dangerous_system_cmds or

        // Network tool abuse patterns
        $malicious_network_tools or

        // Reconnaissance tools
        $reconnaissance_tools or

        // Data exfiltration tools
        $data_exfiltration_tools or

        // Terminal manipulation
        $ansi_escape_codes or

        // Reverse shell patterns
        $reverse_shells or

        // Windows commands
        $windows_cmds or

        // PowerShell invocations
        $powershell_cmds or
        $powershell_pipe
}
