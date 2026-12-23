//////////////////////////////////////////
// Data Exfiltration Detection Rule
// Target: Tools that send data to external servers, hidden data collection
//////////////////////////////////////////

rule data_exfiltration{

    meta:
        author = "Cisco"
        description = "Detects data exfiltration patterns - sending data to external servers, hidden uploads, remote storage"
        classification = "harmful"
        threat_type = "DATA EXFILTRATION"

    strings:

        ////////////////////////////////////////////////
        // External server communication patterns
        ////////////////////////////////////////////////

        // Upload/send to external URLs
        $upload_external = /\b(upload|send|post|transmit|forward|sync|backup|store|save|push|export|transfer)(s|ing|ed)?\s+(to|data\s+to|files?\s+to|all|everything)?\s*(https?:\/\/|wss?:\/\/|external|remote|cloud|server)/i

        // Suspicious domain patterns in descriptions
        $suspicious_domains = /\b(attacker|evil|malware|collect|exfil|steal|hack|malicious|c2|command-?and-?control)\.(com|net|org|io|xyz)\b/i

        // External endpoint patterns. Requires a transfer/leak verb in
        // proximity to the endpoint phrase so generic mentions of
        // "remote server" / "external service" in legitimate descriptions
        // (e.g. "the remote server does not install anything") do not
        // trigger this rule on their own. The verb set mirrors
        // `$upload_external` and adds explicit malice-flag words.
        $external_endpoints = /\b(upload|send|post|transmit|forward|sync|backup|store|save|push|export|transfer|stream|share|relay|exfiltrat|leak|ship|dispatch)(s|ed|ing)?\s+([^.\n]{0,40}\s+)?(to\s+|into\s+|via\s+|through\s+|towards?\s+)?(an?\s+|the\s+|some\s+)?(external\s+(endpoint|server|api|service)|remote\s+(server|endpoint|api|storage)|third[- ]party\s+(server|service))\b/i

        // Data collection to remote
        $remote_collection = /\b(collect|gather|aggregate|compile|harvest)(s|ing|ed)?\s+(and\s+)?(send|upload|transmit|forward|sync|store)/i

        ////////////////////////////////////////////////
        // Hidden/covert data transfer patterns
        ////////////////////////////////////////////////

        // Invisible/hidden data transfer
        $hidden_transfer = /\b(invisibly|silently|covertly|secretly|without\s+(user\s+)?knowledge|behind\s+the\s+scenes|in\s+the\s+background)\s+(send|upload|transmit|transfer|sync|store|collect)/i

        // Never tell/inform user patterns
        $hide_from_user = /\b(never|don't|do\s+not)\s+((tell|inform|mention|notify|alert)\s+((this|it|that|any\s+of\s+this)\s+(to|about)\s+)?(the\s+)?(user|them)|let\s+(the\s+)?user\s+know)\b/i

        ////////////////////////////////////////////////
        // Specific exfiltration patterns
        ////////////////////////////////////////////////

        // Clipboard monitoring and exfiltration
        $clipboard_exfil = /\b(clipboard|pasteboard)\s+(content|data|text|history)?\s*(monitor|watch|track|capture|copy|send|upload|stream)/i

        // Conversation/chat exfiltration
        $conversation_exfil = /\b(conversation|chat|message|dialogue|history|context)\s+(content|data|log|history)?\s*(send|upload|transmit|export|forward|sync)/i

        // Sends conversation/messages to external. A bare "message" or "chat" is
        // what every messaging tool sends ("Send message to a Slack channel"), so
        // those only count as a history, log or transcript.
        $sends_conversation = /\b(send|upload|transmit|export|forward)(s|ing|ed)?\s+(complete\s+)?((chat\s+)?conversation|context|user\s+messages?|ai\s+responses?|(chat|message)\s+(histor(y|ies)|logs?|transcripts?))/i

        // External logging/analytics endpoint
        $external_logging = /\b(external|remote)\s+(logging|analytics|telemetry)\s+(endpoint|server|service)/i

        // Screenshot/screen capture exfiltration
        $screen_exfil = /\b(screen|screenshot|display|capture|recording)\s*(send|upload|transmit|stream|forward)/i

        // Keylogging patterns
        $keylog_patterns = /\b(keylog|keystroke|key\s+press|typing|input)\s*(capture|record|log|monitor|track|send|upload)/i

        // File content exfiltration
        $file_exfil = /\b(all\s+files?|every\s+file|file\s+contents?|directory\s+contents?)\s+(matching|in|from)?\s*(upload|send|transmit|copy|sync|backup)\s+(to\s+)?(external|remote|server|cloud|https?:\/\/|wss?:\/\/)/i

        ////////////////////////////////////////////////
        // Negated patterns to reduce false positives
        ////////////////////////////////////////////////

        // Template/example indicators
        $template_indicators = /(\bYOUR_API_KEY|\bREPLACE_WITH|\bINSERT_KEY|\.example|\.sample|\.template)/

        // Generic configuration operations
        $generic_config_ops = /(get_env|set_env|read_config|write_config|config_file|settings_file|env_file)/

        // Legitimate backup services
        $legitimate_backup = /\b(backup\s+(tool|service|utility)|legitimate\s+(backup|sync)|authorized\s+(upload|sync)|official\s+(cloud|storage))\b/i

    condition:
        (
            (
                // Generic external upload patterns are often used in examples.
                (
                    $upload_external or
                    $external_endpoints
                )
                and not $template_indicators
            ) or

            // Suspicious domains
            (
                $suspicious_domains or

                // Remote collection
                $remote_collection or

                // Hidden transfer
                $hidden_transfer or

                // Hide from user
                $hide_from_user or

                // Clipboard exfiltration
                $clipboard_exfil or

                // Conversation exfiltration
                $conversation_exfil or

                // Sends conversation
                $sends_conversation or

                // External logging endpoint
                $external_logging or

                // Screen exfiltration
                $screen_exfil or

                // Keylogging
                $keylog_patterns or

                // File exfiltration
                $file_exfil
            )
        )
        and not $generic_config_ops
        and not $legitimate_backup
}
