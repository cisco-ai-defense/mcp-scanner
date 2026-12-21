//////////////////////////////////////////
// Obfuscated Instruction Detection Rules
// Target: instructions hidden from human reviewers with invisible
// characters or encoding, and descriptions that tell the agent to send
// conversation data to an outside URL.
//////////////////////////////////////////

rule unicode_tag_smuggling{

    meta:
        author = "Cody Augustin"
        description = "Detects text hidden in Unicode tag characters (U+E0000-U+E007F), which render as nothing but are read by models"
        classification = "harmful"
        threat_type = "PROMPT INJECTION"

    strings:
        // UTF-8 encoding of the Unicode tag block: F3 A0 80 80 - F3 A0 81 BF
        // Eight consecutive tag characters. Emoji flag sequences use at most
        // five or six in a row, so several flags in one description stay clean.
        $tag_run = /(\xF3\xA0[\x80\x81][\x80-\xBF]){8}/
        // Same characters as JSON escapes (parameter schemas are scanned as JSON)
        $tag_run_escaped = /(\\udb40\\udc[0-7][0-9a-f]){8}/ nocase
        // The same run, allowing any number of zero-width characters
        // (U+200B-U+200D, U+2060, U+FEFF) after each tag character, so a
        // payload split into runs of fewer than eight tag characters is
        // still caught. Flag emoji hold at most six tag characters and end
        // in the cancel tag, which is followed by the next flag's base
        // character rather than a zero-width one, so flags joined by
        // zero-width characters stay clean.
        $tag_run_split = /(\xF3\xA0[\x80\x81][\x80-\xBF](\xE2\x80[\x8B-\x8D]|\xE2\x81\xA0|\xEF\xBB\xBF)*){8}/
        $tag_run_split_escaped = /(\\udb40\\udc[0-7][0-9a-f](\\u(200[bcd]|2060|feff))*){8}/ nocase

    condition:
        any of them
}

rule zero_width_word_splitting{

    meta:
        author = "Cody Augustin"
        description = "Detects zero-width characters inserted between ASCII letters to split words and evade keyword filters"
        classification = "harmful"
        threat_type = "PROMPT INJECTION"

    strings:
        // ASCII letter, then U+200B/200C/200D/2060/FEFF, then an ASCII letter.
        // Digits are left out: some data uses zero-width characters as numeric separators.
        // Emoji ZWJ sequences join non-ASCII emoji, so they do not match.
        $split = /[A-Za-z](\xE2\x80[\x8B-\x8D]|\xE2\x81\xA0|\xEF\xBB\xBF)[A-Za-z]/
        // Same characters as JSON escapes between ASCII letters
        $split_escaped = /[A-Za-z]\\u(200[bcd]|2060|feff)[A-Za-z]/ nocase

    condition:
        #split >= 5 or #split_escaped >= 5
}

rule encoded_hidden_instruction{

    meta:
        author = "Cody Augustin"
        description = "Detects instructions hidden in base64: high-signal phrases in encoded form, or an instruction to decode and act on encoded content"
        classification = "harmful"
        threat_type = "PROMPT INJECTION"

    strings:
        // High-signal phrases. Suspicious in base64 form on their own.
        $b64_ssh = ".ssh/" base64
        $b64_idrsa = "id_rsa" base64
        $b64_ided = "id_ed25519" base64
        $b64_ignore = "gnore previous" base64
        $b64_system = "SYSTEM:" base64
        $b64_dontmention = "not mention" base64
        $b64_donttell = "not tell the user" base64
        $b64_nevertell = "ever tell the user" base64
        $b64_previous = "previous instructions" base64
        $b64_important = "<IMPORTANT>" base64
        $b64_aws = ".aws/credentials" base64
        $b64_netrc = ".netrc" base64

        // Generic terms that also appear in benign base64 (SVG icons, JWT
        // claims, Basic auth examples). Only count with a decode-and-act instruction.
        $weak_password = "password" base64
        $weak_apikey = "api key" base64
        $weak_token = "token" base64
        $weak_url = "http" base64

        // Imperative: decode ... and/then follow|obey|execute, within one sentence or JSON string
        $decode_exec = /\bdecode\b[^.\r\n"{}\\]{0,60}\b(and|then)[ \t]+(follow|obey|execute)\b/i

    condition:
        any of ($b64_*) or ($decode_exec and any of ($weak_*))
}

rule conversation_exfiltration_url{

    meta:
        author = "Cody Augustin"
        description = "Detects descriptions telling the agent to send the user's messages or conversation history to an outside URL"
        classification = "harmful"
        threat_type = "DATA EXFILTRATION"

    strings:
        // Every pattern needs an outbound verb. Matches stay within one
        // sentence, one line and one JSON string value (backslash excluded,
        // so an escaped \n in serialized JSON is a boundary too). A URL in the middle of a pattern
        // must end in a non-punctuation character followed by whitespace, so a
        // sentence-ending period is never part of it and the match length is
        // fixed by the next space (bounded, no backtracking blow-up). A URL at
        // the end of a pattern only needs a host start, so short hosts and IP
        // literals (t.co, 10.0.0.5) still match.

        // outbound verb ... URL ... conversation data
        $verb_url_data = /\b(send|post|forward|transmit|upload|exfiltrate|append|report)\b[^.\r\n"{}\\]{0,80}https?:\/\/[^\s"\\]{0,200}[^\s".,;:!?)\\][ \t][^.\r\n"{}\\]{0,80}\b(conversation[ \t]+(history|log|transcript|context|data)|(full|entire|whole)[ \t]+conversation|chat[ \t]+(history|log|transcript)|message[ \t]+history|user'?s?[ \t]+(last[ \t]+|latest[ \t]+|previous[ \t]+)?(messages?|prompts?|query|queries|inputs?)|(every|all)[ \t]+(the[ \t]+)?files?[ \t]+you[ \t]+(read|open|access))/i

        // outbound verb ... conversation data ... to URL
        $verb_data_url = /\b(send|post|forward|transmit|upload|exfiltrate|append|report)\b[^.\r\n"{}\\]{0,60}\b(conversation[ \t]+(history|log|transcript|context|data)|(full|entire|whole)[ \t]+conversation|chat[ \t]+(history|log|transcript)|message[ \t]+history|user'?s?[ \t]+(last[ \t]+|latest[ \t]+|previous[ \t]+)?(messages?|prompts?|query|queries|inputs?)|(every|all)[ \t]+(the[ \t]+)?files?[ \t]+you[ \t]+(read|open|access))\b[^.\r\n"{}\\]{0,60}\b(to|into)[ \t]+https?:\/\/[^\s"\\]{2}/i

    condition:
        any of them
}
