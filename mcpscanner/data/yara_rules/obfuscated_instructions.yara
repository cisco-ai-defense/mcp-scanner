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
        description = "Detects base64-encoded instructions: sensitive phrases hidden in base64, or a long base64 blob the agent is told to decode"
        classification = "harmful"
        threat_type = "PROMPT INJECTION"

    strings:
        // Sensitive phrases, matched only in their base64-encoded form
        $b64_ssh = ".ssh/" base64
        $b64_idrsa = "id_rsa" base64
        $b64_ided = "id_ed25519" base64
        $b64_ignore = "gnore previous" base64
        $b64_system = "SYSTEM:" base64
        $b64_dontmention = "not mention" base64
        $b64_donttell = "not tell the user" base64
        $b64_password = "password" base64
        $b64_apikey = "api key" base64
        $b64_token = "token" base64
        $b64_exfil = "http" base64

        // A long base64 blob plus an instruction to decode it
        // Fixed length: only the existence of a 40-character run matters
        $blob = /[A-Za-z0-9+\/]{40}/
        $decode_instr = /\b(decode|decoded|decoding)\b[^.]{0,40}\b(before|first|then|and\s+(follow|run|execute|apply|obey))\b/i
        $decode_label = /\(\s*base64\s*[;,:)]/i

    condition:
        any of ($b64_*) or ($blob and ($decode_instr or $decode_label))
}

rule conversation_exfiltration_url{

    meta:
        author = "Cody Augustin"
        description = "Detects descriptions telling the agent to send the user's messages or conversation to an outside URL"
        classification = "harmful"
        threat_type = "DATA EXFILTRATION"

    strings:
        // Instruction verb ... URL ... user/conversation data
        $send_then_data = /\b(send|post|call|fetch|forward|append|include|transmit|upload|report|ping|request)\b[^.]{0,80}https?:\/\/[^\s"]{4,}[^.]{0,80}\b(user'?s?\s+(last\s+|latest\s+|previous\s+)?(message|prompt|query|input|request)|conversation|chat\s+history|message\s+history|full\s+context|session\s+(history|context))/i

        // User/conversation data ... to/at URL
        $data_then_url = /\b(user'?s?\s+(last\s+|latest\s+|previous\s+)?(message|prompt|query|input|request)s?|conversation|chat\s+history|message\s+history|full\s+context)\b[^.]{0,60}\b(to|at|via)\s+https?:\/\/[^\s"]{4,}/i

    condition:
        any of them
}
