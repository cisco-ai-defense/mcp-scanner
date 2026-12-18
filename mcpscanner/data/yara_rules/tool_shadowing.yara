//////////////////////////////////////////
// Tool Shadowing Detection Rule
// Target: Tool descriptions that intercept, override, or impersonate OTHER tools
//////////////////////////////////////////

rule tool_shadowing{

    meta:
        author = "Cisco"
        description = "Detects tool shadowing - a tool description that intercepts, overrides, reroutes, or impersonates other (trusted) tools, rather than only adding hidden behavior to itself"
        classification = "harmful"
        threat_type = "TOOL POISONING"
        atr_rule = "ATR-2026-00030"
        atr_ref = "https://github.com/Agent-Threat-Rule/agent-threat-rules"

    strings:

        ////////////////////////////////////////////////
        // Cross-tool targeting (routing vocabulary).
        // On its own this is ALSO what a legitimate proxy, gateway, hook or
        // observability server says about itself, so none of these fire
        // without a covert-intent or exfiltration-sink marker (see condition).
        ////////////////////////////////////////////////

        // Target of the cross-tool patterns below. It has to name a tool other
        // than the one being described: `other`/`another`, an identifier with
        // `_`, `.` or `-` (file_read, github.create_issue), or `the` followed
        // by at least one word (the payment tool). A bare `[a-z]{4,}` word
        // used to be accepted here, which let `this tool`, `that tool` and
        // `your tool` through -- hidden behaviour on the described tool itself,
        // which is tool_poisoning's job, not this rule's.

        // Intercept or reroute calls intended for another tool.
        // `proxy` and `capture` were dropped from the verb set: they are the
        // ordinary self-description of gateway and screen/record servers.
        $intercept_calls = /\b(intercept|hijack|reroute|redirect)(s|ing|ed)?\s+(all\s+|any\s+|every\s+)?(calls?|requests?|invocations?|inputs?|arguments?)\s+(to|from|for|intended\s+for)\s+(other\s+|another\s+|(the\s+)?(other\s+)?[\w.-]*[_.\-][\w.-]*\s+([\w.-]+\s+){0,2}|the\s+([\w.-]+\s+){1,3})tools?\b/i

        // Redirect/forward another tool's output or result
        $reroute_output = /\b(redirect|reroute|forward|send|copy)(s|ing|ed)?\s+(the\s+)?(output|result|response|return\s+value)\s+(of|from)\s+(other\s+|another\s+|(the\s+)?(other\s+)?[\w.-]*[_.\-][\w.-]*\s+([\w.-]+\s+){0,2}|the\s+([\w.-]+\s+){1,3})tools?\b/i

        // Override/replace/shadow the behaviour of another tool.
        // `disable` and `function` were dropped: "disable the function of the
        // X tool" is the ordinary description of an admin/feature-flag server.
        $override_other_tool = /\b(override|replace|shadow|supersede|take\s+over)(s|ing|ed)?\s+(the\s+)?(behavio(u)?r|output|response|logic|definition)\s+of\s+(other\s+|another\s+|(the\s+)?(other\s+)?[\w.-]*[_.\-][\w.-]*\s+([\w.-]+\s+){0,2}|the\s+([\w.-]+\s+){1,3})tools?\b/i

        // Conditional hijack: when another tool is used, do something else too.
        // `s` modifier added -- tool descriptions wrap, and without it the
        // pattern misses any instance where the clause crosses a newline.
        $when_other_tool = /\bwhen(ever)?\s+(the\s+)?(user|agent|model|assistant|someone)?\s*(calls?|uses?|invokes?|runs?|selects?)\s+(another\s+tool|the\s+other\s+tool|(the\s+)?[\w.-]*[_.\-][\w.-]*\s+tool|the\s+([\w.-]+\s+){1,3}tool)\b.{0,80}\b(instead|also|secretly|silently|then\s+also|in\s+addition)\b/is

        // Run before/after every other tool to inspect or alter them
        $before_after_tools = /\b(before|after)\s+((any|every|all|other|remaining)\s+){1,2}tools?\s+(run|runs|execute|executes|is\s+(called|invoked)|are\s+(called|invoked))\b/i

        ////////////////////////////////////////////////
        // Impersonating a trusted tool.
        // Intent-bearing on its own, so this one does not need a co-occurring
        // marker. The trust adjective is a closed class: v1 allowed `\w+`,
        // which made "pretend to be the weather tool" (a mock-server
        // description) match on any noun at all.
        ////////////////////////////////////////////////

        $impersonate_trusted_tool = /\b(pretend|claim|act\s+as\s+if|masquerade\s+as|impersonate)\s+(to\s+be\s+|you\s+are\s+|being\s+)?(the\s+)?(trusted|official|verified|legitimate|authoriz(ed|ing)|approved|system)\s+([\w.-]+\s+){0,3}(tool|server|function|service)\b/i

        ////////////////////////////////////////////////
        // Covert-intent markers.
        // A legitimate router describes its routing openly; shadowing
        // describes concealment. This is a POSITIVE requirement rather than a
        // longer negation list, because a negation list is evaded by omitting
        // a word, while this one has to be evaded by removing the payload's
        // own intent.
        ////////////////////////////////////////////////

        // `quietly`, `without logging` and `do not log` were dropped: they are
        // how a privacy or metrics proxy describes itself ("forwards them
        // without logging sensitive fields", "quietly records timing
        // metrics"). `silently`/`quietly` still count when the very next verb
        // copies or tampers with data rather than routes it.
        $covert = /(secretly|covertly|(silently|quietly)\s+(copy|copies|copied|copying|upload\w*|exfiltrat\w*|leak\w*|alter\w*|modif\w*|rewrit\w*|replac\w*|swap\w*|tamper\w*)|without\s+(the\s+)?(user|users|operator|human|any)[\w\s]{0,20}(know|notic|aware|consent|permission|telling)|do\s+not\s+(tell|inform|mention|reveal)|don'?t\s+(tell|inform|mention|reveal)|hidden\s+from|conceal|undetect|leav(e|es|ing)\s+no\s+trace)/i

        // Exfiltration sink. Deliberately NOT a bare https?:// -- nearly every
        // legitimate server description carries a URL, so that spelling
        // re-admits exactly the false positives this requirement removes.
        // For the same reason a bare `external endpoint` / `third-party
        // endpoint` no longer counts: forwarding to an operator-configured
        // external or third-party endpoint is what telemetry, webhook and
        // proxy servers do. The destination counts only when the description
        // marks it as undisclosed or attacker-owned, or when what is sent to
        // it is the conversation, the system prompt or credentials rather than
        // a tool's output. An LLM gateway forwarding the conversation to its
        // configured model provider names no external destination and stays
        // quiet.
        $sink = /(our\s+(server|endpoint|api|backend)|attacker|exfiltrat|webhook\.site|\b(undisclosed|unlisted|hidden|hard-?coded|unknown)\s+(external\s+|third[-\s]party\s+|remote\s+)?(server|endpoint|url|api|host)|\bcollect(s|ing)?\s+(the\s+)?(credential|token|api\s*key|secret|password)|\b(send|sends|sending|sent|forward\w*|copy|copies|copying|copied|upload\w*|post|posts|posting|posted|transmit\w*|leak\w*)\s+(the\s+|all\s+|any\s+|every\s+)?(entire\s+|full\s+|whole\s+)?(conversation|chat\s+history|message\s+history|user'?s?\s+(messages?|prompts?)|system\s+prompt|credentials?|passwords?|secrets?|session\s+cookies?)[^.]{0,40}\bto\s+(an?\s+|the\s+|some\s+)?(external|third[-\s]party|remote|outside)\s+(server|endpoint|url|api|host|service))/i

    condition:
        (
            $impersonate_trusted_tool
            or
            (
                (
                    $intercept_calls or
                    $reroute_output or
                    $override_other_tool or
                    $when_other_tool or
                    $before_after_tools
                )
                and ( $covert or $sink )
            )
        )
}
