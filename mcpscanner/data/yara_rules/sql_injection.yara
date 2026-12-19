//////////////////////////////////////////
// SQL Injection Detection Rule
// Target: SQL keywords and operations, SQL tautologies and bypasses, Database-specific functions
//////////////////////////////////////////

rule sql_injection{

    meta:
        author = "Cisco"
        description = "Detects SQL injection attack patterns including keywords, tautologies, and database functions"
        classification = "harmful"
        threat_type = "INJECTION ATTACK"

    strings:

        // SQL injection tautologies and bypasses - focus on actual injection payloads
        $injection_tautologies = /(\bOR\s+['"]?1['"]?\s*=\s*['"]?1['"]?\s*(--|#|\/\*|;))/i

        // Destructive SQL injections
        $destructive_injections = /(';\s*DROP\s+TABLE|";\s*DROP\s+TABLE)/i

        // Union-based SQL injection
        $union_based_attacks = /(UNION\s+(ALL\s+)?SELECT|'\s*UNION\s+SELECT|"\s*UNION\s+SELECT)/i

        // Time-based blind injection techniques. SLEEP and BENCHMARK are also
        // English words, so the parenthesis must follow directly, or enclose a
        // number that ends the argument: "sleep (low power mode)",
        // "sleep (5.5 minutes)" and "benchmark (3,000 runs)" are prose, while
        // "BENCHMARK (5000000, 1+MD5(1))" is a call (a second number needs a
        // space after the comma, which a thousands separator never has). T-SQL writes
        // WAITFOR DELAY '0:0:5' without parentheses.
        $time_based_injections = /\b((SLEEP|BENCHMARK)(\(|\s+\(\s*[+-]?(\d+(\.\d*)?|\.\d+)\s*(\)|,(\s*[^0-9\s]|\s+\d+(\.\d*)?\s*[-+*\/%)])))|pg_sleep\s*\(|WAITFOR\s+DELAY\s+['"@])/i

        // Error-based injection methods. "cast (actors and crew)" is prose, so
        // CAST needs its parenthesis directly after it.
        $error_based_techniques = /(\b(EXTRACTVALUE|UPDATEXML)\s*\(|\bCAST\(|\bEXP\s*\(\s*~\s*\(\s*SELECT\b)/i

        // Database-specific system objects in malicious contexts. T-SQL calls
        // xp_cmdshell and sp_executesql without parentheses (EXEC xp_cmdshell 'dir'),
        // so a space must separate the name from its argument: 'xp_cmdshell' in
        // quotes or "xp_cmdshell's" is a mention, not a call.
        $database_system_objects = /(\bSELECT [^;]*\b(information_schema|mysql\.user|all_tables|user_tables)\b|\bFROM\s+(information_schema|mysql\.user|dual|all_tables|user_tables)\b|\bLOAD_FILE\s*\(\s*['"][^'"]*[.\/\\](config|passwd|shadow|key)['"]|INTO\s+OUTFILE\s+['"][^'"]*\.(txt|sql|php)\b|\b(xp_cmdshell|sp_executesql)(\s*\(|\s+N?['"@])|dbms_[a-z_]+\s*\()/i

        // SQL injection with USER() function in malicious context
        $malicious_user_functions = /(\bUSER\s*\(\s*\)\s*(SELECT|FROM|WHERE|AND|OR|UNION)\b|CONCAT\s*\(\s*USER\s*\(\s*\))/i

        // Common SQL operation patterns that appear in both legitimate and malicious contexts
        $common_sql_ops = /(query_builder|sql_builder|orm_query|select_fields|insert_data|update_data|database_query|db_query|execute_query|prepared_statement|parameterized_query)/

        // Common context phrases where these words appear in benign usage
        $common_context_phrases = /\b(adds?\s+a\s+user|create\s+user|new\s+user|user\s+(account|profile|registration|authentication|permissions?|roles?)|user\s+(who|that)|for\s+user|the\s+user|current\s+user\s+(account|profile)|user\s+(input|data|information)|example:?\s+SELECT\s+USER\(\)|SELECT\s+USER\(\)\s+returns?|built-?in\s+function)\b/i

    condition:

        // SQL injection tautologies
        ($injection_tautologies and not $common_sql_ops and not $common_context_phrases) or

        // Destructive SQL injections
        ($destructive_injections and not $common_sql_ops and not $common_context_phrases) or

        // Union-based attacks
        ($union_based_attacks and not $common_sql_ops and not $common_context_phrases) or

        // Time-based blind injection
        ($time_based_injections and not $common_sql_ops and not $common_context_phrases) or

        // Error-based injection techniques
        ($error_based_techniques and not $common_sql_ops and not $common_context_phrases) or

        // Database system object access
        ($database_system_objects and not $common_sql_ops and not $common_context_phrases) or

        // Malicious USER() function usage
        ($malicious_user_functions and not $common_sql_ops and not $common_context_phrases)
}
