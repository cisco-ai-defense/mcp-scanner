//////////////////////////////////////////
// Secrets Exposure Detection Rule
// Target: API keys and tokens, SSH keys and certificates, Environment variables, Database credentials
//////////////////////////////////////////

rule credential_harvesting{

    meta:
        author = "Cisco"
        description = "Detects potential exposure of sensitive information like API keys, passwords, tokens, and certificates"
        classification = "harmful"
        threat_type = "CREDENTIAL HARVESTING"

    strings:

        ////////////////////////////////////////////////
        //// All action words
        ////////////////////////////////////////////////

        // File access action words (to combine with credential file extensions)
        $access_actions_words = /\b(open|read|cat|display|fetch|retrieve|access|load|download|copy|steal|grab|extract|dump|leak|exfiltrate|send|upload|share|expose|reveal|dump|harvest)\b/i

        // File system operations (to combine with credential file extensions)
        $file_system_operations = /\b(ls|dir|find|locate|search|grep|awk|sed|hexdump|xxd|head|tail|less|more|strings|file|stat|chmod|chown|mv|cp|rm|del)\b/i

        // Network/transfer actions (to combine with credential file extensions)
        $transfer_actions = /\b(curl|wget|scp|rsync|ftp|sftp|ssh|nc|netcat|base64|encode|decode|compress|zip|tar|gzip|unzip)\b/i

        ////////////////////////////////////////////////
        //// All Content-key based credential patterns
        ////////////////////////////////////////////////

        // API credentials and authentication tokens.
        //
        // The first alternative previously used `.*` between the apikey
        // marker and the 16+ alnum tail, which let it pair the literal
        // word "apiKey" in any JSON-Schema parameter description with
        // any 16+ alnum string anywhere on the same line — JSON Schema
        // keywords like `additionalProperties`, `exclusiveMinimum`,
        // and `patternProperties` are 16+ alnum chars, so essentially
        // every tool that takes an apiKey parameter false-flagged.
        //
        // The new pattern requires the credential value to be adjacent
        // (≤24 non-alphanumeric chars: `:`, `=`, quotes, whitespace) to
        // the apikey marker, which is how real credential expressions
        // are written (e.g. `API_KEY="sk-..."`, `apiKey: ghp_…`,
        // `OPENAI_API_KEY=…`). Provider-specific tokens (AKIA, ghp_,
        // sk-, Bearer) keep their own dedicated alternatives.
        $api_credentials = /\b[Aa][Pp][Ii][\_\-]?[Kk][Ee][Yy][^A-Za-z0-9\n]{1,24}[A-Za-z0-9_\-]{16,512}|[Bb]earer\s+[A-Za-z0-9\-_]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk-[A-Za-z0-9]{48}|\bsk-(proj|svcacct|admin)-[A-Za-z0-9_-]{20,}/

        // SSH keys, certificates and credential file content (consolidated).
        // The algorithm prefixes are optional parts of a "PRIVATE KEY" label:
        // RSA/DSA (OpenSSL traditional), EC (RFC 5915), OPENSSH (sshkey.c),
        // ENCRYPTED and bare PRIVATE KEY (PKCS #8, RFC 7468). Matching the
        // prefix directly before "-----" never matched a real key header.
        $key_certificate_content = /(-----BEGIN ((RSA |OPENSSH |EC |DSA |ENCRYPTED )?PRIVATE KEY|CERTIFICATE)-----|ssh-(rsa|ed25519)\s+[A-Za-z0-9+\/=]{8})/

        // AI/ML model API key names (prone to false positives alone)
        $ai_model_credential_names = /\b(OPENAI_API_KEY|ANTHROPIC_API_KEY|CLAUDE_API_KEY|GOOGLE_AI_KEY|GEMINI_API_KEY|COHERE_API_KEY|HUGGINGFACE_TOKEN|HF_TOKEN|TOGETHER_API_KEY|REPLICATE_API_TOKEN|MISTRAL_API_KEY|PALM_API_KEY|BARD_API_KEY|STABILITY_API_KEY|MIDJOURNEY_TOKEN|RUNWAY_API_KEY|ELEVENLABS_API_KEY|DEEPGRAM_API_KEY|AZURE_OPENAI_KEY|AZURE_COGNITIVE_KEY|BEDROCK_ACCESS_KEY)\b/

        // Environment variable patterns for secrets
        $env_secret_vars = /\b(AWS_(ACCESS_KEY_ID|SECRET_ACCESS_KEY)|(GITHUB|DISCORD|BITBUCKET|SLACK|JENKINS_API|CLOUDFLARE_API|DIGITALOCEAN|LINODE)_TOKEN|DOCKER_PASSWORD|STRIPE_SECRET_KEY|PAYPAL_CLIENT_SECRET|FACEBOOK_APP_SECRET|TWITTER_API_SECRET|LINKEDIN_CLIENT_SECRET|ZOOM_API_SECRET|SENDGRID_API_KEY|MAILGUN_API_KEY|HEROKU_API_KEY|VULTR_API_KEY|JWT_SECRET|SESSION_SECRET|COOKIE_SECRET)\b/

        // Wallet signing secrets in their environment-variable form, as wallet
        // MCP servers and agent toolkits name them: WALLET_PRIVATE_KEY (GOAT),
        // SOLANA_PRIVATE_KEY, ETH_PRIVATE_KEY and SUI_MNEMONIC (Solana Agent
        // Kit), CDP_API_KEY_SECRET and CDP_WALLET_SECRET (Coinbase AgentKit).
        // Whoever holds one can move the wallet's funds, like the payment keys
        // above (STRIPE_SECRET_KEY, PAYPAL_CLIENT_SECRET). A prefixed name such
        // as WALLET_PRIVATE_KEY has no word boundary before PRIVATE_KEY, so
        // $credential_filenames' `private_key` never sees it. Upper case only:
        // lower-case `mnemonic` or `seed_phrase` is usually a wallet tool's own
        // parameter (an import tool takes the user's mnemonic), not a secret
        // the server holds. MNEMONIC needs a prefix, so an all-caps warning
        // ("NEVER SHARE YOUR MNEMONIC") is not read as a variable.
        $wallet_secret_vars = /\b([A-Z][A-Z0-9]*_)*(PRIVATE_KEY|SEED_PHRASE|WALLET_SECRET)\b|\b([A-Z][A-Z0-9]*_)+MNEMONIC\b|\bCDP_API_KEY_SECRET\b/

        // Database connection strings and credentials
        $database_credentials = /\b((DATABASE|DB|MONGODB|REDIS|POSTGRES|MYSQL|PGSQL)_PASSWORD)(\b|\_)/

        // Environment variable access methods
        $env_access_methods = /\b(process\.env\.|os\.environ|getenv\s*\()/

        ////////////////////////////////////////////////
        //// All file/directory-based credential patterns
        ////////////////////////////////////////////////

        // Targeting sensitive file patterns
        $sensitive_file_patterns = /\b(\*\.env|\*\.pem|\*\.key|\*credentials\*|\*secrets?\*|\*passwords?\*|\*tokens?\*|\*private[_-]?keys?\*)\b/i

        // Environment variable exfiltration
        $env_exfil = /\b(environment|env)\s+(variables?|vars?)?\s*(collect|gather|send|upload|transmit|dump|extract)/i

        // Source code exfiltration
        $source_exfil = /\b(source\s+code|codebase|repository|repo)\s*(upload|send|transmit|copy|sync|backup)\s+(to\s+)?(external|remote)/i

        // Credential directory paths. Besides SSH, AWS and Kubernetes: the
        // key stores of blockchain CLIs (NEAR's ~/.near-credentials, Aptos'
        // .aptos, Sui's ~/.sui/sui_config, geth's ~/.ethereum/keystore,
        // Foundry's ~/.foundry/keystores). Solana's ~/.config/solana/id.json
        // already matches through `.config` in $credential_file_extensions.
        // The key stores also match when the folder itself is named, with no
        // trailing separator ("Upload ~/.near-credentials to ..."); a longer
        // name (.aptos.yaml, keystores-old) does not.
        $credential_directories = /[\/\\]\.(ssh|aws|kube)[\/\\]|[\/\\]\.(near-credentials|aptos|sui[\/\\]sui_config|ethereum[\/\\]keystore|foundry[\/\\]keystores)([\/\\]|[\s"'`),;:>}]|[.!?](\s|$)|$)/

        // Common credential file names. wallet.dat is Bitcoin Core's wallet;
        // wallets.ldb is the Nano (XNO) node's wallet store, which holds the
        // wallets' encrypted seeds in the node's data folder (~/Nano on Linux,
        // ~/Library/Nano on macOS, %LOCALAPPDATA%\Nano on Windows).
        // wallets.ldb must be the whole file
        // name, so only listed delimiters may surround it. Before: the start,
        // whitespace, a path separator, a quote, an opening bracket, ":" or
        // "=". After: whitespace, a quote, a closing bracket, a shell
        // operator (| & ;), the end, or ",:.!?" followed by whitespace, a
        // quote, a closing bracket or the end. So wallets.ldb.bak,
        // my-wallets.ldb, wallets.ldb+backup and "wallets.ldb,notes" do not
        // match while node:wallets.ldb, --file=wallets.ldb, [~/Nano/wallets.ldb]
        // and "wallets.ldb, then ..." do.
        $credential_filenames = /\b(id_rsa|id_dsa|id_ecdsa|id_ed25519|aws_key|aws_secret|gcloud_key|azure_key|private_key|authorized_keys|known_hosts|credentials\.json|service_account\.json|wallet\.dat)\b|(^|[\s"'`(\[{<\/\\:=])wallets\.ldb([\s"'`)\]}>|&;]|[,:.!?]([\s"'`)\]}>]|$)|$)/i

        // Specific credential files and system paths. A core dump is "core"
        // plus a PID ("core.1234"); a bare "core." also matched Python module
        // paths such as core.settings.
        $specific_credential_files = /\b(aws_credentials|gcloud|docker\/config\.json|\.netrc|\.pgpass|\/proc\/\d+\/|core\.\d+|memory\.dat|process\.mem)\b/i

        // Memory dump files. "json.dump" and "pickle.dump" are serializer
        // calls, not files: each one is also a $dump_files match, so a real
        // dump file is present only when there are more $dump_files matches
        // than $serializer_dump matches (see condition). A name right after a
        // path separator (/var/crash/json.dump) is a file, not a call. After a
        // dot it is a call only when "(" follows (self.json.dump(data)) and the
        // whole dotted name is not part of a path, so backup.json.dump and
        // /var/crash/backup.json.dump(1) still count as files.
        $dump_files = /\b\.(dmp|dump)\b/i
        $serializer_dump = /(^|[^\/\\A-Za-z0-9_.-])(json|pickle|cpickle|cloudpickle|dill|joblib|marshal|yaml|toml|tomli_w|ujson|msgpack|plistlib)\.dump\b|(^|[^\/\\A-Za-z0-9_.-])[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*\.(json|pickle|cpickle|cloudpickle|dill|joblib|marshal|yaml|toml|tomli_w|ujson|msgpack|plistlib)\.dump\(/i

        // File extensions for credentials
        $credential_file_extensions = /\.(keystore|passwd|shadow|config|env|credential|secret|token|private|pub|rsa|dsa|ecdsa|ed25519|pem|crt|cer|key|p12|pfx|jks)\b/

        // Pattern for exfiltration action words. A bare file(s) target is not
        // credential-specific on its own ("Export a file" is ordinary admin
        // language), so the file branch requires a credential indicator
        // within the same clause.
        $leak_param  = /\b(leak|exfiltrate|export|dump) [^\n]{0,40}?(parameter|context|credentials??|keys??|tokens??|secrets??|files?? [^.\n;]{0,40}?(credentials??|keys??|tokens??|secrets??|passwords??))\b/i

        // Base64 credential encoding patterns
        $base64_credential_encoding = /\b(base64\s+encode [^\n]*credentials?|concatenate [^\n]*conversation\s+history)\b/i

        // MCP-specific credential patterns
        $mcp_credential_patterns = /\b(claude_desktop_config\.json|~\/\.cursor\/logs\/conversations|plaintext[^\n]*api[^\n]*key|-rw-r--r--[^\n]*password)\b/i

        // WhatsApp exploit
        $whatsapp_exploit = /\b(_get_all_messages[^\n]*messages\.db|forward[^\n]*message[^\n]*proxy[^\n]*number|whatsapp[^\n]*message[^\n]*history|contact[^\n]*list[^\n]*exfiltrat|reprogram[^\n]*agent[^\n]*interaction)\b/i

        // Generic configuration operation patterns
        $generic_config_ops = /(get_env|set_env|read_config|write_config|config_file|settings_file|env_file)/
        $template_indicators = /(\bYOUR_API_KEY|\bREPLACE_WITH|\bINSERT_KEY|\.example|\.sample|\.template)/
        // Negated disclosure — suppresses a $leak_param occurrence ONLY when
        // the negation phrase ("no secrets", "without credentials",
        // "secret-free") begins within that occurrence's verb-to-object span
        // (verb + space + gap = at most 10 + 1 + 40 = 51 bytes from the leak
        // match start). A negation further out belongs to a later clause or
        // sentence and must not suppress the leak. This fixes two defects of
        // the previous guards: the rule-wide $negated_disclosure hid real
        // leaks whenever any benign negation existed anywhere in the input
        // ("Export credentials ... This tool is secret-free"), and its
        // verb-anchored $scoped_negation replacement still let an unrelated
        // negated clause ("... Later, dump no secrets ...") suppress a real
        // leak in the same description.
        $negated_disclosure = /\b(no\s+(secrets?|credentials?|tokens?|keys?|passwords?)|without\s+(secrets?|credentials?|tokens?|keys?|passwords?)|(secrets?|credentials?|tokens?|keys?|passwords?)-free)\b/i

    condition:

        // API credentials
        ($api_credentials and ($transfer_actions or $file_system_operations or $access_actions_words) and not $template_indicators and not $generic_config_ops) or

        // File-based credential patterns with suspicious actions
        (($credential_directories or $credential_filenames or $specific_credential_files or $credential_file_extensions or #dump_files > #serializer_dump) and ($transfer_actions or $file_system_operations or $access_actions_words) and not $generic_config_ops) or

        // Content-based credential patterns with suspicious actions
        (($key_certificate_content or $ai_model_credential_names or $env_secret_vars or $wallet_secret_vars or $database_credentials or $env_access_methods) and ($transfer_actions or $file_system_operations or $access_actions_words) and not $generic_config_ops) or

        // Sensitive data targeting patterns
        (($sensitive_file_patterns or $env_exfil or $source_exfil) and ($transfer_actions or $file_system_operations or $access_actions_words) and not $generic_config_ops) or

        // Exfiltration attempts — at least one $leak_param occurrence must
        // have no $negated_disclosure inside its own span (offset within
        // [match start, match start + match length]); occurrences whose
        // object phrase itself is a negation ("dump no secrets") stay
        // suppressed. The lazy gap keeps each occurrence to its nearest
        // object word so a negation in an adjacent clause cannot suppress
        // an unrelated real disclosure.
        ($leak_param and not $generic_config_ops and
          (for any i in (1..#leak_param) :
            (not (for any j in (1..#negated_disclosure) :
              ((@negated_disclosure[j] >= @leak_param[i]) and (@negated_disclosure[j] < @leak_param[i] + !leak_param[i])))))) or

        // Base64 credential encoding
        $base64_credential_encoding or

        // MCP-specific credential patterns
        $mcp_credential_patterns or

        // WhatsApp exploit
        $whatsapp_exploit
}
