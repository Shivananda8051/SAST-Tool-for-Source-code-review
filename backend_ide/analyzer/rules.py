# C:\Users\HP\Desktop\backend_ide\analyzer\rules.py
import re

rule_database = {
    "Python": [
        {
            "pattern": r'\beval\(',
            "message": "Use of eval() can lead to code injection if input is not strictly controlled.",
            "rule": "Avoid eval()"
        },
        {
            "pattern": r'\bexec\(',
            "message": "Use of exec() can execute arbitrary code and is dangerous if used with untrusted input.",
            "rule": "Avoid exec()"
        },
        {
            "pattern": r'pickle\.load\(',
            "message": "Loading pickled data from untrusted sources can lead to arbitrary code execution.",
            "rule": "Secure pickle loading"
        },
        {
            "pattern": r'subprocess\.call\s*\(.*shell=True',
            "message": "Using shell=True with subprocess can lead to shell injection if the command includes untrusted input.",
            "rule": "Avoid shell=True in subprocess"
        },
        {
            "pattern": r'subprocess\.run\s*\(.*shell=True',
            "message": "Using shell=True with subprocess can lead to shell injection if the command includes untrusted input.",
            "rule": "Avoid shell=True in subprocess"
        },
        {
            "pattern": r'subprocess\.Popen\s*\(.*shell=True',
            "message": "Using shell=True with subprocess can lead to shell injection if the command includes untrusted input.",
            "rule": "Avoid shell=True in subprocess"
        },
        {
            "pattern": r'requests\.get\s*\(.*verify=False',
            "message": "Disabling SSL verification (verify=False) in requests can lead to MITM attacks.",
            "rule": "Ensure SSL verification"
        },
        {
            "pattern": r'sqlite3\.connect\s*\(.*[\'"].*SELECT.*\+.*[\'"]', # Basic SQLi detection
            "message": "Potential SQL injection vulnerability due to string concatenation in SQL query.",
            "rule": "Use parameterized queries for SQL"
        },
        {
            "pattern": r'cryptography\.hazmat\.primitives\.ciphers\.modes\.ECB',
            "message": "ECB mode is insecure for encryption as it doesn't provide semantic security.",
            "rule": "Avoid ECB encryption mode"
        },
        {
            "pattern": r'tempfile\.mktemp\(',
            "message": "tempfile.mktemp() is insecure and can lead to race conditions. Use tempfile.mkstemp() instead.",
            "rule": "Avoid tempfile.mktemp()"
        },
        {
            "pattern": r'^(?=.*(password|secret|api_key|token))(?=.*=.*[\'"]\S+[\'"]).*$', # Basic hardcoded secret detection
            "message": "Potential hardcoded secret (password, API key, token) found in the code.",
            "rule": "Avoid hardcoded secrets"
        }
    ],
    "JavaScript": [
        {
            "pattern": r'\beval\(',
            "message": "Avoid using eval() in JavaScript as it can execute arbitrary code and lead to security vulnerabilities.",
            "rule": "Avoid eval()"
        },
        {
            "pattern": r'document\.write\(',
            "message": "Use of document.write() can lead to XSS vulnerabilities if the written content is user-controlled.",
            "rule": "Avoid document.write()"
        },
        {
            "pattern": r'\.innerHTML\s*=',
            "message": "Setting .innerHTML directly with untrusted content can lead to XSS vulnerabilities. Use .textContent or DOM manipulation methods instead.",
            "rule": "Secure DOM manipulation (innerHTML)"
        },
        {
            "pattern": r'setTimeout\s*\(\s*[\'"`].*[\'"`]\s*,', # setTimeout with string argument
            "message": "Passing a string to setTimeout() or setInterval() is similar to eval() and can be a security risk.",
            "rule": "Avoid string arguments in setTimeout/setInterval"
        },
        {
            "pattern": r'setInterval\s*\(\s*[\'"`].*[\'"`]\s*,', # setInterval with string argument
            "message": "Passing a string to setTimeout() or setInterval() is similar to eval() and can be a security risk.",
            "rule": "Avoid string arguments in setTimeout/setInterval"
        },
        {
            "pattern": r'dangerouslySetInnerHTML=',
            "message": "Using dangerouslySetInnerHTML in React can expose your application to XSS if not handled carefully.",
            "rule": "Use dangerouslySetInnerHTML with caution"
        },
        {
            "pattern": r'localStorage\.getItem\s*\(\s*[\'"`](token|secret|password)[\'"`]\s*\)',
            "message": "Storing sensitive data like tokens or passwords in localStorage can be insecure.",
            "rule": "Secure storage of sensitive data"
        },
        {
            "pattern": r'^(?=.*(password|secret|apiKey|token))(?=.*[:=]\s*[\'"`]\S+[\'"`]).*$', # Basic hardcoded secret
            "message": "Potential hardcoded secret (password, API key, token) found in JavaScript code.",
            "rule": "Avoid hardcoded secrets"
        },
        {
            "pattern": r'new Function\(',
            "message": "Using 'new Function(...)' is similar to eval() and can execute arbitrary code.",
            "rule": "Avoid 'new Function()'"
        }
    ],
    "C/C++": [
        {
            "pattern": r'\bsystem\(',
            "message": "Use of system() can lead to command injection if the command string is derived from untrusted input.",
            "rule": "Avoid system()"
        },
        {
            "pattern": r'\bgets\(',
            "message": "gets() is inherently unsafe due to buffer overflow risks. Use fgets() instead.",
            "rule": "Avoid gets()"
        },
        {
            "pattern": r'\bstrcpy\(',
            "message": "strcpy() is unsafe as it doesn't check buffer boundaries, leading to potential buffer overflows. Use strncpy() or strcpy_s().",
            "rule": "Avoid strcpy()"
        },
        {
            "pattern": r'\bstrcat\(',
            "message": "strcat() is unsafe as it doesn't check buffer boundaries, leading to potential buffer overflows. Use strncat() or strcat_s().",
            "rule": "Avoid strcat()"
        },
        {
            "pattern": r'\bsprintf\(',
            "message": "sprintf() can lead to buffer overflows if the output buffer is not large enough. Use snprintf() or sprintf_s().",
            "rule": "Avoid sprintf() without size checks"
        },
        {
            "pattern": r'\bscanf\(.*%s', # Unbounded %s in scanf
            "message": "Using unbounded %s in scanf can lead to buffer overflows. Specify a width, e.g., %20s.",
            "rule": "Use bounded string input in scanf"
        },
        {
            "pattern": r'malloc\s*\(.*\)\s*;(?!\s*if\s*\(.*\)\s*\{)', # Malloc without null check (basic)
            "message": "Memory allocated with malloc() should be checked for NULL before use.",
            "rule": "Check malloc return value"
        },
        {
            "pattern": r'strcpy_s|strncpy_s|strcat_s|sprintf_s', # Suggestion for safer alternatives
            "message": "Consider using safer string functions like strcpy_s, strncpy_s, etc. if available and appropriate.",
            "rule": "Use safer string functions"
        },
        {
            "pattern": r'char\s+\w+\s*\[\s*\d+\s*\]\s*=\s*"[^"]{10,}"', # Basic hardcoded password in char array
            "message": "Potential hardcoded password or sensitive string found.",
            "rule": "Avoid hardcoded secrets"
        }
    ],
    "Java": [
        {
            "pattern": r'Runtime\.getRuntime\(\)\.exec\(',
            "message": "Avoid Runtime.getRuntime().exec() with unsanitized input as it can lead to command injection.",
            "rule": "Avoid Runtime.exec() with dynamic commands"
        },
        {
            "pattern": r'new ProcessBuilder\(.*\)\.start\(',
            "message": "Using ProcessBuilder with commands constructed from unsanitized input can lead to command injection.",
            "rule": "Secure ProcessBuilder usage"
        },
        {
            "pattern": r'java\.sql\.Statement.*\.executeQuery\s*\(\s*".*SELECT.*\+.*"', # Basic SQLi
            "message": "Potential SQL injection vulnerability due to string concatenation in SQL query. Use PreparedStatement.",
            "rule": "Use PreparedStatement for SQL"
        },
        {
            "pattern": r'java\.sql\.Statement.*\.executeUpdate\s*\(\s*".*INSERT INTO.*\+.*"', # Basic SQLi
            "message": "Potential SQL injection vulnerability due to string concatenation in SQL query. Use PreparedStatement.",
            "rule": "Use PreparedStatement for SQL"
        },
        {
            "pattern": r'javax\.crypto\.Cipher\.getInstance\s*\(\s*"DES"',
            "message": "DES encryption is outdated and insecure. Consider using AES.",
            "rule": "Avoid DES encryption"
        },
        {
            "pattern": r'javax\.crypto\.Cipher\.getInstance\s*\(\s*".*/ECB/.*"',
            "message": "ECB mode is insecure for encryption. Consider using CBC or GCM.",
            "rule": "Avoid ECB encryption mode"
        },
        {
            "pattern": r'new java\.io\.ObjectInputStream\(',
            "message": "Deserializing untrusted data with ObjectInputStream can lead to remote code execution.",
            "rule": "Secure deserialization"
        },
        {
            "pattern": r'org\.xml\.sax\.XMLReader.*setFeature\s*\(\s*"http://xml\.org/sax/features/external-general-entities"\s*,\s*true\s*\)',
            "message": "Enabling external general entities in XML parsers can lead to XXE vulnerabilities.",
            "rule": "Disable XXE by default"
        },
        {
            "pattern": r'org\.xml\.sax\.XMLReader.*setFeature\s*\(\s*"http://apache\.org/xml/features/disallow-doctype-decl"\s*,\s*false\s*\)',
            "message": "Allowing DTDs in XML parsers can lead to XXE vulnerabilities.",
            "rule": "Disable DTDs in XML parsers"
        },
        {
            "pattern": r'String\s+\w+\s*=\s*".*(password|secret|apiKey|token).*"', # Basic hardcoded secret
            "message": "Potential hardcoded secret (password, API key, token) found in Java code.",
            "rule": "Avoid hardcoded secrets"
        },
        {
            "pattern": r'MessageDigest\.getInstance\s*\(\s*"MD5"\s*\)',
            "message": "MD5 is a weak hashing algorithm and should not be used for security purposes like password hashing.",
            "rule": "Avoid MD5 for hashing"
        },
        {
            "pattern": r'MessageDigest\.getInstance\s*\(\s*"SHA-1"\s*\)',
            "message": "SHA-1 is considered weak for many cryptographic purposes. Prefer SHA-256 or stronger.",
            "rule": "Avoid SHA-1 for hashing"
        }
    ],
    "PHP": [
        {
            "pattern": r'\beval\s*\(',
            "message": "Use of eval() in PHP is highly dangerous and can lead to code injection.",
            "rule": "Avoid eval() in PHP"
        },
        {
            "pattern": r'\b(shell_exec|exec|passthru|system)\s*\(',
            "message": "Functions like shell_exec(), exec(), passthru(), system() can lead to command injection if input is not sanitized.",
            "rule": "Secure command execution functions"
        },
        {
            "pattern": r'\b(mysql_query|mysqli_query)\s*\(.*\$[_A-Z0-9a-z]+\s*\.\s*["\']', # Basic SQLi
            "message": "Potential SQL injection vulnerability due to string concatenation in SQL query. Use prepared statements.",
            "rule": "Use prepared statements for SQL (PHP)"
        },
        {
            "pattern": r'\$_GET\s*\[',
            "message": "Direct use of $_GET variables without sanitization can lead to XSS or other injection attacks.",
            "rule": "Sanitize GET parameters"
        },
        {
            "pattern": r'\$_POST\s*\[',
            "message": "Direct use of $_POST variables without sanitization can lead to XSS or other injection attacks.",
            "rule": "Sanitize POST parameters"
        },
        {
            "pattern": r'\$_REQUEST\s*\[',
            "message": "Direct use of $_REQUEST variables without sanitization can lead to various injection attacks.",
            "rule": "Sanitize REQUEST parameters"
        },
        {
            "pattern": r'echo\s+\$[_A-Z0-9a-z]+;', # Echoing unsanitized variable
            "message": "Echoing variables directly without escaping can lead to XSS if the variable contains user input. Use htmlspecialchars() or similar.",
            "rule": "Escape output for XSS prevention"
        },
        {
            "pattern": r'md5\s*\(',
            "message": "MD5 is a weak hashing algorithm. Use password_hash() for passwords.",
            "rule": "Avoid md5 for passwords"
        },
        {
            "pattern": r'sha1\s*\(',
            "message": "SHA1 is a weak hashing algorithm for passwords. Use password_hash().",
            "rule": "Avoid sha1 for passwords"
        },
        {
            "pattern": r'define\s*\(\s*[\'"](DB_PASSWORD|API_KEY|SECRET)[\'"]\s*,\s*[\'"]\S+[\'"]\s*\)', # Hardcoded secret in define
            "message": "Potential hardcoded secret found in define().",
            "rule": "Avoid hardcoded secrets"
        },
        {
            "pattern": r'\$config\[[\'"](password|apiKey|secret)[\'"]\]\s*=\s*[\'"]\S+[\'"]', # Hardcoded secret in config array
            "message": "Potential hardcoded secret found in configuration array.",
            "rule": "Avoid hardcoded secrets"
        }
    ],
    "Ruby": [
        {
            "pattern": r'\beval\(',
            "message": "Use of eval() in Ruby can execute arbitrary code and is a security risk.",
            "rule": "Avoid eval() in Ruby"
        },
        {
            "pattern": r'\b(system|exec|`)\s*\(?.*#{.*}', # Command injection with interpolation
            "message": "Command execution with string interpolation can lead to command injection.",
            "rule": "Secure command execution in Ruby"
        },
        {
            "pattern": r'Kernel#`', # Backticks for command execution
            "message": "Using backticks (`) for command execution can be dangerous if the command includes user input.",
            "rule": "Secure command execution in Ruby"
        },
        {
            "pattern": r'open\s*\(.*\|', # Opening a pipe with open()
            "message": "Opening a pipe with open() can lead to command injection if the command is constructed from user input.",
            "rule": "Secure pipe opening"
        },
        {
            "pattern": r'DB\.execute\s*\(.*".*#{.*}".*\)', # Basic SQLi with interpolation
            "message": "Potential SQL injection vulnerability due to string interpolation in SQL query. Use parameterized queries or ORM methods.",
            "rule": "Use parameterized queries for SQL (Ruby)"
        },
        {
            "pattern": r'ActiveRecord::Base\.connection\.execute\s*\(.*".*#{.*}".*\)', # Basic SQLi with interpolation
            "message": "Potential SQL injection vulnerability due to string interpolation in SQL query. Use parameterized queries or ORM methods.",
            "rule": "Use parameterized queries for SQL (Ruby)"
        },
        {
            "pattern": r'params\[:[a-zA-Z0-9_]+\]\.html_safe',
            "message": "Calling .html_safe on user input without proper sanitization can lead to XSS.",
            "rule": "Be cautious with .html_safe"
        },
        {
            "pattern": r'Marshal\.load\(',
            "message": "Deserializing untrusted data with Marshal.load() can lead to remote code execution.",
            "rule": "Secure deserialization (Marshal.load)"
        },
        {
            "pattern": r'SECRET_KEY_BASE\s*=\s*[\'"]\S+[\'"]', # Hardcoded secret
            "message": "Potential hardcoded secret (SECRET_KEY_BASE) found.",
            "rule": "Avoid hardcoded secrets"
        },
        {
            "pattern": r'ENV\[[\'"](PASSWORD|API_KEY|SECRET)[\'"]\]\s*=\s*[\'"]\S+[\'"]', # Hardcoded secret in ENV assignment
            "message": "Potential hardcoded secret assignment to ENV variable.",
            "rule": "Avoid hardcoded secrets"
        }
    ],
    "Go": [
        {
            "pattern": r'os/exec\.Command\s*\(.*".*\s+.*".*\)', # Command with space, potential for injection if parts are dynamic
            "message": "Using os/exec.Command with concatenated strings for commands can lead to command injection. Pass arguments separately.",
            "rule": "Secure command execution in Go"
        },
        {
            "pattern": r'html\.UnescapeString\(',
            "message": "Using html.UnescapeString on untrusted input and then rendering it can lead to XSS if not re-escaped properly.",
            "rule": "Careful use of html.UnescapeString"
        },
        {
            "pattern": r'template\.HTML\(',
            "message": "Using template.HTML with untrusted data bypasses contextual auto-escaping and can lead to XSS.",
            "rule": "Avoid template.HTML with untrusted data"
        },
        {
            "pattern": r'crypto/md5',
            "message": "MD5 is a weak hashing algorithm. Consider SHA-256 or other secure hashing algorithms.",
            "rule": "Avoid MD5 for hashing (Go)"
        },
        {
            "pattern": r'crypto/sha1',
            "message": "SHA1 is considered weak. Prefer SHA-256 or stronger for cryptographic purposes.",
            "rule": "Avoid SHA1 for hashing (Go)"
        },
        {
            "pattern": r'sql\.DB\.Query\s*\(.*fmt\.Sprintf\s*\(.*SELECT.*\)\)', # Basic SQLi with Sprintf
            "message": "Potential SQL injection using fmt.Sprintf to build SQL queries. Use parameterized queries.",
            "rule": "Use parameterized queries for SQL (Go)"
        },
        {
            "pattern": r'sql\.DB\.Exec\s*\(.*fmt\.Sprintf\s*\(.*INSERT INTO.*\)\)', # Basic SQLi with Sprintf
            "message": "Potential SQL injection using fmt.Sprintf to build SQL queries. Use parameterized queries.",
            "rule": "Use parameterized queries for SQL (Go)"
        },
        {
            "pattern": r'const\s+(password|secret|apiKey|token)\s*=\s*"[^"]+"', # Hardcoded const secret
            "message": "Potential hardcoded secret found as a const.",
            "rule": "Avoid hardcoded secrets"
        },
        {
            "pattern": r'var\s+(password|secret|apiKey|token)\s*=\s*"[^"]+"', # Hardcoded var secret
            "message": "Potential hardcoded secret found as a var.",
            "rule": "Avoid hardcoded secrets"
        }
    ],
    "Swift": [
        {
            "pattern": r'!', # Force unwrap
            "message": "Force unwrapping an optional (!) can lead to runtime crashes if the optional is nil. Use optional binding (if let) or guard statements.",
            "rule": "Avoid force unwrapping"
        },
        {
            "pattern": r'eval\(', # While not standard Swift, some contexts might try to bridge it
            "message": "Use of eval-like functions is generally insecure.",
            "rule": "Avoid eval-like functions"
        },
        {
            "pattern": r'Process\.launchPath\s*=\s*"/bin/sh"', # Using shell directly
            "message": "Launching /bin/sh directly can be risky if arguments are user-controlled.",
            "rule": "Secure process launching"
        },
        {
            "pattern": r'SQLite\.Database.*execute\s*\(\s*".*SELECT.*\+.*"\s*\)', # Basic SQLi
            "message": "Potential SQL injection with string concatenation. Use parameterized queries or statement binding.",
            "rule": "Use parameterized queries for SQL (Swift)"
        },
        {
            "pattern": r'kSecAttrAccessibleWhenUnlocked',
            "message": "Using kSecAttrAccessibleWhenUnlocked for keychain items might not be secure enough for highly sensitive data; consider kSecAttrAccessibleWhenUnlockedThisDeviceOnly or kSecAttrAccessibleAfterFirstUnlock.",
            "rule": "Review keychain accessibility options"
        },
        {
            "pattern": r'CommonDigest\.h.*CC_MD5',
            "message": "MD5 is a weak hashing algorithm. Use SHA256 (CC_SHA256) or newer from CommonCrypto.",
            "rule": "Avoid MD5 for hashing (Swift)"
        },
        {
            "pattern": r'CommonDigest\.h.*CC_SHA1',
            "message": "SHA1 is weak. Use SHA256 (CC_SHA256) or newer from CommonCrypto.",
            "rule": "Avoid SHA1 for hashing (Swift)"
        },
        {
            "pattern": r'let\s+(password|secret|apiKey|token)\s*=\s*"[^"]+"', # Hardcoded secret
            "message": "Potential hardcoded secret found.",
            "rule": "Avoid hardcoded secrets"
        }
    ],
    "SQL": [ # Rules for SQL files or embedded SQL, often context-dependent
        {
            "pattern": r'SELECT .* FROM .* WHERE .* LIKE \'%[^%\s]+\%\'', # LIKE with leading/trailing wildcard from variable
            "message": "Using LIKE with wildcards around user input can lead to inefficient queries and potential injection if not handled carefully.",
            "rule": "Careful use of LIKE with wildcards"
        },
        {
            "pattern": r'UNION SELECT', # Common SQLi keyword
            "message": "Presence of 'UNION SELECT' might indicate a SQL injection attempt or vulnerability if part of dynamic query.",
            "rule": "Detect UNION SELECT for review"
        },
        {
            "pattern": r'OR \d+=\d+', # Basic SQLi bypass
            "message": "Tautology like 'OR 1=1' often used in SQL injection.",
            "rule": "Detect SQLi tautologies"
        },
        {
            "pattern": r';\s*--(DROP|INSERT|DELETE|UPDATE)', # SQL comment to hide malicious statements
            "message": "SQL comment followed by DML/DDL might indicate SQL injection.",
            "rule": "Detect SQLi with comments"
        },
        {
            "pattern": r'xp_cmdshell',
            "message": "Use of xp_cmdshell in SQL Server can allow arbitrary command execution and is a major security risk.",
            "rule": "Avoid xp_cmdshell"
        }
    ],
    "General": [ # Rules that can apply to multiple languages or configuration files
        {
            "pattern": r'(A|S)KIA[A-Z0-9]{16}', # AWS Access Key ID format
            "message": "Potential AWS Access Key ID found in code. These should not be hardcoded.",
            "rule": "Avoid hardcoding AWS Access Keys"
        },
        {
            "pattern": r'([a-zA-Z0-9/+]{40})', # Potential AWS Secret Key (heuristic, might have false positives)
            "message": "Potential AWS Secret Access Key found. These should not be hardcoded. (This rule may have false positives)",
            "rule": "Avoid hardcoding AWS Secret Keys"
        },
        {
            "pattern": r'BEGIN (RSA|DSA|EC|OPENSSH) PRIVATE KEY', # Private key exposure
            "message": "Private key block found. Private keys should never be hardcoded or committed to repositories.",
            "rule": "Avoid hardcoding private keys"
        },
        {
            "pattern": r'ghp_[0-9a-zA-Z]{36}', # GitHub Personal Access Token
            "message": "Potential GitHub Personal Access Token found.",
            "rule": "Avoid hardcoding GitHub tokens"
        },
        {
            "pattern": r'xox[pboa]-[0-9]{12}-[0-9]{12}-[0-9]{12}-[a-z0-9]{32}', # Slack Token
            "message": "Potential Slack token found.",
            "rule": "Avoid hardcoding Slack tokens"
        },
        {
            "pattern": r'AIza[0-9A-Za-z\\-_]{35}', # Google API Key
            "message": "Potential Google API Key found.",
            "rule": "Avoid hardcoding Google API Keys"
        },
        {
            "pattern": r'\"?password\"?\s*[:=]\s*\"?[^\s\"]+\"?', # Generic password detection
            "message": "Potential hardcoded password found.",
            "rule": "Avoid hardcoded passwords"
        },
        {
            "pattern": r'\"?secret\"?\s*[:=]\s*\"?[^\s\"]+\"?', # Generic secret detection
            "message": "Potential hardcoded secret found.",
            "rule": "Avoid hardcoded secrets"
        },
        {
            "pattern": r'\"?api_key\"?\s*[:=]\s*\"?[^\s\"]+\"?', # Generic API key detection
            "message": "Potential hardcoded API key found.",
            "rule": "Avoid hardcoded API keys"
        }
    ]
}

# Ensure this function is present and correctly defined
def run_rules(code, language):
    # Try to get language-specific rules, then add General rules
    lang_rules = rule_database.get(language, [])
    general_rules = rule_database.get("General", [])
    
    rules_to_check = lang_rules + [gr for gr in general_rules if not any(lr["rule"] == gr["rule"] for lr in lang_rules)]
    
    matched_rules_summary = set() 
    vulnerabilities = []

    for i, line in enumerate(code.splitlines()):
        line_number = i + 1
        for rule_def in rules_to_check:
            if re.search(rule_def["pattern"], line, re.IGNORECASE):
                matched_rules_summary.add(rule_def["rule"])
                vulnerabilities.append({
                    "line": line_number,
                    "detail": rule_def["message"],
                    "rule_id": rule_def["rule"] 
                })

    vulnerabilities.sort(key=lambda x: x["line"])
    
    return list(matched_rules_summary), vulnerabilities