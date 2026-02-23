"""
Common patterns to detect credentials in traffic.
Shared by wifi-snooper.py (sniffer) and mitm_addon.py (HTTPS).
Each item is (regex, kind): kind is used in leaks.log as [kind].
"""
CREDENTIAL_PATTERNS = [
    (r"(?i)(user(?:name)?|usuario|login|email)\s*[=:]\s*([^\s&\"']+)", "user"),
    (r"(?i)(pass(?:word|wd)?|pwd)\s*[=:]\s*([^\s&\"']+)", "password"),
    (r"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)", "basic_auth"),
    (r"Authorization:\s*Bearer\s+([^\s\r\n]+)", "bearer"),
    (r"eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", "jwt"),
    (r"(?i)api[_-]?key\s*[=:]\s*([^\s&\"']+)", "api_key"),
    (r"(?i)token\s*[=:]\s*([^\s&\"']+)", "token"),
    (r"(?i)session(?:id)?\s*[=:]\s*([^\s&\"']+)", "session"),
    (r"(?i)cookie:\s*([^\r\n]{1,2000})", "cookie"),
    (r"(?i)set-cookie:\s*([^\r\n]{1,500})", "set_cookie"),
]
