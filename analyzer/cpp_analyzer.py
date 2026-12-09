import re


def analyze_cpp(code):
    vulnerabilities = []

    # strcpy
    if re.search(r"\bstrcpy\s*\(", code):
        vulnerabilities.append({
            "type": "Unsafe strcpy()",
            "severity": "High",
            "description":
                "strcpy() does not check the destination buffer size and may cause buffer overflow.",
            "owasp": "A05:2021 Security Misconfiguration"
        })

    # gets
    if re.search(r"\bgets\s*\(", code):
        vulnerabilities.append({
            "type": "Unsafe gets()",
            "severity": "Critical",
            "description":
                "gets() can cause buffer overflow because it does not limit input size.",
            "owasp": "A03:2021 Injection"
        })

    # system()
    if re.search(r"\bsystem\s*\(", code):
        vulnerabilities.append({
            "type": "Command Execution",
            "severity": "High",
            "description":
                "system() may allow command injection if user input is used.",
            "owasp": "A03:2021 Injection"
        })

    # sprintf
    if re.search(r"\bsprintf\s*\(", code):
        vulnerabilities.append({
            "type": "Unsafe sprintf()",
            "severity": "High",
            "description":
                "sprintf() may cause buffer overflow when the output exceeds the buffer size.",
            "owasp": "A06:2021 Vulnerable and Outdated Components"
        })

    # Hardcoded password
    if re.search(
        r"(password|passwd|pwd)\s*=\s*['\"].+['\"]",
        code,
        re.IGNORECASE
    ):
        vulnerabilities.append({
            "type": "Hardcoded Password",
            "severity": "High",
            "description":
                "Password is directly stored in source code.",
            "owasp":
                "A07:2021 Identification and Authentication Failures"
        })

    return vulnerabilities