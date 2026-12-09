import re


def analyze_python(code):
    vulnerabilities = []

    # Dangerous eval()
    if re.search(r"\beval\s*\(", code):
        vulnerabilities.append({
            "type": "Dangerous eval()",
            "severity": "High",
            "description":
                "eval() can execute untrusted input.",
            "owasp": "A03:2021 Injection"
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

    # SQL injection
    if re.search(
        r"(SELECT|INSERT|UPDATE|DELETE).*[\+\%]",
        code,
        re.IGNORECASE
    ):
        vulnerabilities.append({
            "type": "Possible SQL Injection",
            "severity": "Critical",
            "description":
                "SQL query may be constructed using unsafe string operations.",
            "owasp": "A03:2021 Injection"
        })

    # Unsafe pickle
    if "pickle.loads" in code:
        vulnerabilities.append({
            "type": "Unsafe Deserialization",
            "severity": "High",
            "description":
                "pickle.loads() can execute malicious serialized data.",
            "owasp": "A08:2021 Software and Data Integrity Failures"
        })

    return vulnerabilities