import json
import os
import re
import time
from typing import Any

# Gemini current Python SDK
try:
    from google import genai
except ImportError:
    genai = None


# ============================================================
# OWASP TOP 10:2025
# ============================================================

OWASP_2025 = {
    "A01:2025": "Broken Access Control",
    "A02:2025": "Security Misconfiguration",
    "A03:2025": "Software Supply Chain Failures",
    "A04:2025": "Cryptographic Failures",
    "A05:2025": "Injection",
    "A06:2025": "Insecure Design",
    "A07:2025": "Authentication Failures",
    "A08:2025": "Software or Data Integrity Failures",
    "A09:2025": "Security Logging and Alerting Failures",
    "A10:2025": "Mishandling of Exceptional Conditions",
}


# ============================================================
# GEMINI API CONFIGURATION
# ============================================================

# You can override the model from PowerShell:
#
# $env:GEMINI_MODEL="gemini-3.8-flash"
#
# Default model:
GEMINI_MODEL = os.getenv(
    "GEMINI_MODEL",
    "gemini-3.8-flash"
)


# ============================================================
# COMMON SECURITY SYSTEM PROMPT
# ============================================================

SECURITY_SYSTEM_PROMPT = """
You are an expert application security code reviewer.

Analyze source code for security vulnerabilities.

Perform defensive security analysis only.

Use OWASP Top 10:2025 categories and CWE where appropriate.

OWASP Top 10:2025:

A01:2025 - Broken Access Control
A02:2025 - Security Misconfiguration
A03:2025 - Software Supply Chain Failures
A04:2025 - Cryptographic Failures
A05:2025 - Injection
A06:2025 - Insecure Design
A07:2025 - Authentication Failures
A08:2025 - Software or Data Integrity Failures
A09:2025 - Security Logging and Alerting Failures
A10:2025 - Mishandling of Exceptional Conditions

Rules:

1. Analyze the actual source code.
2. Report vulnerabilities only when there is reasonable evidence.
3. Do not invent vulnerabilities.
4. Do not invent line numbers.
5. Use actual source-code line numbers.
6. Provide practical security recommendations.
7. Provide secure replacement code when practical.
8. Map each finding to the most appropriate OWASP category.
9. Provide a CWE when reasonably identifiable.
10. If there are no significant vulnerabilities, return an empty findings array.

Severity must be exactly one of:

Critical
High
Medium
Low
"""


# ============================================================
# STRUCTURED JSON SCHEMA
# ============================================================

SECURITY_RESPONSE_SCHEMA = {
    "type": "object",
    "properties": {
        "language": {
            "type": "string",
            "description": "Programming language being analyzed."
        },
        "summary": {
            "type": "string",
            "description": "Short overall security summary."
        },
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "type": {
                        "type": "string",
                        "description": "Name of the vulnerability."
                    },
                    "severity": {
                        "type": "string",
                        "enum": [
                            "Critical",
                            "High",
                            "Medium",
                            "Low"
                        ]
                    },
                    "confidence": {
                        "type": "number",
                        "description": "Confidence from 0.0 to 1.0."
                    },
                    "owasp": {
                        "type": "string",
                        "description": "OWASP Top 10:2025 identifier."
                    },
                    "owasp_name": {
                        "type": "string",
                        "description": "OWASP Top 10:2025 category name."
                    },
                    "cwe": {
                        "type": "string",
                        "description": "CWE identifier when reasonably identifiable."
                    },
                    "line": {
                        "type": "integer",
                        "description": "Source-code line number."
                    },
                    "code": {
                        "type": "string",
                        "description": "Vulnerable source-code line or relevant code."
                    },
                    "description": {
                        "type": "string",
                        "description": "Explanation of the vulnerability."
                    },
                    "impact": {
                        "type": "string",
                        "description": "Potential security impact."
                    },
                    "suggestion": {
                        "type": "string",
                        "description": "Secure recommendation."
                    },
                    "secure_code": {
                        "type": "string",
                        "description": "Secure replacement code when practical."
                    }
                },
                "required": [
                    "type",
                    "severity",
                    "confidence",
                    "owasp",
                    "owasp_name",
                    "cwe",
                    "line",
                    "code",
                    "description",
                    "impact",
                    "suggestion",
                    "secure_code"
                ]
            }
        }
    },
    "required": [
        "language",
        "summary",
        "findings"
    ]
}


# ============================================================
# BUILD SECURITY PROMPT
# ============================================================

def build_security_prompt(
    language: str,
    code: str
) -> str:
    """
    Build a concise security-analysis prompt.
    """

    return f"""
Analyze the following {language} source code for security vulnerabilities.

Requirements:

- Analyze the complete source code.
- Use actual source-code line numbers.
- Do not invent vulnerabilities or line numbers.
- Report only issues supported by evidence.
- Map vulnerabilities to OWASP Top 10:2025.
- Provide CWE when reasonably identifiable.
- Provide practical remediation.
- Provide secure replacement code when practical.
- Return an empty findings array if no significant vulnerability is found.

For Python, pay attention to:

- eval()
- exec()
- pickle
- subprocess
- os.system()
- SQL injection
- unsafe file handling
- hardcoded credentials
- weak cryptography
- authentication
- authorization
- exception handling

For C++, pay attention to:

- strcpy()
- strcat()
- sprintf()
- gets()
- memcpy()
- buffer overflows
- unsafe memory access
- pointer handling
- memory ownership
- system()
- popen()
- command injection
- hardcoded credentials
- weak cryptography

Source code:

<source_code>
{code}
</source_code>

Return the result according to the supplied JSON schema.
"""


# ============================================================
# JSON EXTRACTION
# ============================================================

def extract_json(text: str) -> Any:
    """
    Safely extract JSON from Gemini output.

    Structured output should already be valid JSON,
    but this also handles markdown JSON fences.
    """

    if not text:
        raise ValueError(
            "Gemini returned an empty response."
        )

    text = text.strip()

    # Remove markdown JSON fences if present.
    text = re.sub(
        r"^```(?:json)?\s*",
        "",
        text,
        flags=re.IGNORECASE
    )

    text = re.sub(
        r"\s*```$",
        "",
        text
    )

    text = text.strip()

    # Try parsing the complete response.
    try:
        return json.loads(text)

    except json.JSONDecodeError:
        pass

    # Try extracting a JSON object.
    match = re.search(
        r"\{.*\}",
        text,
        re.DOTALL
    )

    if match:
        return json.loads(
            match.group(0)
        )

    raise ValueError(
        "Gemini response did not contain valid JSON."
    )


# ============================================================
# GEMINI CLIENT
# ============================================================

def _create_gemini_client():
    """
    Create the current Google GenAI client.
    """

    if genai is None:
        raise RuntimeError(
            "The google-genai package is not installed. "
            "Run: pip install -U google-genai"
        )

    api_key = os.getenv(
        "GEMINI_API_KEY"
    )

    if not api_key:
        raise RuntimeError(
            "GEMINI_API_KEY is not configured."
        )

    return genai.Client(
        api_key=api_key
    )


# ============================================================
# ERROR CHECK
# ============================================================

def _is_retryable_error(
    error: Exception
) -> bool:
    """
    Check whether a Gemini error is likely temporary.
    """

    error_text = str(
        error
    ).lower()

    retryable_phrases = [
        "503",
        "service unavailable",
        "temporarily unavailable",
        "high demand",
        "429",
        "rate limit",
        "resource exhausted",
        "internal server error",
        "500"
    ]

    return any(
        phrase in error_text
        for phrase in retryable_phrases
    )


# ============================================================
# RESULT VALIDATION
# ============================================================

def _validate_result(
    result: Any,
    language: str
) -> dict:
    """
    Validate and normalize Gemini's JSON result.
    """

    if not isinstance(
        result,
        dict
    ):
        raise RuntimeError(
            "Gemini returned JSON, but the "
            "result is not an object."
        )

    if "language" not in result:
        result["language"] = language

    if "summary" not in result:
        result["summary"] = (
            "Security analysis completed."
        )

    if "findings" not in result:
        result["findings"] = []

    if not isinstance(
        result["findings"],
        list
    ):
        result["findings"] = []

    return result


# ============================================================
# GEMINI INTERACTIONS API
# ============================================================

def _analyze_with_gemini(
    code: str,
    language: str
) -> dict:
    """
    Analyze source code using Google's Gemini API.

    The API is attempted once normally.
    A second attempt is made only for temporary
    errors such as 429 or 503.
    """

    client = _create_gemini_client()

    prompt = build_security_prompt(
        language,
        code
    )

    response_format = {
        "type": "text",
        "mime_type": "application/json",
        "schema": SECURITY_RESPONSE_SCHEMA
    }

    # One normal attempt + one retry.
    max_attempts = 2

    last_error = None

    total_start = time.perf_counter()

    for attempt in range(
        max_attempts
    ):

        attempt_start = time.perf_counter()

        try:

            print(
                f"[Gemini] Analysis attempt "
                f"{attempt + 1}/{max_attempts}..."
            )

            interaction = client.interactions.create(
                model=GEMINI_MODEL,

                system_instruction=(
                    SECURITY_SYSTEM_PROMPT
                ),

                input=prompt,

                response_format=response_format
            )

            output_text = getattr(
                interaction,
                "output_text",
                None
            )

            if not output_text:
                raise RuntimeError(
                    "Gemini returned an empty response."
                )

            result = extract_json(
                output_text
            )

            result = _validate_result(
                result,
                language
            )

            # Timing information.
            attempt_time = (
                time.perf_counter()
                - attempt_start
            )

            total_time = (
                time.perf_counter()
                - total_start
            )

            print(
                f"[Gemini] Analysis completed in "
                f"{attempt_time:.2f} seconds."
            )

            print(
                f"[Gemini] Total elapsed time: "
                f"{total_time:.2f} seconds."
            )

            print(
                f"[Gemini] Findings: "
                f"{len(result['findings'])}"
            )

            return result

        except Exception as exc:

            last_error = exc

            attempt_time = (
                time.perf_counter()
                - attempt_start
            )

            print(
                f"[Gemini] Attempt "
                f"{attempt + 1} failed after "
                f"{attempt_time:.2f} seconds."
            )

            print(
                f"[Gemini] Error: {exc}"
            )

            # Retry only temporary errors.
            if (
                _is_retryable_error(exc)
                and attempt < max_attempts - 1
            ):

                print(
                    "[Gemini] Temporary API error. "
                    "Retrying once in 2 seconds..."
                )

                time.sleep(2)

                continue

            break

    total_time = (
        time.perf_counter()
        - total_start
    )

    print(
        f"[Gemini] Total failed time: "
        f"{total_time:.2f} seconds."
    )

    raise RuntimeError(
        "Gemini API analysis failed. "
        f"Model: {GEMINI_MODEL}. "
        f"Error: {last_error}"
    ) from last_error


# ============================================================
# PYTHON ANALYSIS
# ============================================================

def analyze_python_with_gemini(
    code: str
) -> dict:
    """
    Analyze Python source code with Gemini.
    """

    return _analyze_with_gemini(
        code,
        "Python"
    )


# ============================================================
# C++ ANALYSIS
# ============================================================

def analyze_cpp_with_gemini(
    code: str
) -> dict:
    """
    Analyze C++ source code with Gemini.
    """

    return _analyze_with_gemini(
        code,
        "C++"
    )


# ============================================================
# MAIN AI ANALYZER
# ============================================================

def analyze_with_ai(
    code: str,
    language: str
) -> dict:
    """
    Main entry point for AI security analysis.

    Supported languages:
    - Python
    - C++
    """

    if not isinstance(
        code,
        str
    ):
        raise TypeError(
            "code must be a string."
        )

    if not isinstance(
        language,
        str
    ):
        raise TypeError(
            "language must be a string."
        )

    if not code.strip():
        raise ValueError(
            "Source code cannot be empty."
        )

    language_normalized = (
        language.strip().lower()
    )

    # Python
    if language_normalized == "python":

        return analyze_python_with_gemini(
            code
        )

    # C++
    if language_normalized in {
        "c++",
        "cpp"
    }:

        return analyze_cpp_with_gemini(
            code
        )

    raise ValueError(
        f"Unsupported language: {language}. "
        "Supported languages are Python and C++."
    )


# ============================================================
# BACKWARD COMPATIBILITY
# ============================================================

def get_ai_suggestion(
    code,
    vulnerabilities=None,
    language="Python"
):
    """
    Compatibility function for older application code.

    The vulnerabilities parameter is retained so that
    existing code does not break.

    Gemini performs the actual security analysis.
    """

    result = analyze_with_ai(
        code,
        language
    )

    findings = result.get(
        "findings",
        []
    )

    # No vulnerabilities.
    if not findings:

        return result.get(
            "summary",
            "No significant security vulnerabilities detected."
        )

    suggestions = []

    for finding in findings:

        suggestions.append(
            f"""
### {finding.get(
    'type',
    'Security Issue'
)}

**Severity:** {finding.get(
    'severity',
    'Unknown'
)}

**Confidence:** {finding.get(
    'confidence',
    'Unknown'
)}

**OWASP:** {finding.get(
    'owasp',
    'Unknown'
)} - {finding.get(
    'owasp_name',
    ''
)}

**CWE:** {finding.get(
    'cwe',
    'Not identified'
)}

**Line:** {finding.get(
    'line',
    'Unknown'
)}

**Vulnerable Code:**

```{language.lower()}
{finding.get(
    'code',
    ''
)}
{finding.get(
'suggestion',
'No recommendation available.'
)}
{finding.get(
    'secure_code',
    ''
)}
"""
        )