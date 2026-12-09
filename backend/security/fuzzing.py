"""Safe, non-executing security fuzz-input planner.

This module deliberately does not execute submitted source code. It produces
boundary and adversarial inputs plus a suggested harness for a developer to run
inside an isolated test environment.
"""
from __future__ import annotations

from typing import Any

MAX_CASES = 30


def _case(value: str, reason: str) -> dict[str, str]:
    return {"input": value, "purpose": reason}


def generate_fuzz_plan(language: str, code: str, finding: dict[str, Any]) -> dict[str, Any]:
    lang = language.strip().lower()
    if lang not in {"python", "c++", "cpp", "c"}:
        raise ValueError("Fuzz planning supports Python and C++ only.")
    if not isinstance(code, str) or not code.strip() or len(code) > 200_000:
        raise ValueError("Source code must contain 1 to 200,000 characters.")
    if not isinstance(finding, dict):
        raise ValueError("A selected security finding is required.")

    kind = str(finding.get("type", "security finding"))
    lowered = f"{kind} {finding.get('description', '')} {finding.get('code', '')}".lower()
    cases: list[dict[str, str]] = []
    strategies: list[str] = []

    
    # Detect Command Injection FIRST because its name also contains "injection".
    if any(x in lowered for x in (
        "command injection", "system(", "popen",
        "subprocess", "shell injection"
    )):
        strategies = [
            "Shell metacharacter handling",
            "Argument-boundary and whitespace tests",
            "Command substitution and chaining tests",
            "Oversized and null-byte input tests"
        ]

        values = [
            ("; id", "Command separator handling"),
            ("&& whoami", "Command chaining handling"),
            ("| whoami", "Pipe handling"),
            ("$(whoami)", "Command substitution handling"),
            ("`whoami`", "Backtick substitution handling"),
            ("a b", "Whitespace and argument splitting"),
            ("\x00", "Null-byte handling"),
            ("A" * 4096, "Oversized argument handling")
        ]

    # SQL Injection
    elif any(x in lowered for x in (
        "sql injection", "sql", "query injection"
    )):
        strategies = [
            "SQL metacharacter and quoting tests",
            "Boolean and comment-token variations",
            "Long input and encoding variations"
        ]

        values = [
            ("'", "Single-quote handling"),
            ('"', "Double-quote handling"),
            ("' OR '1'='1", "Boolean-based SQL injection pattern"),
            ("';--", "Statement termination and comment handling"),
            ("admin'/*", "Comment delimiter handling"),
            ("%27%20OR%201%3D1", "URL-encoded injection pattern"),
            ("\x00", "Null-byte handling"),
            ("A" * 4096, "Oversized input handling")
        ]

    # Hardcoded Password / Credentials
    elif any(x in lowered for x in (
        "password", "credential", "secret", "authentication"
    )):
        strategies = [
            "Empty and malformed credential tests",
            "Length-boundary tests",
            "Unicode and whitespace tests"
        ]

        values = [
            ("", "Empty credential"),
            (" ", "Whitespace-only credential"),
            ("password", "Common weak password"),
            ("A" * 8, "Minimum-length boundary"),
            ("A" * 1024, "Oversized credential"),
            ("pässwörd🔐", "Unicode credential"),
            ("\nadmin\n", "Newline handling")
        ]

    # Buffer Overflow
    elif any(x in lowered for x in (
        "strcpy", "gets", "sprintf", "buffer", "overflow", "memory"
    )):
        strategies = [
            "Buffer-size boundary tests",
            "Empty and null-byte tests",
            "Repeated-character stress tests"
        ]

        values = [
            ("", "Empty input"),
            ("A", "Single-character input"),
            ("A" * 15, "Short boundary input"),
            ("A" * 255, "Typical fixed-buffer boundary"),
            ("A" * 256, "One-byte-over boundary probe"),
            ("A" * 1024, "Large input stress probe"),
            ("\x00", "Null-byte handling"),
            ("A\x00B", "Embedded null-byte handling")
        ]

    # Unsafe Evaluation / Deserialization
    elif any(x in lowered for x in (
        "eval", "exec", "deserial", "pickle"
    )):
        strategies = [
            "Malformed syntax and type-confusion tests",
            "Unexpected object and serialization payload tests",
            "Oversized input tests"
        ]

        values = [
            ("", "Empty payload"),
            ("None", "Null-like value"),
            ("[]", "Unexpected collection type"),
            ("{}", "Unexpected mapping type"),
            ("__import__('os')", "Code-execution-shaped payload; do not evaluate during planning"),
            ("{", "Malformed syntax"),
            ("A" * 4096, "Oversized payload")
        ]

    # General security vulnerabilities
    else:
        strategies = [
            "Empty, boundary, malformed, and oversized input tests",
            "Unicode and control-character tests",
            "Type and format variation tests"
        ]

        values = [
            ("", "Empty input"),
            ("0", "Zero value"),
            ("-1", "Negative boundary"),
            ("1", "Small positive value"),
            ("A" * 1024, "Oversized input"),
            ("\x00", "Null-byte handling"),
            ("\n\r\t", "Whitespace and control characters"),
            ("测试🔐", "Unicode handling"),
            ("%00%0a%0d", "Encoded control characters")
        ]

    for value, purpose in values[:MAX_CASES]:
        cases.append(_case(value, purpose))


    normalized = "Python" if lang == "python" else "C++"
    python_harness = None

    if normalized == "Python":
        if "command" in lowered or "subprocess" in lowered or "shell" in lowered:
            python_harness = '''# Command Injection security test template.
# Replace your_module and ping_host with your actual module and function.
# Uses mocking: no operating-system command is executed.

from hypothesis import given, strategies as st
from unittest.mock import patch

@given(st.text(max_size=100))
def test_command_input_is_not_interpreted_by_shell(value):
    with patch("your_module.subprocess.run") as mock_run:
        ping_host(value)

        mock_run.assert_called_once()
        assert mock_run.call_args.kwargs.get("shell") is False
'''

        elif "sql" in lowered or "query" in lowered:
            python_harness = '''# SQL Injection security test template.
# Replace your_module and execute_query with your actual module and function.
# Uses mocking: no database query is executed.

from hypothesis import given, strategies as st
from unittest.mock import patch

@given(st.text(max_size=100))
def test_sql_input_uses_parameterized_query(value):
    with patch("your_module.database.execute") as mock_execute:
        execute_query(value)

        mock_execute.assert_called_once()
        args = mock_execute.call_args.args
        assert len(args) >= 2
'''

        else:
            python_harness = '''# General security fuzzing test template.
# Replace target_function with your actual function.

from hypothesis import given, strategies as st

@given(st.text(max_size=4096))
def test_target_handles_arbitrary_text(value):
    result = target_function(value)
    # Add assertions for the intended safe behavior.
    assert result is not None
'''


    return {
        "language": normalized,
        "finding": {"id": finding.get("id"), "type": kind, "severity": finding.get("severity", "Unknown"), "line": finding.get("line")},
        "summary": f"Prepared {len(cases)} security-focused fuzz inputs for {kind}.",
        "strategies": strategies,
        "test_cases": cases,
        "python_hypothesis_template": python_harness,
        "execution": {"performed": False, "reason": "Submitted source is not executed by the API. Run reviewed tests in a disposable sandbox with CPU, memory, filesystem, and time limits."},
        "limitations": ["These are candidate inputs, not proof of exploitability.", "C++ libFuzzer requires a developer-written harness and a compatible Clang/LLVM toolchain.", "Python Atheris or Hypothesis tests must be run in an isolated environment after reviewing the harness."],
    }
