"""Security analysis adapters. External tools are optional and failures are reported safely."""
import hashlib, json, shutil, subprocess, tempfile
from pathlib import Path
from analyzer.python_analyzer import analyze_python
from analyzer.cpp_analyzer import analyze_cpp
from backend.analyzer.relationships import python_related_locations, cpp_related_locations

SEVERITY = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
# Normalize legacy rule labels to the OWASP Top 10:2025 labels used by the AI prompt.
OWASP_2025_MAP = {
    "A03:2021 Injection": "A05:2025 Injection",
    "A07:2021 Identification and Authentication Failures": "A07:2025 Authentication Failures",
    "A08:2021 Software and Data Integrity Failures": "A08:2025 Software or Data Integrity Failures",
    "A05:2021 Security Misconfiguration": "A02:2025 Security Misconfiguration",
    "A06:2021 Vulnerable and Outdated Components": "A03:2025 Software Supply Chain Failures",
}

def _finding_id(language, kind, line, code):
    return hashlib.sha256(f"{language}|{kind}|{line}|{code}".encode()).hexdigest()[:12]

def _run_tool(command, timeout=12):
    try:
        p = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired):
        return None, "", ""

def analyze(language: str, code: str) -> list[dict]:
    lang = language.strip().lower()
    if lang not in {"python", "c++", "cpp"}:
        raise ValueError("Supported languages are Python and C++.")
    normalized = "Python" if lang == "python" else "C++"
    raw = analyze_python(code) if normalized == "Python" else analyze_cpp(code)
    findings = []
    lines = code.splitlines()
        # Existing regex analyzers did not include locations; find the first matching evidence line.
    for item in raw:
        kind = item.get("type", "Security issue")
        kind_lower = kind.lower()

        evidence_patterns = {
            "eval": r"\beval\s*\(",
            "hardcoded password": r"\bpassword\b",
            "sql injection": r"\bselect\b",
            "deserialization": r"\bpickle\.loads\s*\(",
            "strcpy": r"\bstrcpy\s*\(",
            "gets": r"\bgets\s*\(",
            "command execution": r"\bsystem\s*\(",
            "sprintf": r"\bsprintf\s*\(",
        }

        import re

        evidence_pattern = next(
            (
                pattern
                for keyword, pattern in evidence_patterns.items()
                if keyword in kind_lower
            ),
            None
        )

        line = next(
            (
                i for i, text in enumerate(lines, 1)
                if evidence_pattern and re.search(
                    evidence_pattern, text, re.IGNORECASE
                )
            ),
            1
        )

        snippet = lines[line - 1].strip() if lines and line <= len(lines) else ""
        findings.append({"id": _finding_id(normalized, kind, line, snippet), "type": kind,
            "severity": item.get("severity", "Medium"), "line": line,
            "description": item.get("description", "Potential security issue detected by a built-in rule."),
            "suggestion": "Review this code and use a safer API or validated/parameterized input.",
            "owasp": OWASP_2025_MAP.get(item.get("owasp", ""), item.get("owasp", "OWASP classification requires review")), "source": "built-in",
            "code": snippet, "related_locations": []})
    # Add Bandit and Semgrep findings when installed. Tools only inspect a temporary source file.
    if normalized == "Python":
        with tempfile.TemporaryDirectory(prefix="sca-") as tmp:
            source = Path(tmp) / "input.py"; source.write_text(code, encoding="utf-8")
            if shutil.which("bandit"):
                _, stdout, _ = _run_tool(["bandit", "-f", "json", str(source)])
                try:
                    for issue in json.loads(stdout).get("results", []):
                        line = int(issue.get("line_number", 1)); snippet = lines[line-1].strip() if 0 < line <= len(lines) else ""
                        kind = issue.get("test_name", "Bandit finding")
                        findings.append({"id": _finding_id(normalized, kind, line, snippet), "type": issue.get("issue_text", kind), "severity": issue.get("issue_severity", "Medium").title(), "line": line, "description": issue.get("issue_text", "Bandit detected a potential issue."), "suggestion": "Review Bandit's recommendation and verify the context.", "owasp": "", "source": "Bandit", "code": snippet, "related_locations": []})
                except (ValueError, TypeError): pass
            if shutil.which("semgrep"):
                _, stdout, _ = _run_tool(["semgrep", "scan", "--config", "auto", "--json", "--quiet", str(source)])
                try:
                    for issue in json.loads(stdout).get("results", []):
                        line = int(issue.get("start", {}).get("line", 1)); snippet = lines[line-1].strip() if 0 < line <= len(lines) else ""
                        extra = issue.get("extra", {}); kind = issue.get("check_id", "Semgrep finding")
                        findings.append({"id": _finding_id(normalized, kind, line, snippet), "type": extra.get("message", kind), "severity": extra.get("severity", "WARNING").title(), "line": line, "description": extra.get("message", "Semgrep detected a potential issue."), "suggestion": "Review the Semgrep finding and suggested secure pattern.", "owasp": "", "source": "Semgrep", "code": snippet, "related_locations": []})
                except (ValueError, TypeError): pass
    # Cppcheck is used if installed; parse its line-oriented diagnostics.
    if normalized == "C++" and shutil.which("cppcheck"):
        with tempfile.TemporaryDirectory(prefix="sca-") as tmp:
            source = Path(tmp) / "input.cpp"; source.write_text(code, encoding="utf-8")
            _, stdout, stderr = _run_tool(["cppcheck", "--enable=warning,style,performance,portability", "--template=gcc", str(source)])
            import re
            for msg in (stdout + "\n" + stderr).splitlines():
                match = re.search(r":(\d+):\d+:\s*(warning|error|style|performance):\s*(.*)\s+\[(.*?)\]", msg)
                if match:
                    line = int(match.group(1)); kind = match.group(4); snippet = lines[line-1].strip() if 0 < line <= len(lines) else ""
                    findings.append({"id": _finding_id(normalized, kind, line, snippet), "type": kind, "severity": "High" if match.group(2) == "error" else "Medium", "line": line, "description": match.group(3), "suggestion": "Review the Cppcheck diagnostic and correct the underlying issue.", "owasp": "", "source": "Cppcheck", "code": snippet, "related_locations": []})
    # Attach finding-specific code relationships rather than the same global list
    # to every finding. Python uses AST; C++ uses an explicitly heuristic fallback.
    relationship_analyzer = python_related_locations if normalized == "Python" else cpp_related_locations
    for finding in findings:
        related = relationship_analyzer(code, finding.get("line"), finding.get("type", ""))
        finding["related_locations"] = [
            item for item in related
            if item.get("line") != finding.get("line")
        ][:12]
    # Deduplicate tool overlaps while preserving first occurrence.
    unique = {}
    for f in findings: unique.setdefault((f["type"], f["line"], f["source"]), f)
    return sorted(unique.values(), key=lambda f: (-SEVERITY.get(f["severity"].lower(), 0), f["line"]))
