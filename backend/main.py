from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from backend.schemas import AnalyzeRequest
from backend.analyzer.engine import analyze
import re
import traceback

def classify_fuzz_result(result: dict) -> str:
    """Classify the outcome of a Docker fuzz execution."""

    output = str(result.get("output", "")).lower()

    if result.get("timed_out"):
        return "timeout"

    if any(marker in output for marker in [
        "error: addresssanitizer:",
        "runtime error:",
        "undefinedbehaviorsanitizer",
        "error: memorysanitizer:"
    ]):
        return "vulnerability_detected"

    if any(marker in output for marker in [
        "error: ",
        "fatal error:",
        "no such file or directory"
    ]) and any(marker in output for marker in [
        "clang++:",
        "compilation terminated",
        "fatal error:"
    ]):
        return "compilation_error"

    if result.get("exit_code") == 0:
        return "passed"

    return "crashed"




def extract_vulnerability_details(output: str) -> dict:
    """Extract sanitizer and source location details."""

    details = {
        "type": None,
        "detected_by": None,
        "file": None,
        "line": None,
        "column": None,
        "description": None
    }

    # Detect AddressSanitizer
    asan_match = re.search(
        r"ERROR: AddressSanitizer: ([^\s]+)",
        output,
        re.IGNORECASE
    )

    if asan_match:
        details["type"] = asan_match.group(1)
        details["detected_by"] = "AddressSanitizer"

    # Detect UndefinedBehaviorSanitizer
    elif "runtime error:" in output.lower():
        details["type"] = "Undefined Behavior"
        details["detected_by"] = "UndefinedBehaviorSanitizer"

    # Extract source location for either sanitizer
    location_matches = re.findall(
        r"(?:/workspace/)?target\.cpp:(\d+):(\d+)",
        output
    )

    if location_matches:
        line, column = map(int, location_matches[0])
        details["file"] = "target.cpp"
        details["line"] = line
        details["column"] = column

    # Handle crashes without sanitizer reports
    if not details["type"] and output.strip():
        details["type"] = "Runtime Crash"
        details["detected_by"] = "LibFuzzer"

    if details["type"]:
        details["description"] = (
            f"{details['type']} detected by "
            f"{details['detected_by']}."
        )

        if details["line"] is not None:
            details["description"] += (
                f" Source location: line {details['line']}."
            )

    return details




app = FastAPI(title="Secure Coding Assistant API", version="1.0.0", description="Primary Design: editor-integrated Python/C++ security feedback")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:3000", "vscode-webview://*"], allow_credentials=False, allow_methods=["GET", "POST"], allow_headers=["Content-Type"])

@app.get("/")
def home():
    return {"message": "Secure Coding Assistant API", "docs": "/docs", "supported_languages": ["Python", "C++"]}

@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/api/analyze")
def analyze_code(request: AnalyzeRequest):
    language = request.language.strip()
    if language.lower() not in {"python", "c++", "cpp"}:
        raise HTTPException(status_code=422, detail="Supported languages are Python and C++.")
    try:
        findings = analyze(language, request.code)
        summary = f"{len(findings)} potential security finding(s) identified." if findings else "No findings from the enabled static-analysis rules. This does not guarantee that the code is secure."
        ai_available = False
        if request.include_ai:
            # AI is optional and explicitly requested to avoid a paid API call on every edit.
            try:
                from ai.assistant2 import analyze_with_ai
                ai_result = analyze_with_ai(request.code, "Python" if language.lower() == "python" else "C++")
                ai_findings = ai_result.get("findings", []) if isinstance(ai_result, dict) else []
                for item in ai_findings:
                    line = int(item.get("line", 1) or 1)
                    item.setdefault("id", f"ai-{line}-{str(item.get('type','finding'))[:30]}")
                    item.setdefault("source", "AI")
                    item.setdefault("related_locations", [])
                    item.setdefault("suggestion", "Review the AI recommendation before applying changes.")
                findings.extend(ai_findings)
                summary = ai_result.get("summary", summary)
                ai_available = True
            except Exception as exc:
                # Keep static findings usable if Gemini is unavailable or quota is exhausted.
                summary += f" AI analysis unavailable ({type(exc).__name__}); static results are shown."
        return {"language": "Python" if language.lower() == "python" else "C++", "summary": summary, "findings": findings, "ai_available": ai_available}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Analysis failed safely ({type(exc).__name__}).") from exc


@app.post("/api/explain")
def explain_finding(payload: dict):
    """Generate a focused AI explanation for the exact selected finding."""
    code = payload.get("code", "")
    finding = payload.get("finding", {})
    language = payload.get("language", "Python")

    if (
        not isinstance(code, str)
        or len(code) > 200_000
        or not isinstance(finding, dict)
        or not isinstance(language, str)
    ):
        raise HTTPException(status_code=422, detail="Invalid code, language, or finding payload.")

    try:
        from ai.assistant2 import explain_finding_with_ai
        explained = explain_finding_with_ai(code, language, finding)
        return {
            "summary": "AI explanation generated for the selected finding.",
            "findings": [explained],
            "requested_finding": finding,
            "matched_finding": explained,
        }
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=f"AI explanation unavailable ({type(exc).__name__}): {str(exc)}",
        ) from exc


@app.post("/api/fix")
def generate_fix(payload: dict):
    """Generate a precise replacement block for a selected security finding."""
    code = payload.get("code", "")
    finding = payload.get("finding", {})
    language = payload.get("language", "Python")
    if (
        not isinstance(code, str)
        or not code.strip()
        or len(code) > 200_000
        or not isinstance(finding, dict)
        or not isinstance(language, str)
        or language.strip().lower() not in {"python", "c++", "cpp", "c"}
    ):
        raise HTTPException(status_code=422, detail="Invalid code, language, or finding payload.")

    try:
        from ai.assistant2 import generate_secure_fix
        fixed = generate_secure_fix(code, language, finding)
        return {"summary": "A precise replacement was generated. Review it before applying.", "fix": fixed}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Secure fix unavailable ({type(exc).__name__}): {str(exc)}",
        ) from exc


@app.post("/api/fuzz")
def generate_fuzz_tests(payload: dict):
    """Prepare security-focused fuzz inputs without executing submitted code."""
    code = payload.get("code", "")
    finding = payload.get("finding", {})
    language = payload.get("language", "Python")
    if (
        not isinstance(code, str)
        or not code.strip()
        or len(code) > 200_000
        or not isinstance(finding, dict)
        or not isinstance(language, str)
        or language.strip().lower() not in {"python", "c++", "cpp", "c"}
    ):
        raise HTTPException(status_code=422, detail="Invalid code, language, or finding payload.")
    try:
        from backend.security.fuzzing import generate_fuzz_plan
        return generate_fuzz_plan(language, code, finding)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Fuzz planning failed safely ({type(exc).__name__}).") from exc


@app.post("/api/fuzz/run")
def run_fuzz_tests(payload: dict):
    """Run Hypothesis tests against an approved Python function."""

    target_id = payload.get("target_id", "")
    max_examples = payload.get("max_examples", 100)
    max_size = payload.get("max_size", 4096)

    if not isinstance(target_id, str) or not target_id.strip():
        raise HTTPException(
            status_code=422,
            detail="A valid target_id is required."
        )

    # bool is a subclass of int in Python, so reject it explicitly.
    if (
        not isinstance(max_examples, int)
        or isinstance(max_examples, bool)
        or not 1 <= max_examples <= 1000
    ):
        raise HTTPException(
            status_code=422,
            detail="max_examples must be between 1 and 1000."
        )

    if (
        not isinstance(max_size, int)
        or isinstance(max_size, bool)
        or not 0 <= max_size <= 100000
    ):
        raise HTTPException(
            status_code=422,
            detail="max_size must be between 0 and 100000."
        )

    try:
        from backend.security.approved_targets import get_approved_target
        from backend.security.fuzz_runner import run_string_fuzz

        target = get_approved_target(target_id)

        result = run_string_fuzz(
            target=target,
            max_examples=max_examples,
            max_size=max_size
        )

        return {
            "target_id": target_id,
            "summary": (
                "Fuzz testing completed successfully."
                if result["status"] == "passed"
                else "Fuzz testing detected an exception."
            ),
            "result": result
        }

    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc)
        ) from exc

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Fuzz testing failed ({type(exc).__name__})."
        ) from exc

@app.post("/api/fuzz/targets")
def identify_fuzz_targets(payload: dict):
    """Identify functions that can be considered for fuzz testing."""

    language = payload.get("language", "Python")
    code = payload.get("code", "")
    finding_line = payload.get("finding_line")

    if not isinstance(language, str):
        raise HTTPException(status_code=422, detail="Invalid language.")

    if language.strip().lower() not in {"python", "py"}:
        raise HTTPException(
            status_code=422,
            detail="Automatic function identification currently supports Python only."
        )

    if not isinstance(code, str) or not code.strip() or len(code) > 200_000:
        raise HTTPException(status_code=422, detail="Invalid source code.")

    try:
        from backend.security.function_locator import (
            find_python_functions,
            find_function_for_finding
        )

        functions = find_python_functions(code)

        selection_error = None
        if finding_line is not None:
            try:
                selected = find_function_for_finding(code, finding_line)
            except ValueError as exc:
                selected = None
                selection_error = str(exc)
        else:
            selected = None

        return {
            "language": "Python",
            "total_functions": len(functions),
            "functions": functions,
            "selected_function": selected,
            "selection_error": selection_error,
            "execution_performed": False,
            "summary": (
                f"Identified {len(functions)} Python function(s)."
                if functions else "No Python functions were found. Module-level code cannot be fuzzed as a callable target."
            )
        }

    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

@app.post("/api/fuzz/harness")
def generate_fuzz_harness(payload: dict):
    """Generate a Hypothesis harness without executing submitted source."""

    code = payload.get("code", "")
    function_name = payload.get("function_name", "")
    module_name = payload.get("module_name", "your_module")
    max_examples = payload.get("max_examples", 100)
    max_size = payload.get("max_size", 4096)

    if not isinstance(code, str) or not code.strip() or len(code) > 200_000:
        raise HTTPException(status_code=422, detail="Invalid source code.")

    if not isinstance(function_name, str):
        raise HTTPException(status_code=422, detail="Invalid function name.")

    try:
        from backend.security.harness_generator import generate_python_harness

        return generate_python_harness(
            code=code,
            function_name=function_name,
            module_name=module_name,
            max_examples=max_examples,
            max_size=max_size,
        )

    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    except Exception as exc:
        traceback.print_exc()

        raise HTTPException(
            status_code=500,
            detail=f"Docker fuzz execution failed ({type(exc).__name__}): {str(exc)}"
        ) from exc


@app.post("/api/fuzz/execute")
def execute_fuzz_tests(payload: dict):
    """Execute a supported Python/C++ fuzz target in a restricted Docker container."""
    language = payload.get("language", "Python")
    code = payload.get("code", "")
    finding_line = payload.get("finding_line")
    function_name = payload.get("function_name")
    if not isinstance(language, str) or language.strip().lower() not in {"python", "py", "c++", "cpp", "c"}:
        raise HTTPException(status_code=422, detail="Language must be Python or C++.")
    if not isinstance(code, str) or not code.strip() or len(code.encode("utf-8")) > 200_000:
        raise HTTPException(status_code=422, detail="Source code must be non-empty and no larger than 200 KB.")
    if finding_line is not None and (not isinstance(finding_line, int) or isinstance(finding_line, bool) or finding_line < 1):
        raise HTTPException(status_code=422, detail="finding_line must be a positive integer.")
    try:
        from backend.security.docker_fuzz_runner import (
            run_python_fuzz_in_docker, run_cpp_libfuzzer_in_docker
        )
        if language.strip().lower() in {"python", "py"}:
            result = run_python_fuzz_in_docker(
                source=code, finding_line=finding_line, function_name=function_name,
                max_examples=payload.get("max_examples", 100),
                max_size=payload.get("max_size", 4096),
                timeout_seconds=payload.get("timeout_seconds", 45),
            )
        else:
            result = run_cpp_libfuzzer_in_docker(
                source=code, max_seconds=payload.get("max_seconds", 20),
                max_len=payload.get("max_len", 4096),
            )
        classification = classify_fuzz_result(result)
        result["status"] = classification

        response = {
            "summary": "Docker fuzz execution finished.",
            "execution_performed": True,
            "classification": classification,
            "result": result
        }


        if classification in {"vulnerability_detected", "crashed"}:
            response["vulnerability"] = extract_vulnerability_details(
                result.get("output", "")
            )


        return response
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        traceback.print_exc()

        raise HTTPException(
            status_code=500,
            detail=f"Docker fuzz execution failed ({type(exc).__name__}): {str(exc)}"
        ) from exc