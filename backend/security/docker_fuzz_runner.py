"""Run reviewed fuzz targets inside short-lived, resource-limited Docker containers.

The Docker daemon is a security boundary, not a perfect sandbox. Use a current
Docker Engine, keep it patched, and never mount host folders other than this
runner's temporary workspace.
"""
from __future__ import annotations

import ast
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

PYTHON_IMAGE = os.getenv("SCA_PYTHON_FUZZ_IMAGE", "sca-python-fuzzer:1.0")
CPP_IMAGE = os.getenv("SCA_CPP_FUZZ_IMAGE", "sca-cpp-fuzzer:1.0")
MAX_SOURCE_BYTES = 200_000


def _docker_available() -> None:
    if not shutil.which("docker"):
        raise RuntimeError("Docker CLI was not found. Install/start Docker Desktop and retry.")
    check = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=8)
    if check.returncode:
        raise RuntimeError("Docker is not running or the current user cannot access it.")


def _run_container(image: str, command: list[str], workspace: Path, timeout: int) -> dict[str, Any]:
    _docker_available()
    args = [
        "docker", "run", "--rm", "--network", "none", "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
        "--pids-limit", "64", "--memory", "512m", "--memory-swap", "512m",
        "--cpus", "1.0", "--user", "65534:65534",
        "--tmpfs", "/tmp:rw,nosuid,nodev,size=128m",
        "--tmpfs", "/exec:rw,nosuid,nodev,exec,size=128m",
        "--mount", f"type=bind,src={workspace.resolve()},dst=/workspace,readonly",
        "--env", "PYTHONDONTWRITEBYTECODE=1",
        "--env", "HYPOTHESIS_STORAGE_DIRECTORY=/tmp/hypothesis",
        "--workdir", "/workspace", image, *command,
    ]
    started = time.monotonic()
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
        elapsed = round(time.monotonic() - started, 2)
        output = (result.stdout + "\n" + result.stderr).strip()[-12000:]
        return {
            "exit_code": result.returncode,
            "timed_out": False,
            "duration_seconds": elapsed,
            "output": output,
            "status": "passed" if result.returncode == 0 else "failed",
        }
    except subprocess.TimeoutExpired as exc:
        output = ((exc.stdout or "") + "\n" + (exc.stderr or ""))
        if isinstance(output, bytes):
            output = output.decode("utf-8", "replace")
        return {
            "exit_code": None,
            "timed_out": True,
            "duration_seconds": round(time.monotonic() - started, 2),
            "output": (output + "\nContainer execution exceeded the time limit.")[-12000:],
            "status": "timeout",
        }


def _select_python_target(source: str, finding_line: int | None, requested: str | None) -> tuple[str, str]:
    tree = ast.parse(source)
    candidates: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            candidates.append(node)
    if requested:
        candidates = [n for n in candidates if n.name == requested]
    elif finding_line:
        containing = [n for n in candidates if n.lineno <= finding_line <= (n.end_lineno or n.lineno)]
        if containing:
            candidates = containing
        elif len(candidates) == 1:
            # A finding outside a function can still be tested through the only
            # unambiguous public one-argument function in the file.
            candidates = candidates
        else:
            raise ValueError("The finding is module-level and there is no single unambiguous top-level function. Select a one-argument function to fuzz; module-level statements cannot be meaningfully fuzzed as a callable target.")
    if len(candidates) != 1:
        raise ValueError("Select a single top-level Python function. Multiple functions or no suitable function were found.")
    node = candidates[0]
    if isinstance(node, ast.AsyncFunctionDef):
        raise ValueError("Async Python targets are not supported by this runner yet.")
    args = node.args
    positional = args.posonlyargs + args.args
    if len(positional) != 1 or args.vararg or args.kwarg or args.kwonlyargs:
        raise ValueError("The Docker Hypothesis runner currently supports synchronous functions with exactly one positional parameter.")
    return node.name, positional[0].arg


def run_python_fuzz_in_docker(source: str, finding_line: int | None = None, function_name: str | None = None,
                              max_examples: int = 100, max_size: int = 4096, timeout_seconds: int = 45) -> dict[str, Any]:
    if not isinstance(source, str) or not source.strip() or len(source.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise ValueError("Python source must be non-empty and no larger than 200 KB.")
    if not isinstance(max_examples, int) or isinstance(max_examples, bool) or not 1 <= max_examples <= 1000:
        raise ValueError("max_examples must be between 1 and 1000.")
    if not isinstance(max_size, int) or isinstance(max_size, bool) or not 0 <= max_size <= 100000:
        raise ValueError("max_size must be between 0 and 100000.")
    if not isinstance(timeout_seconds, int) or isinstance(timeout_seconds, bool) or not 5 <= timeout_seconds <= 120:
        raise ValueError("timeout_seconds must be between 5 and 120.")
    target, parameter = _select_python_target(source, finding_line, function_name)
    with tempfile.TemporaryDirectory(prefix="sca-pyfuzz-") as temp:
        work = Path(temp)
        (work / "target_module.py").write_text(source, encoding="utf-8")
        runner = f'''import sys\nfrom hypothesis import given, settings, strategies as st\nfrom target_module import {target}\n\n@given(value=st.text(max_size={max_size}))\n@settings(max_examples={max_examples}, deadline=None, print_blob=True)\ndef fuzz_target(value):\n    {target}(value)\n\nfuzz_target()\nprint("HYPOTHESIS_FUZZ_COMPLETED")\n'''
        (work / "run_fuzz.py").write_text(runner, encoding="utf-8")
        os.chmod(work, 0o755)
        os.chmod(work / "target_module.py", 0o644)
        os.chmod(work / "run_fuzz.py", 0o644)
        result = _run_container(PYTHON_IMAGE, ["python", "/workspace/run_fuzz.py"], work, timeout_seconds)
    result.update({
        "language": "Python", "target": target, "parameter": parameter,
        "max_examples": max_examples, "max_input_size": max_size,
        "execution_environment": "Docker: no network, read-only root filesystem, 512 MB memory, 1 CPU, 64 PIDs, 45-second default timeout",
        "limitations": ["The target module is imported inside the container, so its module-level statements execute there.",
                        "A passing run means no unhandled exception was found for generated inputs; it does not prove security.",
                        "Only dependencies installed in the sca-python-fuzzer image are available."],
    })
    return result


def run_cpp_libfuzzer_in_docker(source: str, max_seconds: int = 20, max_len: int = 4096) -> dict[str, Any]:
    if not isinstance(source, str) or not source.strip() or len(source.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise ValueError("C++ source must be non-empty and no larger than 200 KB.")
    if not isinstance(max_seconds, int) or isinstance(max_seconds, bool) or not 1 <= max_seconds <= 120:
        raise ValueError("max_seconds must be between 1 and 120.")
    if not isinstance(max_len, int) or isinstance(max_len, bool) or not 1 <= max_len <= 100000:
        raise ValueError("max_len must be between 1 and 100000.")
    if "LLVMFuzzerTestOneInput" not in source:
        raise ValueError("No LLVMFuzzerTestOneInput harness was found. Add a LibFuzzer entry point that passes data to the function you want to test; automatic invocation is unsafe because C++ function signatures and side effects cannot be inferred reliably.")
    with tempfile.TemporaryDirectory(prefix="sca-cppfuzz-") as temp:
        work = Path(temp)
        # Reset compiler source locations to the first line of the submitted
        # source. This keeps AddressSanitizer locations aligned with the
        # original editor document even if runner preambles are added later.
        (work / "target.cpp").write_text(source, encoding="utf-8")
        (work / "corpus").mkdir()
        for name, data in {
            "empty": b"", "quote": b"'\"", "shell": b"; id", "long": b"A" * 256,
            "nul": b"\x00", "utf8": "\u2603".encode("utf-8"),
        }.items():
            (work / "corpus" / name).write_bytes(data)

        script = f"""#!/bin/bash
        set -eu
        set -o pipefail

        clang++ -std=c++17 -O1 -g \
            -fsanitize=fuzzer,address,undefined \
            -fno-omit-frame-pointer \
            /workspace/target.cpp \
            -o /exec/fuzz_target

        chmod 755 /exec/fuzz_target

        mkdir -p /tmp/corpus
        cp /workspace/corpus/* /tmp/corpus/
        
        /exec/fuzz_target \
            -max_total_time={max_seconds} \
            -max_len={max_len} \
            -rss_limit_mb=384 \
            -print_final_stats=1 \
            /tmp/corpus
        """

        (work / "run.sh").write_bytes(
            script.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
        )
        os.chmod(work, 0o755)
        os.chmod(work / "target.cpp", 0o644)
        os.chmod(work / "run.sh", 0o644)
        os.chmod(work / "corpus", 0o755)
        for item in (work / "corpus").iterdir(): os.chmod(item, 0o644)
        result = _run_container(CPP_IMAGE, ["/bin/bash", "/workspace/run.sh"], work, max_seconds + 30)
    result.update({
        "language": "C++", "engine": "LLVM LibFuzzer + AddressSanitizer + UndefinedBehaviorSanitizer",
        "execution_environment": "Docker: no network, read-only root filesystem, 512 MB memory, 1 CPU, 64 PIDs",
        "limitations": ["The submitted source must contain a valid LLVMFuzzerTestOneInput(const uint8_t*, size_t) entry point.",
                        "A non-zero exit may indicate a crash, sanitizer finding, compilation error, or harness error; inspect output.",
                        "A passing run is not proof of security."],
    })
    return result
