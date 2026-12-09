import pytest
from backend.security.fuzzing import generate_fuzz_plan


def test_sql_finding_gets_injection_inputs():
    plan = generate_fuzz_plan("Python", "def query(x): return x", {"type": "Possible SQL Injection"})
    assert any("OR" in item["input"] for item in plan["test_cases"])
    assert plan["execution"]["performed"] is False


def test_cpp_buffer_finding_gets_boundary_inputs():
    plan = generate_fuzz_plan("C++", "void f(char *x) {}", {"type": "Unsafe strcpy()"})
    assert any(len(item["input"]) >= 255 for item in plan["test_cases"])


def test_rejects_unsupported_language():
    with pytest.raises(ValueError):
        generate_fuzz_plan("Java", "class A {}", {"type": "finding"})
