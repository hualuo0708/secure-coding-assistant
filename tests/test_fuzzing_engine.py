
from hypothesis import given, settings, strategies as st

from backend.security.fuzzing import generate_fuzz_plan


def test_fuzz_plan_supports_languages():
    finding = {
        "type": "SQL Injection",
        "severity": "High"
    }

    for language in ["python", "cpp"]:
        result = generate_fuzz_plan(
            language,
            "query = input()",
            finding
        )

        assert "test_cases" in result


@given(
    code=st.text(
        alphabet=st.characters(
            blacklist_categories=("Z", "C")
        ),
        min_size=1,
        max_size=500
    )
)
@settings(max_examples=100)
def test_fuzz_plan_respects_case_limit(code):
    finding = {
        "type": "Command Injection",
        "severity": "High"
    }

    result = generate_fuzz_plan("python", code, finding)

    assert len(result["test_cases"]) <= 30


def test_fuzz_plan_does_not_execute_code():
    code = "print('This code must not execute')"

    finding = {
        "type": "Command Injection",
        "severity": "High"
    }

    result = generate_fuzz_plan("python", code, finding)

    assert "test_cases" in result
    assert result["execution"]["performed"] is False


def test_command_injection_cases():
    finding = {
        "type": "Command Injection",
        "severity": "High"
    }

    result = generate_fuzz_plan(
        "python",
        "os.system(user_input)",
        finding
    )

    cases = str(result["test_cases"]).lower()

    assert "whoami" in cases or "id" in cases
