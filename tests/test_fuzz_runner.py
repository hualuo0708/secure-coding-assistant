
from backend.security.fuzz_runner import run_string_fuzz


# Test 1: A normal function should pass.
def safe_function(value):
    return value.strip().lower()


def test_safe_function():
    result = run_string_fuzz(
        safe_function,
        max_examples=50,
        max_size=100
    )

    assert result["status"] == "passed"
    assert result["failure"] is None


# Test 2: A function that crashes should be detected.
def buggy_function(value):
    if value == "":
        raise ValueError("Empty input detected")

    return value

def test_buggy_function():
    result = run_string_fuzz(
        buggy_function,
        max_examples=100,
        max_size=100
    )

    assert result["status"] == "failed"
    assert result["failure"]["type"] == "ValueError"
    assert result["failure"]["input"] == "''"
    assert result["failure"]["message"] == "Empty input detected"
    
# Test 3: Invalid target should be rejected.
def test_invalid_target():
    try:
        run_string_fuzz("not a function")
        assert False, "Expected ValueError"
    except ValueError:
        pass


# Test 4: Invalid example limit should be rejected.
def test_invalid_example_limit():
    try:
        run_string_fuzz(
            safe_function,
            max_examples=2000
        )
        assert False, "Expected ValueError"
    except ValueError:
        pass
