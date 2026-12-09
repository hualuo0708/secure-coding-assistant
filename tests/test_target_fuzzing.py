
from hypothesis import given, settings, strategies as st

from tests.sample_targets import normalize_username


# Test 1: Generated strings should not crash the function.
@given(st.text(max_size=4096))
@settings(max_examples=100)
def test_username_function_handles_generated_inputs(value):
    result = normalize_username(value)

    assert isinstance(result, str)


# Test 2: Normalized usernames should contain no
# leading or trailing whitespace.
@given(st.text(max_size=100))
@settings(max_examples=100)
def test_username_has_no_outer_whitespace(value):
    result = normalize_username(value)

    assert result == result.strip()


# Test 3: Normalized usernames should be lowercase.
@given(st.text(max_size=100))
@settings(max_examples=100)
def test_username_is_lowercase(value):
    result = normalize_username(value)

    assert result == result.lower()
