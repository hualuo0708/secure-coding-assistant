import pytest

from backend.security.docker_fuzz_runner import _select_python_target


def test_select_function_containing_finding_line():
    source = "def safe(value):\n    return value\n\ndef vulnerable(user_input):\n    return user_input\n"
    name, parameter = _select_python_target(source, 5, None)
    assert name == "vulnerable"
    assert parameter == "user_input"


def test_module_level_finding_can_select_single_unambiguous_function():
    source = "query = input()\ndef run(value):\n    return value\n"
    assert _select_python_target(source, 1, None) == ("run", "value")


def test_module_level_finding_with_multiple_functions_requires_selection():
    source = "query = input()\ndef one(value):\n    return value\ndef two(value):\n    return value\n"
    with pytest.raises(ValueError, match="module-level"):
        _select_python_target(source, 1, None)


def test_rejects_function_with_unsupported_signature():
    source = "def run(value, other):\n    return value\n"
    with pytest.raises(ValueError, match="exactly one positional"):
        _select_python_target(source, 1, None)


def test_rejects_source_without_functions():
    with pytest.raises(ValueError, match="module-level"):
        _select_python_target("query = input()\n", 1, None)


def test_decorator_line_is_inside_function_range():
    source = "@staticmethod\ndef run(value):\n    return value\n"
    assert _select_python_target(source, 1, None) == ("run", "value")
