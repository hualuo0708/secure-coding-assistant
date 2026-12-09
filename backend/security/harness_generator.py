
"""Generate Hypothesis test harnesses for reviewed Python functions.

This module generates test code only. It does not execute user source.
"""

import ast
import keyword
import re

from backend.security.function_locator import find_python_functions


def generate_python_harness(
    code: str,
    function_name: str,
    module_name: str = "your_module",
    max_examples: int = 100,
    max_size: int = 4096,
) -> dict:
    if not isinstance(function_name, str) or not function_name.isidentifier():
        raise ValueError("Invalid function name.")

    if not isinstance(module_name, str) or not re.fullmatch(
        r"[A-Za-z_][A-Za-z0-9_]*", module_name
    ):
        raise ValueError("Module name must be a valid Python identifier.")

    if keyword.iskeyword(module_name):
        raise ValueError("Module name cannot be a Python keyword.")

    if not isinstance(max_examples, int) or isinstance(max_examples, bool):
        raise ValueError("max_examples must be an integer.")

    if not 1 <= max_examples <= 1000:
        raise ValueError("max_examples must be between 1 and 1000.")

    if not isinstance(max_size, int) or isinstance(max_size, bool):
        raise ValueError("max_size must be an integer.")

    if not 0 <= max_size <= 100000:
        raise ValueError("max_size must be between 0 and 100000.")

    functions = find_python_functions(code)

    matches = [
        item for item in functions
        if item["name"] == function_name
        and item["qualified_name"] == function_name
    ]

    if not matches:
        raise ValueError(
            "A top-level Python function with that name was not found."
        )

    if len(matches) > 1:
        raise ValueError("The function name is ambiguous.")

    function = matches[0]

    if function["type"] != "function":
        raise ValueError("Async functions are not supported by this harness yet.")

    if function["parameter_count"] != 1:
        raise ValueError(
            "The first harness version supports functions with exactly one parameter."
        )

    parameter_name = function["parameters"][0]

    if parameter_name.startswith("*"):
        raise ValueError("Variadic parameters are not supported yet.")

    # Confirm the selected function is a normal top-level function.
    tree = ast.parse(code)
    top_level = [
        node for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name == function_name
    ]

    if len(top_level) != 1 or isinstance(top_level[0], ast.AsyncFunctionDef):
        raise ValueError("Expected one synchronous top-level function.")

    harness = f'''"""Generated fuzz harness for {function_name}.

Review this file before running it.
The target module must be available in the isolated test environment.
"""

from hypothesis import given, settings, strategies as st
from {module_name} import {function_name}


@given(value=st.text(max_size={max_size}))
@settings(max_examples={max_examples}, deadline=None)
def test_{function_name}_with_generated_strings(value):
    {function_name}(value)
'''

    return {
        "function": function_name,
        "parameter": parameter_name,
        "harness": harness,
        "configuration": {
            "strategy": "Hypothesis text strategy",
            "max_examples": max_examples,
            "max_input_size": max_size,
        },
        "execution_performed": False,
        "limitations": [
            "This harness currently supports synchronous top-level functions with exactly one parameter.",
            "The generated test checks for unhandled exceptions; it does not prove the function is secure.",
            "The target module must be reviewed and executed only in an isolated environment.",
        ],
    }
