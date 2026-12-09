
"""Local Hypothesis runner for trusted Python callables.

Only developer-approved functions should be passed to this runner.
It does not execute source-code strings from the VS Code editor.
"""

from typing import Any, Callable

from hypothesis import given, settings, strategies as st


def run_string_fuzz(
    target: Callable[[str], Any],
    max_examples: int = 100,
    max_size: int = 4096,
) -> dict[str, Any]:
    """Test a trusted function with automatically generated strings."""

    if not callable(target):
        raise ValueError("Target must be a callable Python function.")

    if not isinstance(max_examples, int) or isinstance(max_examples, bool):
        raise ValueError("max_examples must be an integer.")

    if not 1 <= max_examples <= 1000:
        raise ValueError("max_examples must be between 1 and 1000.")

    if not isinstance(max_size, int) or isinstance(max_size, bool):
        raise ValueError("max_size must be an integer.")

    if not 0 <= max_size <= 100000:
        raise ValueError("max_size must be between 0 and 100000.")

    failure_details = {}

    @given(st.text(max_size=max_size))
    @settings(max_examples=max_examples, deadline=None)
    def fuzz_test(value: str) -> None:
        try:
            target(value)
        except Exception as exc:
            failure_details.clear()
            failure_details.update({
                "input": repr(value),
                "type": type(exc).__name__,
                "message": str(exc)[:1000],
            })
            raise

    try:
        fuzz_test()

        return {
            "status": "passed",
            "max_examples": max_examples,
            "max_input_size": max_size,
            "failure": None,
            "execution": "Local in-process testing",
        }

    except Exception as exc:
        # Prefer the input captured from the final failing example.
        if not failure_details:
            failure_details = {
                "input": "Unavailable",
                "type": type(exc).__name__,
                "message": str(exc)[:1000],
            }

        return {
            "status": "failed",
            "max_examples": max_examples,
            "max_input_size": max_size,
            "failure": failure_details,
            "execution": "Local in-process testing",
        }
