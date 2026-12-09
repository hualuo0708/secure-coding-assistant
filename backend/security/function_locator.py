
"""Identify Python functions associated with security findings."""

import ast
from typing import Any


def find_python_functions(code: str) -> list[dict[str, Any]]:
    """Extract function information without executing submitted code."""

    if not isinstance(code, str) or not code.strip():
        raise ValueError("Python source code cannot be empty.")

    if len(code) > 200_000:
        raise ValueError("Source code exceeds the 200,000 character limit.")

    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        raise ValueError(
            f"Cannot parse Python source: {exc.msg} at line {exc.lineno}."
        ) from exc

    functions = []

    class FunctionVisitor(ast.NodeVisitor):
        def __init__(self):
            self.class_stack = []

        def visit_ClassDef(self, node):
            self.class_stack.append(node.name)
            self.generic_visit(node)
            self.class_stack.pop()

        def visit_FunctionDef(self, node):
            self._record_function(node, "function")
            self.generic_visit(node)

        def visit_AsyncFunctionDef(self, node):
            self._record_function(node, "async_function")
            self.generic_visit(node)

        def _record_function(self, node, function_type):
            parameters = [
                arg.arg
                for arg in (
                    node.args.posonlyargs
                    + node.args.args
                    + node.args.kwonlyargs
                )
            ]

            if node.args.vararg:
                parameters.append("*" + node.args.vararg.arg)

            if node.args.kwarg:
                parameters.append("**" + node.args.kwarg.arg)

            start_line = min(
                [node.lineno] + [decorator.lineno for decorator in node.decorator_list]
            )
            functions.append({
                "name": node.name,
                "qualified_name": ".".join(
                    self.class_stack + [node.name]
                ),
                "type": function_type,
                "parameters": parameters,
                "start_line": start_line,
                "end_line": node.end_lineno,
                "parameter_count": len(parameters),
            })

    FunctionVisitor().visit(tree)

    return sorted(functions, key=lambda item: item["start_line"])


def find_function_for_finding(
    code: str,
    finding_line: int
) -> dict[str, Any]:
    """Find the smallest function containing a security finding."""

    if (
        not isinstance(finding_line, int)
        or isinstance(finding_line, bool)
        or finding_line < 1
    ):
        raise ValueError("A valid finding line is required.")

    functions = find_python_functions(code)

    matches = [
        function
        for function in functions
        if function["start_line"] <= finding_line <= function["end_line"]
    ]

    if not matches:
        raise ValueError(
            f"No Python function contains finding line {finding_line}."
        )

    # Prefer the innermost function when functions are nested.
    return min(
        matches,
        key=lambda item: item["end_line"] - item["start_line"]
    )
