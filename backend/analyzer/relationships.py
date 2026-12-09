"""Best-effort multi-location security relationships for Python and C++.

These rules are intentionally conservative heuristics, not a full taint engine.
They return source, propagation, function-boundary and sensitive-operation lines
that can help a developer investigate a finding.
"""
from __future__ import annotations

import ast
import re
from collections import defaultdict

PYTHON_INPUT_CALLS = {"input", "request", "get_json", "get_data", "get", "post", "loads_from_request"}
PYTHON_SINK_CALLS = {
    "execute", "executemany", "system", "popen", "eval", "exec", "pickle_loads",
    "loads", "deserialize", "query", "raw", "shell", "check_output", "run",
}
CPP_INPUT_PATTERNS = re.compile(r"\b(?:cin\s*>>|scanf\s*\(|gets\s*\(|fgets\s*\(|argv\s*\[|getenv\s*\()")
CPP_SINK_PATTERNS = re.compile(r"\b(?:strcpy|strcat|sprintf|vsprintf|gets|system|popen|memcpy|execve|execl|query|execute)\s*\(")


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id.lower()
    if isinstance(node.func, ast.Attribute):
        return node.func.attr.lower()
    return ""


def _names(node: ast.AST) -> set[str]:
    return {item.id for item in ast.walk(node) if isinstance(item, ast.Name)}



def python_related_locations(code: str, finding_line: int | None = None, finding_type: str = "") -> list[dict]:
    """Trace only the data flow connected to the selected finding."""
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError):
        return []

    lines = code.splitlines()
    source_calls = {"input", "request", "get_json", "get_data", "get", "post"}
    sink_calls = {
        "execute", "executemany", "system", "popen", "eval", "exec",
        "pickle_loads", "loads", "deserialize", "query", "raw",
        "shell", "check_output", "run"
    }

    def call_name(node):
        if isinstance(node.func, ast.Name):
            return node.func.id.lower()
        if isinstance(node.func, ast.Attribute):
            return node.func.attr.lower()
        return ""

    def names(node):
        return {
            item.id for item in ast.walk(node)
            if isinstance(item, ast.Name)
        }

    # Identify the function containing the selected finding.
    function_ranges = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function_ranges.append((
                node.lineno,
                node.end_lineno or node.lineno,
                node.name
            ))

    def scope_for(line):
        matches = [
            item for item in function_ranges
            if item[0] <= line <= item[1]
        ]
        if not matches:
            return "<module>"
        return min(matches, key=lambda item: item[1] - item[0])[2]

    selected_scope = scope_for(finding_line) if finding_line else None

    assignments = []
    calls = []

    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            target_names = set().union(*(names(t) for t in targets))
            value_names = names(node.value)

            if target_names:
                has_input = any(
                    isinstance(child, ast.Call)
                    and call_name(child) in source_calls
                    for child in ast.walk(node.value)
                )

                assignments.append({
                    "line": node.lineno,
                    "targets": target_names,
                    "values": value_names,
                    "source": has_input,
                    "scope": scope_for(node.lineno)
                })

        elif isinstance(node, ast.Call):
            name = call_name(node)
            if name in source_calls or name in sink_calls or name.startswith("pickle"):
                calls.append({
                    "line": node.lineno,
                    "name": name,
                    "variables": names(node),
                    "scope": scope_for(node.lineno),
                    "source": name in source_calls or name.startswith("pickle")
                })

    if not finding_line:
        return []

    # Start from the selected finding's own statement.
    selected_assignments = [
        item for item in assignments
        if item["line"] == finding_line
        and item["scope"] == selected_scope
    ]

    selected_calls = [
        item for item in calls
        if item["line"] == finding_line
        and item["scope"] == selected_scope
    ]

    relevant_variables = set()
    result_roles = {}

    def add_location(line, role):
        result_roles.setdefault(line, set()).add(role)

    for item in selected_assignments:
        relevant_variables.update(item["targets"])
        relevant_variables.update(item["values"])
        add_location(item["line"], "Vulnerability data flow")

        if item["source"]:
            add_location(item["line"], "Potential input source")

    for item in selected_calls:
        relevant_variables.update(item["variables"])
        add_location(
            item["line"],
            "Sensitive operation" if not item["source"]
            else "Potential input source"
        )

    # Trace backwards through assignments in the same function only.
    changed = True
    while changed:
        changed = False

        for item in assignments:
            if item["scope"] != selected_scope:
                continue

            if item["targets"] & relevant_variables:
                add_location(item["line"], "Data-flow assignment")

                if item["source"]:
                    add_location(item["line"], "Potential input source")

                new_variables = item["values"] - relevant_variables
                if new_variables:
                    relevant_variables.update(new_variables)
                    changed = True

    # Include only sensitive operations that use variables in this data flow.
    for item in calls:
        if (
            item["scope"] == selected_scope
            and item["name"] in sink_calls
            and item["variables"] & relevant_variables
        ):
            add_location(item["line"], "Sensitive operation")

    # Return one entry per line, avoiding duplicate menu entries.
    result = []
    for line in sorted(result_roles):
        if line == finding_line:
            continue

        roles = sorted(result_roles[line])
        result.append({
            "line": line,
            "role": " / ".join(roles),
            "code": lines[line - 1].strip(),
            "analysis": "python-ast-finding-specific"
        })

    return result[:12]



def cpp_related_locations(code: str, finding_line: int | None = None, finding_type: str = "") -> list[dict]:
    """Trace simple C++ input-to-sensitive-operation relationships.

    This is a conservative line-level heuristic, not full C++ taint analysis.
    It returns only source/assignment lines that can reach the selected sink.
    """
    lines = code.splitlines()

    # Recognise common input sources and capture the variable receiving input.
    source_patterns = [
        re.compile(r"\bcin\s*>>\s*([A-Za-z_]\w*)"),
        re.compile(r"\b(?:gets|fgets)\s*\(\s*([A-Za-z_]\w*)"),
        re.compile(r"\bscanf\s*\([^;]*?&\s*([A-Za-z_]\w*)"),
        re.compile(r"\b([A-Za-z_]\w*)\s*=\s*(?:argv\s*\[|getenv\s*\()"),
        re.compile(r"\bgetline\s*\(\s*cin\s*,\s*([A-Za-z_]\w*)"),
    ]

    # Assignment supports both declarations and later assignments, e.g.
    # std::string copied = user_input; and copied = user_input;
    assignment_pattern = re.compile(
        r"(?:\b(?:const\s+)?(?:auto|char|short|int|long|float|double|string|std::string|\w+::\w+)\s+)?"
        r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*=\s*(.*?);"
    )
    sink_pattern = re.compile(
        r"\b(strcpy|strcat|sprintf|vsprintf|gets|system|popen|memcpy|execve|execl|query|execute)\s*\(([^;]*)\)"
    )
    identifier_pattern = re.compile(r"\b[A-Za-z_]\w*\b")

    sources: list[tuple[int, str]] = []
    assignments: list[tuple[int, set[str], set[str]]] = []
    sinks: list[tuple[int, str, set[str]]] = []

    for number, text in enumerate(lines, 1):
        for pattern in source_patterns:
            match = pattern.search(text)
            if match:
                sources.append((number, match.group(1)))
                break

        assignment = assignment_pattern.search(text)
        if assignment:
            target = assignment.group(1)
            rhs = set(identifier_pattern.findall(assignment.group(2)))
            assignments.append((number, {target}, rhs))

        for match in sink_pattern.finditer(text):
            sink_name = match.group(1)
            arguments = set(identifier_pattern.findall(match.group(2)))
            sinks.append((number, sink_name, arguments))

        # Select the sensitive operation matching the finding.
        # Prefer an exact line match.
        selected_sinks = [
            sink for sink in sinks
            if finding_line is None or sink[0] == finding_line
        ]

        # If the exact line does not match, use the finding type
        # to identify the correct sensitive operation.
        if not selected_sinks and finding_type:
            finding_name = finding_type.lower()

            selected_sinks = [
                sink for sink in sinks
                if sink[1].lower() in finding_name
                or finding_name in sink[1].lower()
            ]

        # If no matching operation is found, do not associate
        # unrelated vulnerabilities with each other.
        if not selected_sinks:
            return []

    result_roles: dict[int, set[str]] = defaultdict(set)

    for sink_line, sink_name, sink_variables in selected_sinks:
        tainted = {variable for _, variable in sources}
        changed = True
        while changed:
            changed = False
            for _, targets, values in assignments:
                if values & tainted:
                    new_targets = targets - tainted
                    if new_targets:
                        tainted.update(new_targets)
                        changed = True

        # A sink is related only if one of its arguments depends on an input.
        needed = sink_variables & tainted
        if not needed:
            continue

        # Walk backwards through assignments to find only the variables and
        # lines that contribute to this selected sensitive operation.
        relevant_variables = set(needed)
        relevant_assignment_lines: set[int] = set()
        changed = True
        while changed:
            changed = False
            for line_number, targets, values in assignments:
                if targets & relevant_variables:
                    relevant_assignment_lines.add(line_number)
                    new_values = values - relevant_variables
                    if new_values:
                        relevant_variables.update(new_values)
                        changed = True

        for line_number, variable in sources:
            if variable in relevant_variables:
                result_roles[line_number].add("Potential input source")

        for line_number in relevant_assignment_lines:
            result_roles[line_number].add("Data-flow assignment")

        # Keep other relevant sink locations if multiple sinks use the same
        # source; the engine removes the selected finding line afterwards.
        for other_line, other_name, other_variables in sinks:
            if other_line != sink_line and other_variables & relevant_variables:
                result_roles[other_line].add("Related sensitive operation")

    return [
        {
            "line": line_number,
            "role": role,
            "code": lines[line_number - 1].strip() if 1 <= line_number <= len(lines) else "",
            "analysis": "cpp-line-taint-heuristic",
        }
        for line_number in sorted(result_roles)
        for role in sorted(result_roles[line_number])
    ][:40]
