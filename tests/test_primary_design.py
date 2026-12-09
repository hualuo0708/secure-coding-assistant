from backend.analyzer.engine import analyze
from backend.analyzer.relationships import python_related_locations, cpp_related_locations


def test_python_builtin_findings_have_line_and_id():
    findings = analyze("Python", 'password = "demo"\nvalue = eval(input("value: "))')
    assert findings
    assert all(f["id"] and f["line"] >= 1 for f in findings)


def test_cpp_rule_finds_unsafe_function():
    findings = analyze("C++", '#include <cstring>\nint main(){ char x[4]; strcpy(x, "long"); }')
    assert any("strcpy" in f["type"] for f in findings)


def test_ast_relationships_include_input_and_sensitive_operation():
    related = python_related_locations('x = input("x")\nexec(x)')
    assert any(x["role"] == "Potential input source" for x in related)
    assert any(x["role"] == "Sensitive operation" for x in related)


def test_python_relationships_track_assignments_between_input_and_sink():
    code = "user_value = input('value: ')\ncopy_value = user_value\nexec(copy_value)\n"
    related = python_related_locations(code, finding_line=3, finding_type="Dangerous eval()")
    assert any(item["line"] == 1 and item["role"] == "Potential input source" for item in related)
    assert any(item["line"] == 2 and item["role"] == "Data-flow assignment" for item in related)
    assert any(item["line"] == 3 and item["role"] == "Sensitive operation" for item in related)


def test_cpp_relationships_include_input_assignment_and_sink():
    code = "#include <iostream>\nint main() {\n std::string input;\n std::cin >> input;\n char out[20];\n strcpy(out, input.c_str());\n}\n"
    related = cpp_related_locations(code, finding_line=6, finding_type="Unsafe strcpy()")
    assert any(item["role"] == "Potential input source" for item in related)
    assert any(item["role"] == "Sensitive operation" for item in related)


def test_python_related_locations_tracks_multi_step_assignments():
    from backend.analyzer.relationships import python_related_locations

    code = '''user_input = input("Enter value: ")
copied_value = user_input
result = copied_value
eval(result)
'''

    locations = python_related_locations(
        code,
        finding_line=4,
        finding_type="Code Injection",
    )

    input_lines = {
        item["line"]
        for item in locations
        if item["role"] == "Potential input source"
    }
    flow_lines = {
        item["line"]
        for item in locations
        if item["role"] == "Data-flow assignment"
    }
    sink_lines = {
        item["line"]
        for item in locations
        if item["role"] == "Sensitive operation"
    }

    assert 1 in input_lines
    assert {2, 3}.issubset(flow_lines)
    assert 4 in sink_lines
