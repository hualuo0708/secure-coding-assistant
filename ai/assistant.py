def get_ai_suggestion(code, vulnerabilities):

    suggestions = []

    for issue in vulnerabilities:

        if issue["type"] == "Unsafe strcpy()":
            suggestions.append(
                "Use safer alternatives such as std::string "
                "or carefully bounded copying."
            )

        elif issue["type"] == "Unsafe gets()":
            suggestions.append(
                "Avoid gets(). Use std::getline() or another "
                "input method with proper bounds."
            )

        elif issue["type"] == "Command Execution":
            suggestions.append(
                "Avoid system() with untrusted input. "
                "Validate input or use safer APIs."
            )

        elif issue["type"] == "Unsafe sprintf()":
            suggestions.append(
                "Use snprintf() or safer C++ string handling."
            )

        elif issue["type"] == "Dangerous eval()":
            suggestions.append(
                "Avoid eval() when processing untrusted input."
            )

        elif issue["type"] == "Hardcoded Password":
            suggestions.append(
                "Store credentials in environment variables "
                "or a secure secret manager."
            )

        elif issue["type"] == "Possible SQL Injection":
            suggestions.append(
                "Use prepared statements or parameterized queries."
            )

        elif issue["type"] == "Unsafe Deserialization":
            suggestions.append(
                "Avoid deserializing untrusted data using pickle."
            )

    if not suggestions:
        return "No suggestions available."

    return "\n".join(
        "- " + suggestion for suggestion in suggestions
    )