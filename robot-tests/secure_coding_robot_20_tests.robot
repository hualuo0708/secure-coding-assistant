*** Settings ***
Documentation     20 sample tests for the Secure Coding Assistant API.
...               Tests static detection and then checks the AI explanation response.
Library           RequestsLibrary
Library           Collections
Suite Setup       Create Session    api    ${BASE_URL}
Suite Teardown    Delete All Sessions

*** Variables ***
${BASE_URL}       http://127.0.0.1:8000
${AI_TIMEOUT}     120

*** Test Cases ***
PY01 Detect eval Of User Input And Explain
    Analyze And Explain    Python    result = eval(input())    Dangerous eval()

PY02 Detect Hardcoded Password And Explain
    Analyze And Explain    Python    password = "admin123"    Hardcoded Password

PY03 Detect Possible SQL Injection SELECT And Explain
    Analyze And Explain    Python    query = "SELECT * FROM users WHERE name = '" + username    Possible SQL Injection

PY04 Detect Possible SQL Injection INSERT And Explain
    Analyze And Explain    Python    query = "INSERT INTO users VALUES ('" + username    Possible SQL Injection

PY05 Detect Possible SQL Injection UPDATE And Explain
    Analyze And Explain    Python    query = "UPDATE users SET name = '" + username    Possible SQL Injection

PY06 Detect Possible SQL Injection DELETE And Explain
    Analyze And Explain    Python    query = "DELETE FROM users WHERE name = '" + username    Possible SQL Injection

PY07 Detect Unsafe Pickle Deserialization And Explain
    Analyze And Explain    Python    value = pickle.loads(data)    Unsafe Deserialization

PY08 Detect Eval In Assignment And Explain
    Analyze And Explain    Python    expression = eval(user_expression)    Dangerous eval()

PY09 Detect Password Variable Named Passwd And Explain
    Analyze And Explain    Python    passwd = "letmein"    Hardcoded Password

PY10 Detect Password Variable Named Pwd And Explain
    Analyze And Explain    Python    pwd = "secret123"    Hardcoded Password

CPP01 Detect Unsafe strcpy And Explain
    Analyze And Explain    C++    strcpy(destination, source);    Unsafe strcpy()

CPP02 Detect Unsafe gets And Explain
    Analyze And Explain    C++    gets(buffer);    Unsafe gets()

CPP03 Detect Command Execution And Explain
    Analyze And Explain    C++    system(user_command);    Command Execution

CPP04 Detect Unsafe sprintf And Explain
    Analyze And Explain    C++    sprintf(buffer, "%s", input);    Unsafe sprintf()

CPP05 Detect C++ Hardcoded Password And Explain
    Analyze And Explain    C++    password = "admin123";    Hardcoded Password

CPP06 Detect strcpy In Function Call And Explain
    Analyze And Explain    C++    void copy(char* d, const char* s) { strcpy(d, s); }    Unsafe strcpy()

CPP07 Detect gets In Function Call And Explain
    Analyze And Explain    C++    void readInput() { gets(buffer); }    Unsafe gets()

CPP08 Detect system Call And Explain
    Analyze And Explain    C++    int status = system(command);    Command Execution

CPP09 Detect sprintf In Function And Explain
    Analyze And Explain    C++    void format(char* out, const char* in) { sprintf(out, "%s", in); }    Unsafe sprintf()

CPP10 Detect Hardcoded Passwd In C++ And Explain
    Analyze And Explain    C++    passwd = "root123";    Hardcoded Password

*** Keywords ***
Analyze And Explain
    [Arguments]    ${language}    ${code}    ${expected_type}

    # First, test the static analysis endpoint without calling AI analysis.
    ${analyze_payload}=    Create Dictionary
    ...    language=${language}
    ...    code=${code}
    ...    include_ai=${False}
    ${analyze_response}=    POST On Session
    ...    api
    ...    /api/analyze
    ...    json=${analyze_payload}
    ...    expected_status=200
    ${analysis}=    Evaluate    $analyze_response.json()
    Should Be Equal    ${analysis}[language]    ${language}
    Should Be True    len($analysis["findings"]) > 0
    ${matched}=    Find Expected Finding    ${analysis}[findings]    ${expected_type}
    Should Not Be Empty    ${matched}
    Should Be Equal As Integers    ${matched}[line]    1

    # Next, ask the AI to explain the exact finding returned by the analyzer.
    ${explain_payload}=    Create Dictionary
    ...    language=${language}
    ...    code=${code}
    ...    finding=${matched}
    ${explain_response}=    POST On Session
    ...    api
    ...    /api/explain
    ...    json=${explain_payload}
    ...    expected_status=200
    ${explained_result}=    Evaluate    $explain_response.json()
    Should Be True    len($explained_result["findings"]) == 1
    ${explained}=    Set Variable    ${explained_result}[findings][0]
    Should Be Equal As Integers    ${explained}[line]    1
    Should Not Be Empty    ${explained}[description]
    Should Not Be Empty    ${explained}[impact]
    Should Not Be Empty    ${explained}[suggestion]
    Should Not Be Empty    ${explained}[secure_code]
    Log    Expected detection: ${expected_type}
    Log    Actual finding: ${matched}
    Log    AI explanation: ${explained}

Find Expected Finding
    [Arguments]    ${findings}    ${expected_type}
    FOR    ${finding}    IN    @{findings}
        ${actual_type}=    Get From Dictionary    ${finding}    type
        ${matches}=    Evaluate    $expected_type.lower() in $actual_type.lower()
        IF    ${matches}
            RETURN    ${finding}
        END
    END
    Fail    Expected finding containing '${expected_type}' was not found. Actual findings: ${findings}
