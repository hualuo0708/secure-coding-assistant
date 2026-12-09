
*** Settings ***
Library    RequestsLibrary

*** Variables ***
${BASE_URL}    http://127.0.0.1:8000

*** Test Cases ***
Backend Health Check
    Create Session    api    ${BASE_URL}
    ${response}=    GET On Session    api    /health
    Should Be Equal As Integers    ${response.status_code}    200
    ${result}=    Evaluate    $response.json()
    Should Be Equal    ${result}[status]    ok

Detect Python Security Issue
    Create Session    api    ${BASE_URL}
    ${payload}=    Create Dictionary
    ...    language=Python
    ...    code=value = eval(input())
    ...    include_ai=${False}
    ${response}=    POST On Session
    ...    api
    ...    /api/analyze
    ...    json=${payload}
    Should Be Equal As Integers    ${response.status_code}    200
    ${result}=    Evaluate    $response.json()
    Should Be Equal    ${result}[language]    Python
    ${count}=    Get Length    ${result}[findings]
    Should Be True    ${count} > 0

Analyze C++ Code
    Create Session    api    ${BASE_URL}
    ${payload}=    Create Dictionary
    ...    language=C++
    ...    code=#include <cstring>
    ...    include_ai=${False}
    ${response}=    POST On Session
    ...    api
    ...    /api/analyze
    ...    json=${payload}
    Should Be Equal As Integers    ${response.status_code}    200
    ${result}=    Evaluate    $response.json()
    Should Be Equal    ${result}[language]    C++
    Should Contain    ${result}    findings

Reject Unsupported Language
    Create Session    api    ${BASE_URL}
    ${payload}=    Create Dictionary
    ...    language=Java
    ...    code=System.out.println("test");
    ...    include_ai=${False}
    ${response}=    POST On Session
    ...    api
    ...    /api/analyze
    ...    json=${payload}
    ...    expected_status=anything
    Should Be Equal As Integers    ${response.status_code}    422
