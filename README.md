# secure-coding-assistant
SECURE CODING ASSISTANT — INSTALLATION & STARTUP (WINDOWS)
===========================================================

WHAT YOU RECEIVED
-----------------
1. secure-coding-assistant-0.1.0.vsix
   Installs the VS Code extension (editor interface).

2. Your original project ZIP
   Contains the Python backend, analyzers, AI module, Docker fuzzing files,
   and Python requirements.

IMPORTANT
---------
The VSIX installs only the VS Code extension. It does NOT include the Python
backend or the Ollama model.

Keep the extracted project folder on your computer. The backend runs from
that folder, and it must be started before using the extension.

A. ONE-TIME SETUP
-----------------
1. Install these programs:

   - Visual Studio Code
   - Python 3.12 (enable "Add Python to PATH" during installation)
   - Ollama: https://ollama.com/download
   - Docker Desktop (only required for Docker fuzzing)
   - Node.js LTS (only required if you want to rebuild/develop the extension)

2. Extract your original project ZIP.

   Open the extracted project folder that contains folders/files such as:

      backend
      ai
      analyzer
      docker
      requirements.txt
      vscode-extension

   This folder is the PROJECT ROOT. Do not run the backend commands from
   inside the vscode-extension folder.

3. Open PowerShell in the project root folder and create the Python
   virtual environment:

      python -m venv .venv
      .\.venv\Scripts\python.exe -m pip install --upgrade pip
      .\.venv\Scripts\python.exe -m pip install -r requirements.txt

   Wait for the installation to finish.

4. Download the local AI model used by this project:

      ollama pull qwen2.5-coder:3b

   Start Ollama. The Ollama desktop application can remain running in the
   background.

   Check that the model is installed:

      ollama list

   The model only needs to be downloaded once.

5. Install the VSIX in VS Code:

   - Open VS Code.
   - Press Ctrl+Shift+P.
   - Search for: Extensions: Install from VSIX...
   - Select secure-coding-assistant-0.1.0.vsix.
   - Reload VS Code if prompted.

B. START THE SYSTEM (EVERY TIME)
--------------------------------
1. Make sure Ollama is running.

2. Open PowerShell at the project root folder (the folder containing
   backend, ai, analyzer, and requirements.txt).

   Start the FastAPI backend:

      .\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000

   Keep this PowerShell window open while using the extension.

3. Check that the backend is running.

   Open this address in your browser:

      http://127.0.0.1:8000/health

   You should receive:

      {"status":"ok"}

   The API documentation is available at:

      http://127.0.0.1:8000/docs

4. Open a supported Python (.py) or C++ (.cpp) file in VS Code.

   The extension supports Python and C++ analysis. The Docker C++ fuzzing
   runner requires a C++ LibFuzzer harness; see Section C.

5. Press Ctrl+Shift+P and run:

      Secure Coding Assistant: Analyze Current File

   Findings should appear as warnings/underlines in the editor.

   Use the other "Secure Coding Assistant" commands in the Command Palette
   for explanations, related locations, generated fuzzing inputs, and
   Docker fuzzing.

C. OPTIONAL: DOCKER FUZZING
---------------------------
Docker fuzzing is optional. It runs supported fuzz targets inside isolated
Docker containers.

PREREQUISITES
-------------
- Docker Desktop must be installed and running.
- Docker Desktop must be using the Linux container engine.
- Use PowerShell for the commands below (not Command Prompt/CMD).

STEP 1: BUILD THE DOCKER IMAGES (FIRST-TIME SETUP)
--------------------------------------------------
From the PROJECT ROOT directory, run:

      .\docker\build-fuzz-images.ps1

If PowerShell blocks script execution, run:

      powershell -ExecutionPolicy Bypass -File .\docker\build-fuzz-images.ps1

The script builds these two images:

   - sca-python-fuzzer:1.0
     Python Hypothesis fuzzing environment.

   - sca-cpp-fuzzer:1.0
     C++ LibFuzzer environment with AddressSanitizer (ASan) and
     UndefinedBehaviorSanitizer (UBSan).

Verify that the images were created:

      docker images

You should see both sca-python-fuzzer and sca-cpp-fuzzer with tag 1.0.

You normally only need to build these images once. Rebuild them if the
Dockerfiles or fuzzing environment change.

STEP 2: PREPARE A SUPPORTED FUZZ TARGET
---------------------------------------
Python:
- The file must contain a suitable top-level Python function.
- The Docker Hypothesis runner supports a synchronous function with exactly
  one positional parameter.
- Async functions and functions with additional parameters, *args, **kwargs,
  or keyword-only parameters are not supported by this runner.
- If the file contains multiple functions, select the intended function
  where the extension offers function selection, or make sure the finding
  identifies an unambiguous function.
- Module-level statements execute when the target module is imported inside
  the container. Avoid module-level code that prompts for input, performs
  network requests, or has unwanted side effects.

Example supported Python target:

      def process_input(value):
          return value.strip()

C++:
- The source must contain a LibFuzzer entry point with this signature:

      int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)

- The harness should pass generated input data to the function being tested.
- The runner compiles the source using C++17 and enables LibFuzzer,
  AddressSanitizer, and UndefinedBehaviorSanitizer.
- The runner cannot safely infer arbitrary C++ function signatures or
  side effects, so a LibFuzzer harness is required.

STEP 3: RUN DOCKER FUZZING
--------------------------
1. Open the supported Python (.py) or C++ (.cpp) source file in VS Code.
2. Press Ctrl+Shift+P.
3. Search for and select:

      Secure Coding Assistant: Run Docker Fuzzing on Current File

4. If prompted to choose a Python function, select the function you want
   to test.

STEP 4: VIEW FUZZING RESULTS
----------------------------
The backend executes the supported fuzz target inside a Docker container
and returns the results to the VS Code results panel.

The results may include:

- Fuzzing status/classification.
- File name and programming language.
- Execution duration.
- Exit code.
- Selected target and parameter, where applicable.
- Failure or sanitizer information, when detected.
- Executed test inputs, if reported by the results interface.

IMPORTANT LIMITATIONS
---------------------
- Only supported fuzz targets are executed by the backend's Docker runner.
- A Python "passed" result means no unhandled exception was found for the
  generated inputs. It does not prove that the code is secure.
- A C++ fuzzing failure may indicate a crash, sanitizer finding, compilation
  error, or harness problem. Review the output to determine the cause.
- Docker fuzzing is additional runtime testing. It does not replace static
  analysis or a full security review.

D. COMMON PROBLEMS
------------------
1. "Backend unavailable" / connection refused

   - Check that the Uvicorn terminal is still running.
   - Open http://127.0.0.1:8000/health and confirm it returns
     {"status":"ok"}.
   - Confirm the extension's API URL points to the same backend address.

2. "Cannot connect to Ollama"

   - Start the Ollama desktop application.
   - Run:

         ollama list

   - If the model is missing, run:

         ollama pull qwen2.5-coder:3b

3. No static-analysis findings

   - Open a supported Python or C++ file containing code.
   - Run "Secure Coding Assistant: Analyze Current File" manually.
   - A clean scan means no findings were reported by the enabled rules;
     it is not proof that the code is secure.

4. Extension commands are not found

   - Open the Extensions view and confirm that Secure Coding Assistant
     is installed and enabled.
   - Reload VS Code.
   - Open a supported Python or C++ file.

5. Docker cannot connect / Docker API pipe error

   - Start Docker Desktop and wait until the Docker engine is running.
   - Confirm that Docker is using Linux containers.
   - In a terminal, run:

         docker version

   - The command should show both Client and Server information.
   - If the Server information is missing, Docker Desktop's engine is
     not ready or is not accessible.

6. Docker fuzzing says no suitable Python function was found

   - Make sure the file contains a top-level synchronous function.
   - The function must have exactly one positional parameter.
   - If there are multiple functions, select the intended function if
     prompted or ensure the finding points to the intended function.
   - Module-level statements alone cannot be fuzzed as a callable target.

7. C++ Docker fuzzing says no LibFuzzer harness was found

   - Add a valid LLVMFuzzerTestOneInput(const uint8_t*, size_t) entry point.
   - Confirm that the source is valid C++17.

8. Docker fuzzing times out

   - Check that Docker Desktop is still running.
   - Check the FastAPI/Uvicorn terminal for the backend error.
   - Large or slow targets may exceed the configured execution time.
   - Reduce the fuzzing workload or simplify the test target before trying
     again.

9. Port 8000 is already in use

   - Stop the other process using port 8000, or run the backend on another
     port, for example:

         .\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload --host 127.0.0.1 --port 8001

   - Then update the VS Code setting so it matches the new backend address.

   In VS Code:
   - Open Settings.
   - Search for "Secure Coding Assistant: Api Url".
   - Set it to:

         http://127.0.0.1:8001

   The extension's setting name is:

         secureCodingAssistant.apiUrl

   The backend port and extension API URL must match.

E. NORMAL STARTUP SHORT VERSION
-------------------------------
For normal use after the one-time setup:

1. Start Ollama.

2. Open PowerShell in the project root folder and run:

      .\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000

3. Keep the backend terminal open.

4. Open VS Code and open a supported Python or C++ file.

5. Run:

      Secure Coding Assistant: Analyze Current File

6. To use Docker fuzzing, make sure Docker Desktop is running and the
   fuzzing images have already been built. Then run:

      Secure Coding Assistant: Run Docker Fuzzing on Current File

You only need to install the Python dependencies and download the Ollama
model once. Docker images also only need to be built once unless the
Dockerfiles or fuzzing environment change.

Do not delete the extracted project folder. The VSIX is the VS Code editor
extension, while the Python backend and Docker fuzzing files run from the
extracted project folder.

