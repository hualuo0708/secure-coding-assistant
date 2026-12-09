$ErrorActionPreference = 'Stop'

Write-Host 'Building Python Hypothesis fuzzing image...'
docker build -t sca-python-fuzzer:1.0 -f docker/fuzz-python/Dockerfile .
if ($LASTEXITCODE -ne 0) { throw 'Python fuzz image build failed.' }

Write-Host 'Building C++ LibFuzzer + ASan + UBSan image...'
docker build -t sca-cpp-fuzzer:1.0 -f docker/fuzz-cpp/Dockerfile .
if ($LASTEXITCODE -ne 0) { throw 'C++ fuzz image build failed.' }

Write-Host 'Both fuzzing images were built successfully.'
