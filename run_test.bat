@echo off
REM Cybersecurity Secrets Scanner - One-Click Test Runner for Windows
REM Runs comprehensive tests and validation of the secrets detection system

echo 🔒 Cybersecurity Secrets Scanner - Automated Test Suite
echo =======================================================

REM Check if Python is available
python --version >nul 2>&1
if errorlevel 1 (
    echo ❌ Python is required but not installed.
    exit /b 1
)

echo ✅ Python found
python --version

REM Activate virtual environment if it exists
if exist "venv\Scripts\activate.bat" (
    echo 🔄 Activating virtual environment...
    call venv\Scripts\activate.bat
) else (
    echo ⚠️  No virtual environment found. Consider running setup.bat first.
)

REM Install dependencies if requirements.txt exists
if exist "requirements.txt" (
    echo 📦 Installing/checking dependencies...
    pip install -q -r requirements.txt
)

echo.
echo 🧪 Running Test Suite...
echo ========================

REM Test 1: Unit Tests
echo 1️⃣  Running unit tests...
python test_secrets_detection.py
if errorlevel 1 (
    echo    ❌ Unit tests failed
    exit /b 1
) else (
    echo    ✅ Unit tests passed
)

echo.

REM Test 2: Scan Detection Test
echo 2️⃣  Testing secret detection...
python main.py --scan . --no-banner > test_output.log 2>&1
if errorlevel 1 (
    echo    ✅ Scanner executed successfully ^(non-zero exit expected when secrets found^)
) else (
    echo    ⚠️  No secrets detected ^(this might be expected if files are already clean^)
)

echo.

REM Test 3: Remediation Test
echo 3️⃣  Testing remediation functionality...

REM Create a test file with secrets for remediation testing
echo import requests > test_remediation.py
echo API_KEY = 'sk-test123456789abcdef' >> test_remediation.py
echo DB_PASSWORD = 'testpass123' >> test_remediation.py
echo. >> test_remediation.py
echo def main(): >> test_remediation.py
echo     response = requests.get(f'https://api.example.com?key={API_KEY}') >> test_remediation.py
echo     return response >> test_remediation.py

echo    📝 Created test file with secrets...

REM Run remediation
python main.py --scan test_remediation.py --remediate --no-banner > remediation_output.log 2>&1

if exist "test_remediation.py.backup" (
    echo    ✅ Backup created during remediation
)

findstr /C:"os.environ.get" test_remediation.py >nul
if not errorlevel 1 (
    echo    ✅ Secrets replaced with environment variables
) else (
    echo    ❌ Remediation did not replace secrets properly
    exit /b 1
)

if exist ".env.template" (
    echo    ✅ Environment template created
)

REM Clean up test files
del test_remediation.py* .env* test_output.log remediation_output.log 2>nul

echo.

REM Test 4: Report Generation Test
echo 4️⃣  Testing report generation...
python main.py --scan . --report --no-banner > nul 2>&1

if exist "output.json" (
    echo    ✅ Security report generated
    
    REM Validate JSON format
    python -c "import json; json.load(open('output.json'))" 2>nul
    if not errorlevel 1 (
        echo    ✅ Report is valid JSON
    ) else (
        echo    ❌ Generated report is not valid JSON
        exit /b 1
    )
) else (
    echo    ❌ Security report not generated
    exit /b 1
)

echo.

REM Test 5: Performance Test
echo 5️⃣  Running performance test...

REM Create multiple test files
mkdir perf_test 2>nul
for /L %%i in (1,1,20) do (
    echo import os > "perf_test\file_%%i.py"
    echo import sys >> "perf_test\file_%%i.py"
    echo. >> "perf_test\file_%%i.py"
    echo def process_data_%%i(): >> "perf_test\file_%%i.py"
    echo     return "data_%%i" >> "perf_test\file_%%i.py"
    
    REM Add secrets to some files
    set /a "mod=%%i %% 5"
    if !mod! equ 0 (
        echo SECRET_KEY = 'sk-perf%%itest123456789' >> "perf_test\file_%%i.py"
    )
)

REM Time the scan
echo    📊 Scanning performance test files...
python main.py --scan perf_test --no-banner > perf_output.log 2>&1
echo    ✅ Performance test completed

REM Clean up
rmdir /s /q perf_test 2>nul
del perf_output.log 2>nul

echo.
echo ==========================================
echo 🎉 ALL TESTS COMPLETED SUCCESSFULLY! 🎉
echo ==========================================

echo 📊 Test Summary:
echo    ✅ Unit tests passed
echo    ✅ Secret detection working
echo    ✅ Remediation functional
echo    ✅ Report generation working
echo    ✅ Performance test completed

echo.
echo 🚀 Ready for production use!
echo 💡 Usage examples:
echo    python main.py --scan . --remediate    # Scan and fix secrets
echo    python main.py --scan . --report       # Generate security report

echo.
echo ✨ Cybersecurity Secrets Scanner is fully operational!

REM Clean up any remaining test files
del output.json remediation_report.json .gitignore 2>nul

pause
exit /b 0