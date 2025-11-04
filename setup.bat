@echo off
REM Cybersecurity Secrets Scanner Setup Script for Windows
REM This script sets up the environment for the secrets scanner

echo 🔒 Setting up Cybersecurity Secrets Scanner Environment
echo ==================================================

REM Check if Python is installed
python --version >nul 2>&1
if errorlevel 1 (
    echo ❌ Python is required but not installed. Please install Python 3.8+ and try again.
    exit /b 1
)

echo ✅ Found Python
python --version

REM Create virtual environment if it doesn't exist
if not exist "venv" (
    echo 📦 Creating virtual environment...
    python -m venv venv
)

REM Activate virtual environment
echo 🔄 Activating virtual environment...
call venv\Scripts\activate.bat

REM Upgrade pip
echo ⬆️  Upgrading pip...
python -m pip install --upgrade pip

REM Install requirements
echo 📥 Installing dependencies...
pip install -r requirements.txt

echo.
echo ✅ Setup completed successfully!
echo.
echo 🚀 To get started:
echo    1. Activate the virtual environment: venv\Scripts\activate.bat
echo    2. Run the scanner: python main.py --scan .
echo    3. Or run tests: run_test.bat
echo.
echo 📋 Available commands:
echo    python main.py --scan ^<directory^>     # Scan for secrets
echo    python main.py --remediate           # Fix detected secrets
echo    python main.py --report              # Generate security report
echo.

pause