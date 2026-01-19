@echo off
echo 🚀 Starting Password Strength Analyzer
echo ======================================

REM Check if Python is installed
python --version >nul 2>&1
if errorlevel 1 (
    echo ❌ Python is not installed. Please install Python 3.8 or higher.
    pause
    exit /b 1
)

REM Check if virtual environment exists
if not exist "venv\Scripts\activate.bat" (
    echo 📦 Creating virtual environment...
    python -m venv venv
)

REM Activate virtual environment
echo 🔧 Activating virtual environment...
call venv\Scripts\activate.bat

REM Install requirements
echo 📦 Installing dependencies...
pip install -r requirements.txt >nul 2>&1

REM Create necessary directories
if not exist "templates" mkdir templates
if not exist "static" mkdir static

REM Start the server
echo 🚀 Starting server on http://localhost:5000
echo 📋 Press Ctrl+C to stop
echo.
echo 📚 API Endpoints:
echo    POST /api/analyze    - Analyze password
echo    GET  /api/generate   - Generate password
echo    GET  /api/suggestions - Get suggestions
echo.

python server.py