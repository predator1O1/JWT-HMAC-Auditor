@echo off
setlocal

where python >nul 2>&1
if not errorlevel 1 (
    python "%~dp0jwt_crack.py" %*
    exit /b %errorlevel%
)

where py >nul 2>&1
if not errorlevel 1 (
    py "%~dp0jwt_crack.py" %*
    exit /b %errorlevel%
)

echo [!] Python 3.10 or newer was not found.
echo [!] Install Python and enable the PATH option, or install the Python Launcher.
exit /b 1
