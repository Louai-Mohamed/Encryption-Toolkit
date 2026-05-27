@echo off
setlocal
cd /d "%~dp0"

if not exist crypto_engine.exe (
    echo crypto_engine.exe was not found.
    echo Running build_cpp.bat first...
    call build_cpp.bat
)

if exist crypto_engine.exe (
    echo.
    crypto_engine.exe
) else (
    echo.
    echo C++ program could not be started because it was not built.
)

echo.
pause
