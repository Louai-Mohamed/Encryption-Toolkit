@echo off
setlocal
cd /d "%~dp0"

echo Building crypto_engine.cpp...

where g++ >nul 2>nul
if %errorlevel%==0 (
    g++ crypto_engine.cpp -std=c++17 -O2 -o crypto_engine.exe
    if %errorlevel%==0 goto success
    goto fail
)

where clang++ >nul 2>nul
if %errorlevel%==0 (
    clang++ crypto_engine.cpp -std=c++17 -O2 -o crypto_engine.exe
    if %errorlevel%==0 goto success
    goto fail
)

where cl >nul 2>nul
if %errorlevel%==0 (
    cl /EHsc /std:c++17 crypto_engine.cpp /Fe:crypto_engine.exe
    if %errorlevel%==0 goto success
    goto fail
)

echo.
echo No C++ compiler was found.
echo Install one of these, then run this file again:
echo 1. MSYS2 / MinGW-w64, which provides g++
echo 2. Visual Studio Build Tools, then open "Developer Command Prompt"
echo.
pause
exit /b 1

:success
echo.
echo Build succeeded: crypto_engine.exe
pause
exit /b 0

:fail
echo.
echo Build failed. Check the compiler message above.
pause
exit /b 1
