@echo off
rem Runs the automated tests and the three scripted console sessions.
cd /d "%~dp0.."
if not exist build\test_core.exe (
    echo Run tools\build.bat first.
    pause
    exit /b 1
)
if not exist tests\output mkdir tests\output

build\test_core.exe > tests\output\windows_test_core.txt
build\CyberGuard.exe --echo < tests\script_original.txt > tests\output\windows_run_original.txt
build\CyberGuard.exe --echo < tests\script_large.txt > tests\output\windows_run_large.txt
build\CyberGuard.exe --echo < tests\script_disconnected.txt > tests\output\windows_run_disconnected.txt

type tests\output\windows_test_core.txt
echo.
echo Scripted console runs saved in tests\output\:
dir /b tests\output
pause
