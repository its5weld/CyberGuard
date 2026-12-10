@echo off
rem Builds the CyberGuard console program, the Windows interface and the tests.
cd /d "%~dp0.."
where g++ >nul 2>nul || set "PATH=C:\msys64\ucrt64\bin;%PATH%"
if not exist build mkdir build
echo CyberGuard build > build\build_log.txt
g++ --version >> build\build_log.txt 2>&1

echo Building console program...
echo [console] >> build\build_log.txt
g++ -std=c++17 -Wall -O2 -static -o build\CyberGuard.exe main.cpp >> build\build_log.txt 2>&1 || goto fail

echo Building Windows interface...
echo [gui] >> build\build_log.txt
g++ -std=c++17 -Wall -O2 -static -mwindows -o build\CyberGuardGUI.exe src\gui_main.cpp -lgdi32 >> build\build_log.txt 2>&1 || goto fail

echo Building tests...
echo [tests] >> build\build_log.txt
g++ -std=c++17 -Wall -O2 -static -o build\test_core.exe tests\test_core.cpp >> build\build_log.txt 2>&1 || goto fail

echo BUILD OK >> build\build_log.txt
echo.
echo Build finished:
echo   build\CyberGuard.exe     (console menu)
echo   build\CyberGuardGUI.exe  (Windows interface)
echo   build\test_core.exe      (automated tests)
pause
exit /b 0

:fail
echo BUILD FAILED >> build\build_log.txt
echo BUILD FAILED - see build\build_log.txt
type build\build_log.txt
pause
exit /b 1
