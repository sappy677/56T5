@echo off
REM Requer: Visual Studio 2022 (workload "Desenvolvimento para desktop com C++"), CMake e Git no PATH.
cmake -S . -B build -A x64 || exit /b 1
cmake --build build --config Release || exit /b 1
echo.
echo Pronto! Arquivos em: build\Release\
echo   CrystalOptimizer.dll, Injector.exe, crystal_optimizer.ini
pause
