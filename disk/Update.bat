@echo off
title Mobile Claude - Update
chcp 65001 >nul

set "DRIVE=%~dp0"
set "NODE=%DRIVE%.mca\claude-cli\node\node.exe"

cls
echo.
echo   ==========================================
echo     Mobile Claude - Update vault scripts
echo   ==========================================
echo.
echo   Updates are signature-checked; an unsigned or
echo   tampered manifest is refused.
echo.

"%NODE%" "%DRIVE%.mca\vault\update.js" --apply

echo.
pause
