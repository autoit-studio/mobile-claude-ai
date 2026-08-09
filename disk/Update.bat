@echo off
title Keith AI - Update
chcp 65001 >nul

set "DRIVE=%~dp0"
set "NODE=%DRIVE%.kai\claude-cli\node\node.exe"

cls
echo.
echo   ==========================================
echo     Keith AI - Update vault scripts
echo   ==========================================
echo.
echo   Updates are signature-checked; an unsigned or
echo   tampered manifest is refused.
echo.

"%NODE%" "%DRIVE%.kai\vault\update.js" --apply

echo.
pause
