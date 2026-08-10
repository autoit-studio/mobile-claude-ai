@echo off
title Mobile Claude - Change PIN
chcp 65001 >nul

set "DRIVE=%~dp0"
set "DL=%~d0"
set "DL=%DL:~0,1%"
set "NODE=%DRIVE%.mca\claude-cli\node\node.exe"
set "VAULT=%DRIVE%.mca\vault\vault.js"

cls
echo.
echo   ==========================================
echo     Mobile Claude - Change PIN
echo   ==========================================
echo.

<nul set /p "=  Current PIN: "
for /f "usebackq delims=" %%p in (`powershell -NoProfile -Command "$s=Read-Host -AsSecureString;[Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))"`) do set "P1=%%p"
echo.
<nul set /p "=  New PIN:     "
for /f "usebackq delims=" %%p in (`powershell -NoProfile -Command "$s=Read-Host -AsSecureString;[Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))"`) do set "P2=%%p"
echo.
<nul set /p "=  Confirm PIN: "
for /f "usebackq delims=" %%p in (`powershell -NoProfile -Command "$s=Read-Host -AsSecureString;[Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))"`) do set "P3=%%p"
echo.
echo.

if not defined P1 goto :empty
if not defined P2 goto :empty
if not defined P3 goto :empty

:: vault.js validates the new PIN (4+ letters/digits) and that P2==P3.
(echo %P1%& echo %P2%& echo %P3%)| "%NODE%" "%VAULT%" --action=change-pin --drive=%DL%

set "P1=" & set "P2=" & set "P3="
echo.
pause
exit /b 0

:empty
echo   [X] Empty PIN not allowed.
set "P1=" & set "P2=" & set "P3="
echo.
pause
exit /b 1
