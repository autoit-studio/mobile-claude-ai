@echo off
title Mobile Claude (ops)
chcp 65001 >nul

set "DRIVE=%~dp0"
set "DL=%~d0"
set "DL=%DL:~0,1%"
set "BASE=%DRIVE%.mca\"
set "NODE=%BASE%claude-cli\node\node.exe"
set "CLAUDE=%BASE%claude-cli\npm-global\node_modules\@anthropic-ai\claude-code\bin\claude.exe"
set "VAULT=%BASE%vault\vault.js"
set "RES=%BASE%vault\.result"

set "PATH=%BASE%claude-cli\node;%BASE%claude-cli\npm-global\node_modules\@anthropic-ai\claude-code\bin;%PATH%"
set "NODE_PATH=%BASE%claude-cli\npm-global\node_modules"
set "HOME=%BASE%claude-home"
set "USERPROFILE=%BASE%claude-home"

if not exist "%BASE%workspace" mkdir "%BASE%workspace"
if not exist "%BASE%claude-home\.claude" mkdir "%BASE%claude-home\.claude"
cd /d "%BASE%workspace"

cls
echo.
echo   ==========================================
echo     Mobile Claude - OPS MODE (secrets delivered)
echo   ==========================================
echo.

"%NODE%" "%BASE%vault\setup-hook.js" >nul

:: Recover from an abnormal previous exit (window closed with X): try to
:: re-seal any leftover plaintext (preserves a refreshed token) BEFORE shredding.
:: Only shred if the re-seal succeeded (LOCKED) or there was nothing to seal
:: (NO_CREDS). If offline (re-seal impossible), KEEP the plaintext for the next
:: online launch instead of destroying a refreshed token.
if exist "%RES%" del /q "%RES%"
"%NODE%" "%VAULT%" --action=lock --drive=%DL% --result="%RES%" >nul 2>nul
set "SL="
set /p SL=<"%RES%"
if exist "%RES%" del /q "%RES%"
if "%SL%"=="LOCKED"      "%NODE%" "%VAULT%" --action=cleanup --drive=%DL% >nul 2>nul
if "%SL%"=="NO_CREDS"    "%NODE%" "%VAULT%" --action=cleanup --drive=%DL% >nul 2>nul
if "%SL%"=="EMPTY_CREDS" "%NODE%" "%VAULT%" --action=cleanup --drive=%DL% >nul 2>nul
start /b "" "%NODE%" "%BASE%vault\flush-log.js"

:unlock
set "PINVAL="
<nul set /p "=  PIN: "
for /f "usebackq delims=" %%p in (`powershell -NoProfile -Command "$s=Read-Host -AsSecureString;[Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))"`) do set "PINVAL=%%p"
echo.
if not defined PINVAL (
  echo   [!] No PIN entered.
  echo.
  goto :unlock
)

if exist "%RES%" del /q "%RES%"
echo %PINVAL%| "%NODE%" "%VAULT%" --action=unlock --drive=%DL% --ops --result="%RES%"
set "VR="
set /p VR=<"%RES%"
if exist "%RES%" del /q "%RES%"

if "%VR%"=="OK"                 goto :authorized
if "%VR%"=="SERVER_UNREACHABLE" goto :err_offline
if "%VR%"=="REVOKED"            goto :err_revoked
if "%VR%"=="NOT_REGISTERED"     goto :err_unknown
if "%VR%"=="WRONG_DRIVE"        goto :err_drive
if "%VR%"=="BAD_PIN"            goto :retry_pin
if "%VR%"=="LOCKED_OUT"         goto :err_locked
if "%VR%"=="PIN_NOT_SET"        goto :setpin
if "%VR%"=="NO_VAULT"           goto :first_run
if "%VR%"=="EXPIRED"            goto :reauth
goto :err_result

:retry_pin
echo   [!] Wrong PIN, try again.
echo.
goto :unlock

:setpin
echo.
echo   [*] No PIN set yet. Choose a new PIN.
set "NP1="
set "NP2="
<nul set /p "=  New PIN:     "
for /f "usebackq delims=" %%p in (`powershell -NoProfile -Command "$s=Read-Host -AsSecureString;[Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))"`) do set "NP1=%%p"
echo.
<nul set /p "=  Confirm PIN:  "
for /f "usebackq delims=" %%p in (`powershell -NoProfile -Command "$s=Read-Host -AsSecureString;[Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))"`) do set "NP2=%%p"
echo.
if not defined NP1 ( echo   [!] Empty PIN not allowed. & echo. & goto :setpin )
if not defined NP2 ( echo   [!] Empty PIN not allowed. & echo. & goto :setpin )
(echo %NP1%& echo %NP2%)| "%NODE%" "%VAULT%" --action=set-pin --drive=%DL% --result="%RES%"
set "PR="
set /p PR=<"%RES%"
if exist "%RES%" del /q "%RES%"
set "PINVAL=%NP1%"
set "NP1=" & set "NP2="
if not "%PR%"=="PIN_SET" (
  echo   [X] Could not set PIN ^(%PR%^).
  goto :halt
)
goto :unlock

:first_run
echo   [*] First-time setup. Please sign in to Claude...
echo.
"%CLAUDE%" auth login
if errorlevel 1 goto :err_auth
if exist "%RES%" del /q "%RES%"
echo %PINVAL%| "%NODE%" "%VAULT%" --action=lock --drive=%DL% --result="%RES%"
set "LR2="
set /p LR2=<"%RES%"
if exist "%RES%" del /q "%RES%"
if not "%LR2%"=="LOCKED" goto :err_seal
echo %PINVAL%| "%NODE%" "%VAULT%" --action=unlock --drive=%DL% --ops --result="%RES%"
set "VR2="
set /p VR2=<"%RES%"
if exist "%RES%" del /q "%RES%"
if not "%VR2%"=="OK" goto :err_result
echo   [OK] Vault created.
goto :authorized

:reauth
echo   [!] OAuth expired. Please sign in again...
echo.
"%CLAUDE%" auth login
if errorlevel 1 goto :err_auth
if exist "%RES%" del /q "%RES%"
echo %PINVAL%| "%NODE%" "%VAULT%" --action=lock --drive=%DL% --result="%RES%"
set "LR2="
set /p LR2=<"%RES%"
if exist "%RES%" del /q "%RES%"
if not "%LR2%"=="LOCKED" goto :err_seal
echo %PINVAL%| "%NODE%" "%VAULT%" --action=unlock --drive=%DL% --ops --result="%RES%"
set "VR2="
set /p VR2=<"%RES%"
if exist "%RES%" del /q "%RES%"
if not "%VR2%"=="OK" goto :err_result
goto :authorized

:authorized
set "PINVAL="
echo   [OK] Device authorized.
echo.
"%CLAUDE%" --name "Mobile Claude" %*

echo.
echo   [*] Locking...
"%NODE%" "%BASE%vault\flush-log.js"
if exist "%RES%" del /q "%RES%"
"%NODE%" "%VAULT%" --action=lock --drive=%DL% --result="%RES%"
set "LR="
set /p LR=<"%RES%"
if exist "%RES%" del /q "%RES%"
if "%LR%"=="LOCKED" (
  "%NODE%" "%VAULT%" --action=cleanup --drive=%DL% >nul 2>nul
  echo   [OK] Vault locked. Safe to remove USB.
) else if "%LR%"=="EMPTY_CREDS" (
  echo   [!] Signed out during this session - nothing new to seal.
  echo       The vault still holds the previous credential; you will be asked
  echo       to sign in again on the next launch. Safe to remove USB.
) else (
  echo   [!] Could not lock ^(%LR%^) - likely offline.
  echo       Credentials were NOT shredded to avoid losing a refreshed token.
  echo       Re-run Mobile Claude while online to re-lock, or remove the USB now
  echo       ^(next online launch will re-seal automatically^).
)
echo.
timeout /t 4 >nul
exit /b 0

:err_offline
echo   [X] Cannot reach the authorization server. Internet required.
goto :halt
:err_revoked
echo   [X] This device has been REVOKED. Access denied.
goto :halt
:err_unknown
echo   [X] This device is not registered.
goto :halt
:err_drive
echo   [X] Vault does not match this device (wrong USB, or PIN/key reset).
echo       If you intentionally reset the device on the server, delete
echo       .mca\vault\credentials.vault to re-run first-time setup.
goto :halt
:err_locked
echo   [X] Too many wrong PINs. Locked out, try later.
goto :halt
:err_auth
echo   [X] Authentication failed.
goto :halt
:err_result
echo   [X] Unexpected result: "%VR%%VR2%". Not launching (fail-closed).
goto :halt

:err_seal
echo   [X] Could not seal the vault after login ^(%LR2%^) - likely offline.
echo       Your login was kept (not shredded); re-run Mobile Claude while online.
set "PINVAL="
echo.
pause
exit /b 1

:halt
set "PINVAL="
echo.
"%NODE%" "%VAULT%" --action=cleanup --drive=%DL% >nul 2>nul
pause
exit /b 1
