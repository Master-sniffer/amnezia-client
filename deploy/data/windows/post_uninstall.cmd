set AmneziaPath=%~dp0
echo %AmneziaPath%

rem Define directories for logs
set "ORG_DIR=%AppData%\AmneziaVPN.ORG"
set "USER_APP_DIR=%ORG_DIR%\AmneziaVPN"
set "USER_LOG_DIR=%USER_APP_DIR%\log"
set "SYS_APP_DIR=%ProgramData%\AmneziaVPN"
set "SYS_LOG_DIR=%SYS_APP_DIR%\log"
set "SYS_LOG_FILE=%SYS_LOG_DIR%\AmneziaVPN-service.log"

timeout /t 1
"%SystemRoot%\System32\sc.exe" query AmneziaVPN-service
if "%ERRORLEVEL%"=="1060" goto remove_split_tunnel_driver
if not "%ERRORLEVEL%"=="0" exit /b %ERRORLEVEL%

"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -Command ^
    "$ErrorActionPreference = 'Stop';" ^
    "$service = Get-Service -Name 'AmneziaVPN-service';" ^
    "if ($service.Status -notin 'Stopped', 'StopPending') {" ^
    "    & (Join-Path $env:SystemRoot 'System32\sc.exe') stop $service.ServiceName;" ^
    "    if ($LASTEXITCODE -notin 0, 1062) { exit $LASTEXITCODE };" ^
    "};" ^
    "$service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30));"
if not "%ERRORLEVEL%"=="0" exit /b %ERRORLEVEL%

:remove_split_tunnel_driver
"%~dp0AmneziaVPN-service.exe" --remove-owned-split-tunnel-driver
if not "%ERRORLEVEL%"=="0" exit /b %ERRORLEVEL%
sc delete AmneziaVPN-service
sc stop AmneziaWGTunnel$AmneziaVPN
sc delete AmneziaWGTunnel$AmneziaVPN
taskkill /IM "AmneziaVPN-service.exe" /F
taskkill /IM "AmneziaVPN.exe" /F

rem Delete the service log file under ProgramData
if exist "%SYS_LOG_FILE%" del /F /Q "%SYS_LOG_FILE%"
if exist "%SYS_LOG_DIR%" rmdir /S /Q "%SYS_LOG_DIR%"
rem Try to remove application dir if empty
rd "%SYS_APP_DIR%" 2>nul

rem Delete client logs under current user's AppData\Roaming (Organization\Application)
if exist "%USER_LOG_DIR%" rmdir /S /Q "%USER_LOG_DIR%"
rem Try to remove app and org directories if empty
rd "%USER_APP_DIR%" 2>nul
rd "%ORG_DIR%" 2>nul

exit /b 0
