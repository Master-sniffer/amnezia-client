sc stop AmneziaWGTunnel$AmneziaVPN
sc delete AmneziaWGTunnel$AmneziaVPN
taskkill /IM "AmneziaVPN-service.exe" /F
taskkill /IM "AmneziaVPN.exe" /F

"%~dp0AmneziaVPN-service.exe" --verify-installation
if not "%ERRORLEVEL%"=="0" exit /b %ERRORLEVEL%

"%SystemRoot%\System32\sc.exe" failure AmneziaVPN-service reset= 100 actions= restart/2000/restart/2000/restart/2000
if not "%ERRORLEVEL%"=="0" exit /b %ERRORLEVEL%

"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -Command ^
    "$ErrorActionPreference = 'Stop';" ^
    "$service = Get-Service -Name 'AmneziaVPN-service';" ^
    "if ($service.Status -notin 'Running', 'StartPending') {" ^
    "    & (Join-Path $env:SystemRoot 'System32\sc.exe') start $service.ServiceName;" ^
    "    if ($LASTEXITCODE -notin 0, 1056) { exit $LASTEXITCODE };" ^
    "};" ^
    "$service.WaitForStatus('Running', [TimeSpan]::FromSeconds(30));"
exit /b %ERRORLEVEL%
