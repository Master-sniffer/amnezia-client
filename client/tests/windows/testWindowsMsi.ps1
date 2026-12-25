#Requires -RunAsAdministrator

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:AMNEZIA_TEST_RUNNER -ne 'github-hosted' -or
    $env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ARCH -ne 'X64' -or ![Environment]::Is64BitProcess) {
    throw 'Requires a disposable GitHub-hosted Windows x64 runner.'
}

$msi = @(Get-ChildItem -LiteralPath package -Filter 'AmneziaVPN_*_windows_x64.msi' -File)
$digest = $env:AMNEZIA_MSI_DIGEST -replace '^sha256:', ''
if ($msi.Count -ne 1 -or $digest -notmatch '^[0-9a-f]{64}$' -or (Get-FileHash -LiteralPath $msi[0].FullName).Hash -ne $digest) {
    throw 'Expected the exact Windows MSI produced by this build.'
}

function Get-TestService {
    Get-CimInstance Win32_Service -Filter "Name='AmneziaVPN-service'"
}

function Get-TestDriver {
    Get-CimInstance Win32_SystemDriver -Filter "Name='AmneziaVPNSplitTunnel'"
}

function Wait-Check([string]$Description, [scriptblock]$Condition) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        if (& $Condition) { return }
        Start-Sleep -Milliseconds 500
    } while ($timer.Elapsed.TotalSeconds -lt 45)
    throw "Timed out waiting for $Description."
}

function Invoke-Installer([string]$Operation) {
    $arguments = @("/$Operation", ('"{0}"' -f $msi[0].FullName), '/qn', '/norestart', 'REBOOT=ReallySuppress')
    $process = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $arguments -Wait -PassThru
    if ($process.ExitCode -ne 0) { throw "msiexec /$Operation exited with $($process.ExitCode)." }
}

$installed = Join-Path $env:ProgramFiles AmneziaVPN
$servicePath = Join-Path $installed 'AmneziaVPN-service.exe'
$clientPath = Join-Path $installed 'AmneziaVPN.exe'
$driverConflict = Get-CimInstance Win32_SystemDriver -Filter "Name='MullvadSplitTunnel' OR Name='ProtonVPNCallout' OR Name='Wintun'"
if ((Test-Path -LiteralPath $installed) -or (Get-TestService) -or (Get-TestDriver) -or $driverConflict -or
    (Get-Process -Name AmneziaVPN -ErrorAction SilentlyContinue) -or (Get-Service MullvadVPN -ErrorAction SilentlyContinue) -or
    (Test-Path 'HKCU:\Software\AmneziaVPN.ORG') -or (Test-Path 'HKLM:\Software\AmneziaVPN.ORG')) {
    throw 'The runner already has a conflicting installation, service, driver, profile or process.'
}

$client = $null
Invoke-Installer 'i'
try {
    Wait-Check 'the installed service' { (Get-TestService) -and (Get-TestService).State -eq 'Running' }
    $service = Get-TestService
    $serviceId = $service.ProcessId
    if ($service.StartName -ne 'LocalSystem' -or (Get-Process -Id $serviceId).Path -ne $servicePath) {
        throw 'Unexpected service identity or executable path.'
    }

    $sdk = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits\10\bin'
    $signTool = Get-ChildItem -Path (Join-Path $sdk '*\x64\signtool.exe') |
        Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
    if (!$signTool) { throw 'The Windows SDK x64 SignTool is required.' }
    $proton = Join-Path $installed 'proton-wfp-callout'
    & $signTool verify /kp /c (Join-Path $installed 'mullvad-split-tunnel.cat') (Join-Path $installed 'mullvad-split-tunnel.sys')
    if ($LASTEXITCODE -ne 0) { throw 'The Directly driver failed catalog verification.' }
    & $signTool verify /kp /c (Join-Path $proton 'protonvpn.calloutdriver.cat') (Join-Path $proton 'ProtonVPN.CalloutDriver.sys')
    if ($LASTEXITCODE -ne 0) { throw 'The Via VPN driver failed catalog verification.' }
    if ((Get-AuthenticodeSignature -LiteralPath (Join-Path $installed 'wintun.dll')).Status -ne 'Valid') {
        throw 'Invalid Wintun signature.'
    }
    & $servicePath --verify-installation
    if ($LASTEXITCODE -ne 0) { throw 'The installed service rejected its bundled runtime.' }
    & (Join-Path $installed 'tun2socks.exe') -version
    if ($LASTEXITCODE -ne 0) { throw 'The installed tun2socks did not start.' }
    Wait-Check 'the signed Directly driver' { (Get-TestDriver) -and (Get-TestDriver).State -eq 'Running' }
    Write-Host 'Verified the installed service, driver catalogs, Wintun and tunnel executables.'

    $client = Start-Process -FilePath $clientPath -WorkingDirectory $installed -PassThru
    Wait-Check 'an AmneziaVPN window' {
        $client.Refresh()
        if ($client.HasExited) { throw "GUI exited with $($client.ExitCode)." }
        $client.MainWindowHandle -ne [IntPtr]::Zero
    }
    if (!$client.CloseMainWindow()) { throw 'Could not request a normal window close.' }
    Wait-Check 'the window to close or hide to tray' {
        $client.Refresh()
        $client.HasExited -or $client.MainWindowHandle -eq [IntPtr]::Zero
    }
    if ((Get-TestService).ProcessId -ne $serviceId -or (Get-TestService).State -ne 'Running') {
        throw 'The service exited or restarted while opening the GUI.'
    }
    Write-Host 'Verified GUI startup and window close without a VPN profile.'
} finally {
    if ($client -and !$client.HasExited) {
        $client.Kill()
        if (!$client.WaitForExit(10000)) { throw 'The test client did not exit.' }
    }
    if (Get-Process -Name AmneziaVPN -ErrorAction SilentlyContinue) { throw 'Unexpected additional client process.' }
    Invoke-Installer 'x'
    Wait-Check 'removal of service, driver and installed files' {
        !(Get-TestService) -and !(Get-TestDriver) -and !(Test-Path -LiteralPath $installed)
    }
    Write-Host 'Verified MSI removal.'
}
