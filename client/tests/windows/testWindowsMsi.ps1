#Requires -RunAsAdministrator

param([switch]$WithoutInclude)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-MsiFeedback {
    if ($env:GITHUB_ACTIONS -ne 'true') { return }

    $mode = if ($WithoutInclude) { 'OFF' } else { 'ON' }
    $title = "Windows MSI (App Include $mode)"
    $rows = foreach ($check in $checks.GetEnumerator()) {
        if ($check.Value -eq 'Failed') {
            Write-Host "::error title=${title}::$($check.Key) failed."
        }
        "| $($check.Key) | $($check.Value) |"
    }
    if ($env:GITHUB_STEP_SUMMARY) {
        try {
            @("### $title", '', "MSI SHA-256 $verifiedDigest", '', '| Check | Result |', '| --- | --- |') + $rows |
                Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Encoding utf8
        } catch {
            Write-Warning 'Could not append the MSI check results to the GitHub job summary.'
        }
    }
}

function Test-IncludePipe {
    $status = [AmneziaMsiProbe]::PipeStatus('\\.\pipe\amnezia-windows-app-include-v4')
    if ($status -in @(0, 121, 231)) { return $true }
    if ($status -eq 2 -or $status -eq 3) { return $false }
    throw "Could not check the App Include pipe (Win32 error $status)."
}

function Get-TestService {
    Get-CimInstance Win32_Service -Filter "Name='AmneziaVPN-service'"
}

function Get-TestDriver {
    Get-CimInstance Win32_SystemDriver -Filter "Name='AmneziaVPNSplitTunnel'"
}

function Get-OptionalDrivers {
    Get-CimInstance Win32_SystemDriver -Filter "Name='ProtonVPNCallout' OR Name='Wintun'"
}

function Wait-Check([string]$Description, [scriptblock]$Condition) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        if (& $Condition) { return }
        Start-Sleep -Milliseconds 500
    } while ($timer.Elapsed.TotalSeconds -lt 45)
    throw "Timed out waiting for $Description."
}

function Invoke-Program([string]$Path, [string[]]$Arguments, [int]$TimeoutSeconds) {
    $process = Start-Process -FilePath $Path -ArgumentList $Arguments -NoNewWindow -PassThru
    try {
        if (!$process.WaitForExit($TimeoutSeconds * 1000)) {
            if (!$process.HasExited) { $process.Kill() }
            throw "$(Split-Path -Leaf $Path) timed out after $TimeoutSeconds seconds."
        }
        return $process.ExitCode
    } finally { $process.Dispose() }
}

function Invoke-CheckedProgram([string]$Path, [string[]]$Arguments, [string]$Description) {
    $status = Invoke-Program $Path $Arguments 25
    if ($status -ne 0) { throw "$Description failed (exit code $status)." }
}

function Invoke-Installer([string]$Operation, [string]$Target) {
    $arguments = @("/$Operation", ('"{0}"' -f $Target), '/qn', '/norestart', 'REBOOT=ReallySuppress')
    Invoke-Program "$env:SystemRoot\System32\msiexec.exe" $arguments 150
}

function Remove-TestInstallation {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $status = Invoke-Installer 'x' $msi[0].FullName
        if ($status -ne 1618) { break }
        Start-Sleep -Seconds 2
    } while ($timer.Elapsed.TotalSeconds -lt 60)
    if ($status -ne 0 -and !($testFailure -and $status -eq 1605)) { throw "msiexec /x exited with $status." }

    Wait-Check 'removal of the product, service, pipe, drivers and installed files' {
        !(Get-TestService) -and !(Get-TestDriver) -and !(Get-OptionalDrivers) -and !(Test-IncludePipe) -and
            !(Test-Path -LiteralPath $installed) -and !(Get-Process -Name AmneziaVPN -ErrorAction SilentlyContinue)
    }
}

function Close-TestClient {
    try {
        if ($client -and !$client.HasExited) {
            $client.Kill()
            if (!$client.WaitForExit(10000)) { Write-Warning 'The test client did not exit before uninstall.' }
        }
    } catch {
        Write-Warning "Could not close the test client: $_"
    } finally {
        if ($client) { $client.Dispose() }
    }
    $foreignClient = Get-Process -Name AmneziaVPN -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -ne $clientPath }
    if ($foreignClient) { throw 'MSI cleanup would close an unrelated AmneziaVPN process.' }
}

$checks = [ordered]@{}
$verifiedDigest = 'unverified'
$client = $null
$testFailure = $null
$installAttempted = $false
try {
    $stage = 'Runner and MSI digest'
    if ($env:GITHUB_ACTIONS -ne 'true' -or $env:AMNEZIA_TEST_RUNNER -ne 'github-hosted' -or
        $env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ARCH -ne 'X64' -or ![Environment]::Is64BitProcess) {
        throw 'Requires a disposable GitHub-hosted Windows x64 runner.'
    }

    $msi = @(Get-ChildItem -LiteralPath package -Filter 'AmneziaVPN_*_windows_x64.msi' -File)
    $digest = $env:AMNEZIA_MSI_DIGEST -replace '^sha256:', ''
    if ($msi.Count -ne 1 -or $digest -notmatch '^[0-9a-f]{64}$' -or (Get-FileHash -LiteralPath $msi[0].FullName).Hash -ne $digest) {
        throw 'Expected the exact Windows MSI produced by this build.'
    }
    $verifiedDigest = $digest.ToLowerInvariant()
    $checks[$stage] = 'Passed'

    $stage = 'Clean machine and Windows SDK'
    Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;

public static class AmneziaMsiProbe
{
    [DllImport("kernel32.dll", EntryPoint = "WaitNamedPipeW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool WaitNamedPipe(string name, uint timeout);

    public static int PipeStatus(string name)
    {
        return WaitNamedPipe(name, 1) ? 0 : Marshal.GetLastWin32Error();
    }
}
'@

    $installed = Join-Path $env:ProgramFiles AmneziaVPN
    $servicePath = Join-Path $installed 'AmneziaVPN-service.exe'
    $clientPath = Join-Path $installed 'AmneziaVPN.exe'
    $mullvadDriver = Get-CimInstance Win32_SystemDriver -Filter "Name='MullvadSplitTunnel'"
    if ((Test-IncludePipe) -or
        (Test-Path -LiteralPath $installed) -or (Get-TestService) -or (Get-TestDriver) -or
        $mullvadDriver -or (Get-OptionalDrivers) -or (Get-Service MullvadVPN -ErrorAction SilentlyContinue) -or
        (Get-Process -Name AmneziaVPN -ErrorAction SilentlyContinue) -or
        (Test-Path 'HKCU:\Software\AmneziaVPN.ORG') -or (Test-Path 'HKLM:\Software\AmneziaVPN.ORG')) {
        throw 'The runner already has a conflicting installation, service, driver, profile or process.'
    }

    $sdk = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits\10\bin'
    $signTool = Get-ChildItem -Path (Join-Path $sdk '*\x64\signtool.exe') |
        Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
    if (!$signTool) { throw 'The Windows SDK x64 SignTool is required.' }
    $checks[$stage] = 'Passed'

    $stage = 'Installation and service identity'
    $installAttempted = $true
    $status = Invoke-Installer 'i' $msi[0].FullName
    if ($status -ne 0) { throw "msiexec /i exited with $status." }
    Wait-Check 'the installed service' {
        $running = Get-TestService
        $running -and $running.State -eq 'Running'
    }
    $service = Get-TestService
    $serviceId = $service.ProcessId
    $process = Get-Process -Id $serviceId
    if ($service.StartName -ne 'LocalSystem' -or $service.StartMode -ne 'Auto' -or $process.Path -ne $servicePath) {
        throw 'Unexpected service identity, startup mode or executable path.'
    }
    $modules = @($process.Modules | ForEach-Object { $_.ModuleName })
    if ($modules -notcontains 'Qt6Core.dll') { throw 'Cannot confirm the running service module list.' }
    if ($modules -contains 'amnezia_xray.dll') { throw 'The idle service loaded Xray during startup.' }
    Write-Host 'Verified automatic service startup mode and deferred Xray loading.'
    $checks[$stage] = 'Passed'

    $stage = 'App Include assets and pipe'
    $helper = Join-Path $installed 'amnezia-include-box.exe'
    $proton = Join-Path $installed 'proton-wfp-callout'
    if ($WithoutInclude) {
        if ((Test-Path -LiteralPath $helper) -or (Test-Path -LiteralPath $proton) -or (Test-IncludePipe)) {
            throw 'The App Include OFF installation exposed an App Include asset or pipe.'
        }
    } else {
        if (!(Test-Path -LiteralPath $helper -PathType Leaf)) { throw 'The App Include helper is missing.' }
        Wait-Check 'the App Include service pipe' { Test-IncludePipe }
        $catalog = Join-Path $proton 'protonvpn.calloutdriver.cat'
        foreach ($file in @('ProtonVPN.CalloutDriver.sys', 'ProtonVPN.CalloutDriver.inf')) {
            $arguments = @('verify', '/kp', '/c', ('"{0}"' -f $catalog), ('"{0}"' -f (Join-Path $proton $file)))
            Invoke-CheckedProgram $signTool $arguments "Via VPN catalog verification for $file"
        }
    }
    $checks[$stage] = 'Passed'

    $stage = 'Directly driver, Wintun and installed binaries'
    $directDriver = Join-Path $installed 'mullvad-split-tunnel.sys'
    $directCatalog = Join-Path $installed 'mullvad-split-tunnel.cat'
    $arguments = @('verify', '/kp', '/c', ('"{0}"' -f $directCatalog), ('"{0}"' -f $directDriver))
    Invoke-CheckedProgram $signTool $arguments 'Directly driver catalog verification'
    if ((Get-AuthenticodeSignature -LiteralPath (Join-Path $installed 'wintun.dll')).Status -ne 'Valid') {
        throw 'Invalid Wintun signature.'
    }
    Invoke-CheckedProgram $servicePath @('--verify-installation') 'Installed service package verification'
    Invoke-CheckedProgram (Join-Path $installed 'tun2socks.exe') @('-version') 'Installed tun2socks startup'
    Wait-Check 'the signed Directly driver' {
        $driver = Get-TestDriver
        $driver -and $driver.State -eq 'Running'
    }
    $driverKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\AmneziaVPNSplitTunnel'
    $driverPath = (Get-ItemProperty -LiteralPath $driverKey -Name ImagePath).ImagePath.Trim('"')
    if ($driverPath.StartsWith('\??\')) { $driverPath = $driverPath.Substring(4) }
    if ($driverPath.Replace('/', '\') -ne $directDriver) { throw 'The running Directly driver uses a different image from the MSI.' }
    Write-Host 'Verified the installed service, expected App Include mode and driver signatures.'
    $checks[$stage] = 'Passed'

    $stage = 'GUI startup and service stability'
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
    $service = Get-TestService
    if (!$service -or $service.ProcessId -ne $serviceId -or $service.State -ne 'Running') {
        throw 'The service exited or restarted while opening the GUI.'
    }
    if ((Test-IncludePipe) -eq $WithoutInclude.IsPresent) {
        throw 'The App Include pipe does not match the expected mode after GUI startup.'
    }
    if (Get-OptionalDrivers) { throw 'The no-profile test unexpectedly registered an optional driver.' }
    Write-Host 'Verified GUI startup and window close without a VPN profile.'
    $checks[$stage] = 'Passed'

    $stage = 'Xray IPv6 and Directly probes'
    python (Join-Path $PSScriptRoot 'runNativeWindowsTests.py') --installed
    if ($LASTEXITCODE -ne 0) { throw 'The installed Xray IPv6 or Directly probe failed.' }
    if ((Get-TestService).ProcessId -ne $serviceId) { throw 'The service restarted during the tunnel probe.' }
    $checks[$stage] = 'Passed'
} catch {
    $checks[$stage] = 'Failed'
    $testFailure = $_
    throw
} finally {
    try {
        if ($installAttempted) {
            $checks['Removal'] = 'Failed'
            Close-TestClient
            Remove-TestInstallation
            $checks['Removal'] = 'Passed'
            Write-Host 'Verified MSI removal.'
        }
    } catch {
        if ($testFailure) { throw "MSI smoke failed: $testFailure Cleanup also failed: $_" }
        throw
    } finally {
        Write-MsiFeedback
    }
}
