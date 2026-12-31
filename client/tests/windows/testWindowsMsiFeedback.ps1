Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($IsWindows) { throw 'Run the simulation outside Windows so Windows Installer is unavailable.' }

class AmneziaMsiProbe {
    static [bool] $Present
    static [int] PipeStatus([string]$name) {
        if ([AmneziaMsiProbe]::Present) { return 0 }
        return 2
    }
}

class TestProcess {
    [int]$ExitCode
    [bool]$HasExited
    [IntPtr]$MainWindowHandle = 1
    [bool] WaitForExit([int]$timeout) { return $true }
    [bool] CloseMainWindow() { $this.HasExited = $true; return $true }
    [void] Refresh() {}
    [void] Dispose() {}
}

function Add-Type {}
function Get-Service {}
function Get-ChildItem { [pscustomobject]@{ FullName = 'dummy' } }
function Get-FileHash { [pscustomobject]@{ Hash = ('a' * 64) } }
function Join-Path($Parent, $Leaf) { "$Parent\$Leaf" }
function Get-ItemProperty { [pscustomobject]@{ ImagePath = $directDriver } }
function Get-AuthenticodeSignature {
    [pscustomobject]@{ Status = if ($case -eq 'signature') { 'NotSigned' } else { 'Valid' } }
}
function Get-Process($Id) {
    if ($Id -eq '42') {
        $modules = @('AmneziaVPN-service.exe', 'Qt6Core.dll')
        if ($case -eq 'eager-xray') { $modules += 'amnezia_xray.dll' }
        if ($case -eq 'no-modules') { $modules = @() }
        [pscustomobject]@{
            Path = $servicePath
            Modules = @($modules | ForEach-Object { [pscustomobject]@{ ModuleName = $_ } })
        }
    }
}
function Get-CimInstance($ClassName, $Filter) {
    if ($state.installed -and $Filter -in @("Name='AmneziaVPN-service'", "Name='AmneziaVPNSplitTunnel'")) {
        [pscustomobject]@{
            StartName = 'LocalSystem'; ProcessId = 42; State = 'Running'
            StartMode = if ($case -eq 'manual') { 'Manual' } else { 'Auto' }
        }
    }
}
function Test-Path($LiteralPath) {
    $case -eq 'conflict' -or ($state.installed -and (!$off -or $case -eq 'unexpected-helper'))
}
function Start-Process($FilePath, $ArgumentList) {
    if ($FilePath -like '*AmneziaVPN.exe' -and $case -eq 'gui') { throw 'untrusted-text' }
    $process = [TestProcess]::new()
    if ($FilePath -like '*msiexec.exe') {
        $state.operations += $ArgumentList[0]
        $state.installed = $ArgumentList[0] -eq '/i'
        [AmneziaMsiProbe]::Present = $state.installed -and !$off
        if ($state.installed -and $case -eq 'install') { $process.ExitCode = 1603 }
        if (!$state.installed -and $case -in 'cleanup','both') { $process.ExitCode = 1606 }
    }
    return $process
}
function python { Set-Variable -Scope 1 -Name LASTEXITCODE -Value ([int]($case -in 'probe','both')) }

function Test-Feedback([string]$Case, [int]$Passed, [string[]]$Failed = @(), [switch]$Off) {
    $state = @{ installed = $false; operations = '' }
    $env:AMNEZIA_MSI_DIGEST = if ($case -eq 'digest') { 'invalid-value' } else { 'sha256:' + ('A' * 64) }
    [IO.File]::WriteAllText($summary, 'Existing content' + [Environment]::NewLine)
    $messages = @()
    $failure = $null
    try {
        & "$PSScriptRoot/testWindowsMsi.ps1" -WithoutInclude:$off 6>&1 | ForEach-Object { $messages += "$_" }
    } catch { $failure = $_ }

    $mode = if ($off) { 'OFF' } else { 'ON' }
    $ops = if ($case -in 'digest','conflict') { '' } else { '/i/x' }
    $hash = if ($case -eq 'digest') { 'unverified' } else { 'a' * 64 }
    $title = "Windows MSI (App Include $mode)"
    $lines = [IO.File]::ReadAllLines($summary)
    $annotations = @($messages -like '::error *')
    if ($state.operations -ne $ops -or [bool]$failure -ne [bool]$Failed.Count -or
        $lines[0] -ne 'Existing content' -or $lines -cnotcontains "### $title" -or
        $lines -cnotcontains "MSI SHA-256 $hash" -or ($lines + $messages) -match 'invalid-value|untrusted-text' -or
        @($lines -like '*| Passed |').Count -ne $Passed -or @($lines -like '*| Failed |').Count -ne $Failed.Count -or
        $annotations.Count -ne $Failed.Count) {
        throw "Unexpected MSI feedback for $case."
    }
    if ($case -eq 'both' -and "$failure" -notlike '*Directly probe failed*Cleanup also failed*1606*') {
        throw 'The combined error lost a failure.'
    }
    foreach ($step in $Failed) {
        if ($lines -notcontains "| $step | Failed |" -or $annotations -notcontains "::error title=${title}::$step failed.") {
            throw "Missing failure for $step in $case."
        }
    }
}

$summary = [IO.Path]::GetTempFileName()
$settings = @{
    GITHUB_ACTIONS = 'true'; AMNEZIA_TEST_RUNNER = 'github-hosted'; RUNNER_OS = 'Windows'
    RUNNER_ARCH = 'X64'; GITHUB_STEP_SUMMARY = $summary; AMNEZIA_MSI_DIGEST = ''
}
$previous = @{}
try {
    foreach ($key in $settings.Keys) {
        $previous[$key] = [Environment]::GetEnvironmentVariable($key)
        [Environment]::SetEnvironmentVariable($key, $settings[$key])
    }
    Test-Feedback on 8
    Test-Feedback off 8 -Off
    Test-Feedback digest 0 'Runner and MSI digest'
    Test-Feedback conflict 1 'Clean machine and Windows SDK'
    Test-Feedback install 3 'Installation and service identity'
    Test-Feedback manual 3 'Installation and service identity'
    Test-Feedback eager-xray 3 'Installation and service identity' -Off
    Test-Feedback no-modules 3 'Installation and service identity'
    Test-Feedback unexpected-helper 4 'App Include assets and pipe' -Off
    Test-Feedback signature 5 'Directly driver, Wintun and installed binaries'
    Test-Feedback gui 6 'GUI startup and service stability'
    Test-Feedback probe 7 'Xray IPv6 and Directly probes'
    Test-Feedback cleanup 7 'Removal'
    Test-Feedback both 6 @('Xray IPv6 and Directly probes', 'Removal')
    Write-Host 'Verified MSI feedback for ON, OFF and twelve failure cases.'
} finally {
    foreach ($key in $previous.Keys) { [Environment]::SetEnvironmentVariable($key, $previous[$key]) }
    [IO.File]::Delete($summary)
}
