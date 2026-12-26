$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$mode = $env:AMNEZIA_TEST_ACTION
if ($mode -eq 'driver') {
    $drivers = @(Get-WindowsDriver -Online -All | Where-Object { [IO.Path]::GetFileName($_.OriginalFileName) -ieq 'wintun.inf' })
    Write-Output ('wintun-packages=' + $drivers.Count)
    exit 0
}
$index = [uint32]$env:AMNEZIA_TEST_INDEX
$name = $env:AMNEZIA_TEST_ALIAS
$inspectAWG = $mode -eq 'verify-primary' -and $name -ceq 'AmneziaVPN'
if (!$inspectAWG -and $name -notmatch '^AmneziaDirectCI-[0-9]{1,10}-[0-9]{1,19}$') { throw 'Test adapter name required' }
if ($mode -eq 'remove-device') {
    $adapter = Get-NetAdapter -IncludeHidden | Where-Object Name -eq $name
    if ($adapter) {
        $guid = [Guid]$env:AMNEZIA_TEST_GUID
        if ($guid -eq [Guid]::Empty -or [Guid]$adapter.InterfaceGuid -ne $guid -or ($index -and $adapter.ifIndex -ne $index) -or
            $adapter.InterfaceDescription -notmatch 'WireGuard|Wintun|tun2socks') {
            throw 'Unexpected adapter identity during installed probe cleanup'
        }
        $device = @(Get-CimInstance Win32_NetworkAdapter | Where-Object { $_.GUID -and [Guid]$_.GUID -eq $guid })
        if ($device.Count -ne 1 -or !$device[0].PNPDeviceID) { throw 'No unique test device found' }
        pnputil.exe /remove-device $device[0].PNPDeviceID | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Temporary device removal failed' }
    }
}
if ($mode -in @('verify-removed','remove-device')) {
    $deadline = [DateTime]::UtcNow.AddSeconds(10)
    do {
        if (-not (Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object { $_.Name -ceq $name })) { exit 0 }
        Start-Sleep -Milliseconds 200
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Temporary adapter $name remains after device close"
}
$adapter = Get-NetAdapter -Name $name -IncludeHidden
if ($adapter.Name -cne $name -or $adapter.ifIndex -ne $index) { throw 'Adapter identity mismatch' }
if ($env:AMNEZIA_TEST_GUID -and [Guid]$adapter.InterfaceGuid -ne [Guid]$env:AMNEZIA_TEST_GUID) { throw 'Adapter GUID mismatch' }

$targets = @('198.51.100.10','2001:db8:2::10')
$uplink = $mode -in @('add-uplink','remove-uplink','withdraw-uplink-v6')
$addresses = @('192.0.2.10','2001:db8:1::10')
$prefixes = @('198.51.100.10/32','2001:db8:2::10/128')
if ($uplink) {
    $addresses = @('198.51.100.11','2001:db8:2::11')
    $prefixes = @('198.51.100.10/31','2001:db8:2::10/127')
}
if ($inspectAWG) {
    $deadline = [DateTime]::UtcNow.AddSeconds(12)
    do {
        $ready = @(Get-NetIPAddress -InterfaceIndex $index -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -in $addresses -and $_.AddressState -eq 'Preferred' })
        if ($ready.Count -eq 2) { break }
        Start-Sleep -Milliseconds 200
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($ready.Count -ne 2) { throw 'AWG addresses did not become ready' }
}
if ($mode -eq 'withdraw-uplink-v6') {
    $addresses = @()
    $prefixes = @($prefixes[1])
}
if ($mode -in @('remove','remove-uplink','withdraw-uplink-v6')) {
    $failures = @()
    foreach ($prefix in $prefixes) {
        try {
            Get-NetRoute -InterfaceIndex $index -DestinationPrefix $prefix -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
                Remove-NetRoute -Confirm:$false
        } catch { $failures += $_ }
    }
    foreach ($address in $addresses) {
        try {
            Get-NetIPAddress -InterfaceIndex $index -IPAddress $address -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
                Remove-NetIPAddress -Confirm:$false
        } catch { $failures += $_ }
    }
    if (Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop |
        Where-Object { $_.InterfaceIndex -eq $index -and $_.DestinationPrefix -in $prefixes }) {
        throw 'A test route remains on the temporary interface'
    }
    if (Get-NetIPAddress -PolicyStore ActiveStore -ErrorAction Stop |
        Where-Object { $_.InterfaceIndex -eq $index -and $_.IPAddress -in $addresses }) {
        throw 'A test address remains on the temporary interface'
    }
    if ($failures.Count) { throw ($failures -join [Environment]::NewLine) }
    exit 0
}
if ($mode -in @('add','add-uplink')) {
    foreach ($address in $addresses + $targets) {
        if (Get-NetIPAddress -IPAddress $address -ErrorAction SilentlyContinue) { throw 'Reserved address already in use' }
    }
    foreach ($prefix in $prefixes) {
        if (Get-NetRoute -DestinationPrefix $prefix -ErrorAction SilentlyContinue) { throw 'Reserved route already in use' }
    }
    New-NetIPAddress -InterfaceIndex $index -IPAddress $addresses[0] -PrefixLength 32 -PolicyStore ActiveStore | Out-Null
    New-NetIPAddress -InterfaceIndex $index -IPAddress $addresses[1] -PrefixLength 128 -PolicyStore ActiveStore | Out-Null
    New-NetRoute -InterfaceIndex $index -DestinationPrefix $prefixes[0] -NextHop '0.0.0.0' -PolicyStore ActiveStore | Out-Null
    New-NetRoute -InterfaceIndex $index -DestinationPrefix $prefixes[1] -NextHop '::' -PolicyStore ActiveStore | Out-Null
} elseif ($mode -eq 'minimum-mtu') {
    foreach ($family in @('IPv4','IPv6')) {
        Set-NetIPInterface -InterfaceIndex $index -AddressFamily $family -NlMtuBytes 1280 -PolicyStore ActiveStore
    }
} elseif ($mode -ne 'verify-primary') {
    throw 'Unknown operation'
}
if ($uplink) { exit 0 }
foreach ($target in $targets) {
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    do {
        $best = @(Find-NetRoute -RemoteIPAddress $target -ErrorAction SilentlyContinue)
        $onAdapter = $best.Count -ge 2 -and @($best | Where-Object { $_.InterfaceIndex -ne $index }).Count -eq 0
        if ($onAdapter) { break }
        Start-Sleep -Milliseconds 200
    } while ([DateTime]::UtcNow -lt $deadline)
    if (!$onAdapter) { throw "Route to $target did not resolve to the primary Wintun interface" }
}
