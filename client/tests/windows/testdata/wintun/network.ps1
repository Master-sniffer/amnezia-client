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
if ($name -notmatch '^AmneziaDirectCI-[0-9]{1,10}-[0-9]{1,19}$') { throw 'Test adapter name required' }
$adapter = Get-NetAdapter -Name $name -IncludeHidden
if ($adapter.Name -cne $name -or $adapter.ifIndex -ne $index) { throw 'Adapter identity mismatch' }
$addresses = @('192.0.2.10','2001:db8:1::10')
$prefixes = @('198.51.100.10/32','2001:db8:2::10/128')
$targets = @('198.51.100.10','2001:db8:2::10')
if ($mode -eq 'remove') {
    foreach ($prefix in $prefixes) {
        Get-NetRoute -InterfaceIndex $index -DestinationPrefix $prefix -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
            Remove-NetRoute -Confirm:$false
    }
    foreach ($address in $addresses) {
        Get-NetIPAddress -InterfaceIndex $index -IPAddress $address -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
            Remove-NetIPAddress -Confirm:$false
    }
    exit 0
}
if ($mode -ne 'add') { throw 'Unknown operation' }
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
foreach ($target in $targets) {
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    do {
        $best = @(Find-NetRoute -RemoteIPAddress $target -ErrorAction SilentlyContinue)
        $onAdapter = $best.Count -ge 2 -and @($best | Where-Object { $_.InterfaceIndex -ne $index }).Count -eq 0
        if ($onAdapter) { break }
        Start-Sleep -Milliseconds 200
    } while ([DateTime]::UtcNow -lt $deadline)
    if (!$onAdapter) { throw "Route to $target did not resolve to the temporary Wintun interface" }
}
