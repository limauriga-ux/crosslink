$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$reader = [IO.StreamReader]::new([Console]::OpenStandardInput(), [Text.Encoding]::UTF8)
$owned = $false
$reason = ''
$phase = 'Unavailable'

function Send-State($state, $problem = '') {
    $clients = 0
    $limit = 0
    if ($manager -and ($state -eq 'on' -or $state -eq 'ready')) {
        $limit = $manager.MaxClientCount
        if ($state -eq 'on') { $clients = $manager.ClientCount }
    }
    [Console]::WriteLine((@{state=$state; clients=$clients; limit=$limit; error=$problem} | ConvertTo-Json -Compress))
}

function Await-Operation($operation, $resultType) {
    $task = $asTask.MakeGenericMethod($resultType).Invoke($null, @($operation))
    if (!$task.Wait(20000)) {
        $operation.Cancel()
        throw 'Timeout'
    }
    return $task.Result
}

function Get-Tun {
    # 53 = IF_TYPE_PROP_VIRTUAL (Wintun). A name match alone is insufficient.
    [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object {
        $_.Name -eq $request.interface -and [int]$_.NetworkInterfaceType -eq 53 -and
        $_.OperationalStatus -eq 'Up' -and $_.GetIPProperties().UnicastAddresses.Address.IPAddressToString -contains $request.address
    }
}

try {
    $request = $reader.ReadLine() | ConvertFrom-Json
    if ([Environment]::OSVersion.Version.Build -lt 26100) { throw 'Unsupported' }
    Add-Type -AssemblyName System.Runtime.WindowsRuntime
    $network = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]
    $tether = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]
    $resultType = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]
    $asTask = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
        $_.Name -eq 'AsTask' -and $_.IsGenericMethod -and $_.GetParameters().Count -eq 1 -and
        $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
    }
    $tun = @(Get-Tun)
    if ($tun.Count -ne 1) { throw 'NoTunnel' }
    $id = [guid]$tun[0].Id
    # NLA may publish a newly rebuilt TUN after its address is already up.
    $deadline = [datetime]::UtcNow.AddSeconds(6)
    do {
        $profile = $network::GetConnectionProfiles() | Where-Object {
            $_.NetworkAdapter -and $_.NetworkAdapter.NetworkAdapterId -eq $id -and $_.GetNetworkConnectivityLevel() -ne 'None'
        } | Select-Object -First 1
        if ($profile -or $request.action -ne 'start') { break }
        Start-Sleep -Milliseconds 300
    } while ([datetime]::UtcNow -lt $deadline)
    if (!$profile) { throw 'NoProfile' }
    $cap = $tether::GetTetheringCapabilityFromConnectionProfile($profile)
    if ($cap -ne 'Enabled') { throw $cap.ToString() }
    $manager = $tether::CreateFromConnectionProfile($profile)
    if ($manager.TetheringOperationalState -ne 'Off') { throw 'AlreadyOn' }
    $session = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringSessionAccessPointConfiguration,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]::new()
    if (!(Await-Operation ($session.IsAuthenticationKindSupportedAsync('Wpa2')) ([bool]))) { throw 'WifiUnavailable' }
    if ($request.action -eq 'check') { Send-State 'ready'; return }
    if ($request.action -ne 'start') { throw 'InvalidRequest' }
    $session.Ssid = [string]$request.ssid
    $session.Passphrase = [string]$request.password
    if ($session.Ssid -cne $request.ssid -or $session.Passphrase -cne $request.password) { throw 'InvalidCredentials' }
    $session.Band = 'Auto'
    $session.AuthenticationKind = 'Wpa2'
    $phase = 'StartFailed'
    # The input pipe is our lease. A stop request or a dead GUI closes it.
    $stop = $reader.ReadLineAsync()
    if (!$stop.IsCompleted) {
        $result = Await-Operation ($manager.StartTetheringAsync($session)) $resultType
        if ($result.Status -ne 'Success') { throw $result.Status.ToString() }
        $owned = $true
        while (!$stop.IsCompleted) {
            if ($manager.TetheringOperationalState -eq 'Off') { $owned = $false; break }
            if ($manager.TetheringOperationalState -ne 'On') { throw 'Interrupted' }
            $current = @(Get-Tun)
            if ($current.Count -ne 1 -or [guid]$current[0].Id -ne $id) { throw 'TunnelChanged' }
            Send-State 'on'
            if ($stop.Wait(2000)) { break }
        }
    }
} catch {
    # Never forward raw PowerShell errors or the input document to the UI.
    $reason = $_.Exception.Message
    if ($reason -cnotmatch '^[A-Za-z]+$') { $reason = $phase }
} finally {
    if ($owned) {
        try {
            $result = Await-Operation ($manager.StopTetheringAsync()) $resultType
            if ($result.Status -ne 'Success' -and $manager.TetheringOperationalState -ne 'Off') { $reason = 'StopFailed' }
        } catch { $reason = 'StopFailed' }
    }
    $reader.Dispose()
}
Send-State 'off' $reason
