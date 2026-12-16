param([string]$InputPath, [int]$WatchOwner, [string]$WatchId)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$StatePath = Join-Path $PSScriptRoot 'hotspot_state.json'
$LogPath = Join-Path $PSScriptRoot 'last_start.log'
$TunnelName = 'vps-desk-wg'
$WgServiceName = 'WireGuardTunnel$vps-desk-wg'
$ConfPath = Join-Path $PSScriptRoot 'vps-desk-wg.conf'
$DnsServers = @('1.1.1.1', '8.8.8.8')

function Add-Trace($message) {
    try {
        [IO.File]::AppendAllText($LogPath, "$(Get-Date -Format 'HH:mm:ss.fff') $message" + [Environment]::NewLine, $utf8NoBom)
    } catch {}
}

function Save-State {
    $temp = "$StatePath.tmp"
    [IO.File]::WriteAllText($temp, ($state | ConvertTo-Json -Compress -Depth 5), $utf8NoBom)
    if ([IO.File]::Exists($StatePath)) {
        [IO.File]::Replace($temp, $StatePath, "$StatePath.old")
        [IO.File]::Delete("$StatePath.old")
    } else {
        [IO.File]::Move($temp, $StatePath)
    }
}

function Read-State {
    if ([IO.File]::Exists($StatePath)) {
        return ([IO.File]::ReadAllText($StatePath) | ConvertFrom-Json)
    }
}

function Test-FakeAddress([string]$address) {
    return $address -match '^198\.(18|19)\.'
}

function Get-PhysicalDefault {
    $defaults = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' |
        Where-Object { $_.NextHop -ne '0.0.0.0' -and !(Test-FakeAddress $_.NextHop) -and $_.InterfaceAlias -ne $TunnelName } |
        Sort-Object { $_.RouteMetric + $_.InterfaceMetric }
    $physical = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | ForEach-Object ifIndex)
    foreach ($route in $defaults) {
        if ($physical -contains $route.InterfaceIndex) { return $route }
    }
    throw '找不到可直达 VPS 的物理默认网关，请检查本机网络。'
}

function Get-OurRoute {
    if (!$state.route) { return }
    Get-NetRoute -DestinationPrefix "$($state.endpoint)/32" -InterfaceIndex $state.route.index -NextHop $state.route.hop -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
        Where-Object RouteMetric -eq 1
}

function Add-EndpointBypassRoute($physical) {
    $prefix = "$($state.endpoint)/32"
    $existing = @(Get-NetRoute -DestinationPrefix $prefix -ErrorAction SilentlyContinue)
    if ($existing.Count) {
        $best = Find-NetRoute -RemoteIPAddress $state.endpoint | Where-Object DestinationPrefix
        if ($best.InterfaceIndex -ne $physical.InterfaceIndex) {
            throw "VPS 已有冲突的主机路由 $prefix，请先检查该路由。"
        }
        Add-Trace "Reusing existing route $prefix"
        return
    }
    $state.route = @{ index = $physical.InterfaceIndex; hop = $physical.NextHop }
    Save-State
    try {
        New-NetRoute -DestinationPrefix $prefix -InterfaceIndex $physical.InterfaceIndex -NextHop $physical.NextHop -RouteMetric 1 -PolicyStore ActiveStore | Out-Null
    } catch {
        $state.route = $null
        Save-State
        throw
    }
    Add-Trace "Endpoint $prefix via $($physical.InterfaceAlias)"
}

function Get-Addresses([string]$domain, [string]$server) {
    $params = @{ Name = $domain; Type = 'A'; DnsOnly = $true; QuickTimeout = $true }
    if ($server) { $params.Server = $server }
    Resolve-DnsName @params | Where-Object Type -eq 'A' | ForEach-Object IPAddress
}

function Resolve-TunnelEndpoint($request) {
    $address = $request.endpointHost -as [ipaddress]
    if (!$address) {
        $address = Get-Addresses $request.endpointHost |
            Where-Object { !(Test-FakeAddress $_) } | Select-Object -First 1
    }
    if (!$address -or ([ipaddress]$address).AddressFamily -ne 'InterNetwork' -or (Test-FakeAddress $address)) {
        throw 'VPS 入口没有可用的 IPv4 地址，请改用 VPS 的真实 IPv4 地址。'
    }
    # Pin the same address for the /32 route and the peer, even with multiple DNS answers.
    $line = "Endpoint = $($request.endpoint)"
    if (!$request.clientConfig.Contains($line)) { throw 'WireGuard 入口与配置不匹配。' }
    $request.clientConfig = $request.clientConfig.Replace($line, "Endpoint = $($address):$($request.listenPort)")
    return [string]$address
}

function Test-FakeDns {
    $fakeNic = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { (Test-FakeAddress $_.IPAddress) -and $_.AddressState -eq 'Preferred' }
    if ($fakeNic) { return $true }
    try { return [bool](Get-Addresses 'api.ipify.org' | Where-Object { Test-FakeAddress $_ }) }
    catch { return $false }
}

function Get-OurRule {
    Get-DnsClientNrptRule | Where-Object DisplayName -eq "VPS Desk $($state.id)"
}

function Get-PublicAnswers([string]$server) {
    foreach ($domain in 'api.ipify.org','checkip.amazonaws.com') {
        try {
            $answers = @(Get-Addresses $domain $server)
            if ($answers | Where-Object { Test-FakeAddress $_ }) { return }
            if ($answers.Count) { return $answers }
        } catch {}
    }
}

function Set-SessionDns($wgAdapter) {
    $usable = @()
    foreach ($server in $DnsServers) {
        $best = Find-NetRoute -RemoteIPAddress $server | Where-Object DestinationPrefix
        if ($best.InterfaceIndex -eq $wgAdapter.ifIndex -and (Get-PublicAnswers $server)) {
            $usable += $server
        }
    }
    if (!$usable.Count) { throw '隧道内 DNS 均不可用，请检查路由或 VPS 出站 DNS。' }
    if (Get-DnsClientNrptPolicy -Effective | Where-Object { $_.Namespace -contains '.' }) {
        throw '已有全局 DNS 策略，请先检查现有规则。'
    }
    $state.dns = $true
    Save-State
    Add-DnsClientNrptRule -Namespace '.' -NameServers $usable -DisplayName "VPS Desk $($state.id)"
    Clear-DnsClientCache
    $effective = Get-DnsClientNrptPolicy -Effective | Where-Object { $_.Namespace -contains '.' }
    if (!$effective -or ($effective.NameServers -join ',') -ne ($usable -join ',')) {
        throw '未能启用隧道 DNS，请检查系统 DNS 策略。'
    }
    Add-Trace "Session DNS via $($usable -join ', ')"
}

function Test-ProbeResult([string]$response, $expected, $source) {
    $parts = $response.Trim().Split('|')
    return $parts.Count -eq 3 -and $parts[0].Trim() -eq $expected -and $source -contains $parts[1] -and
        $parts[2] -as [ipaddress] -and !(Test-FakeAddress $parts[2])
}

function Test-Egress($wgAdapter, $expected) {
    $source = @(Get-NetIPAddress -InterfaceIndex $wgAdapter.ifIndex -AddressFamily IPv4 | ForEach-Object IPAddress)
    foreach ($domain in 'api.ipify.org','checkip.amazonaws.com') {
        try { $addresses = @(Get-Addresses $domain) } catch { continue }
        if (!$addresses.Count) { continue }
        if ($addresses | Where-Object { Test-FakeAddress $_ }) {
            throw '系统 DNS 仍返回虚拟地址，请检查本机 DNS 策略。'
        }
        $argsList = @('-q','-4','-fsS','--noproxy','*','--connect-timeout','4','--max-time','7','-w','|%{local_ip}|%{remote_ip}',"https://$domain/")
        $output = Join-Path $PSScriptRoot "egress-$($state.id).txt"
        try {
            $probe = Start-Process -FilePath "$env:SystemRoot\System32\curl.exe" -WindowStyle Hidden -PassThru -RedirectStandardOutput $output -ArgumentList $argsList
            if (!$probe.WaitForExit(9000)) {
                $probe.Kill()
                continue
            }
            if ($probe.ExitCode -and $probe.ExitCode -ne 0) { continue }
            $response = [IO.File]::ReadAllText($output)
            if (!(Test-ProbeResult $response $expected $source)) {
                throw "未通过 WireGuard 的 HTTPS 出口校验，预期出口 $expected。"
            }
            $fields = $response.Trim().Split('|')
            Add-Trace "HTTPS OK source=$($fields[1]) remote=$($fields[2]) egress=$expected"
            return
        } finally {
            Remove-Item -LiteralPath $output -Force -ErrorAction SilentlyContinue
        }
    }
    throw '两个 HTTPS 出口探测均未成功。'
}

function Invoke-Native($ExePath, [string[]]$ArgList) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $global:LASTEXITCODE = 0
        $out = (& $ExePath @ArgList 2>&1 | Out-String).Trim()
        return @{ code = $LASTEXITCODE; output = $out }
    } finally {
        $ErrorActionPreference = $prev
    }
}

Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]
$asTaskAction = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction'
})[0]

function Await-WinRT($WinRtTask, $ResultType) {
    $asTask = $asTaskGeneric.MakeGenericMethod($ResultType)
    $netTask = $asTask.Invoke($null, @($WinRtTask))
    if (!$netTask.Wait(10000)) { throw '等待 Windows 热点操作超时。' }
    return $netTask.Result
}

function Await-WinRTAction($WinRtAction) {
    $netTask = $asTaskAction.Invoke($null, @($WinRtAction))
    if (!$netTask.Wait(10000)) { throw '等待 Windows 热点操作超时。' }
}

function Get-TetheringManager {
    $profile = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetInternetConnectionProfile()
    if (-not $profile) {
        $profile = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetConnectionProfiles() |
            Where-Object { $_.GetNetworkConnectivityLevel().ToString() -ne 'None' } |
            Select-Object -First 1
    }
    if (-not $profile) { throw "未检测到可用的本机互联网连接，无法开启移动热点。" }
    return [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]::CreateFromConnectionProfile($profile)
}

function Find-ConnectionProfileByGuid($adapterGuid) {
    $norm = ([string]$adapterGuid).Trim('{}').ToLowerInvariant()
    $profiles = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetConnectionProfiles()
    foreach ($p in $profiles) {
        try {
            $aid = ([string]$p.NetworkAdapter.NetworkAdapterId).Trim('{}').ToLowerInvariant()
            if ($aid -eq $norm) {
                return $p
            }
        } catch {}
    }
    return $null
}

function Get-HotspotAdapter {
    $adapters = @(Get-NetAdapter -IncludeHidden | Where-Object {
        $_.Status -eq 'Up' -and ($_.PnPDeviceID -match '\\vwifimp(_wfd)?\\' -or
            ($_.InterfaceType -eq 71 -and $_.Virtual -and !$_.HardwareInterface) -or
            $_.InterfaceDescription -match 'Wi-Fi Direct Virtual Adapter|Hosted Network')
    })
    if ($state.apGuid) {
        return $adapters | Where-Object { [string]$_.InterfaceGuid -eq $state.apGuid }
    }
    if ($adapters.Count -gt 1) { throw '存在多个活动的虚拟 Wi-Fi 接口，无法确定热点网卡。' }
    return $adapters
}

function New-ProfileManager($profile) {
    $type = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]
    $capability = $type::GetTetheringCapabilityFromConnectionProfile($profile)
    if ($capability.ToString() -ne 'Enabled') {
        throw "此连接无法开启移动热点，请检查无线网卡驱动和系统策略。Windows: $capability"
    }
    return $type::CreateFromConnectionProfile($profile)
}

function Get-ActiveShares {
    $manager = New-Object -ComObject HNetCfg.HNetShare
    foreach ($c in @($manager.EnumEveryConnection)) {
        $cfg = $manager.INetSharingConfigurationForINetConnection.Invoke($c)
        if ($cfg.SharingEnabled) {
            $props = $manager.NetConnectionProps.Invoke($c)
            [pscustomobject]@{ Id = [string]$props.Guid; Kind = $cfg.SharingConnectionType; Config = $cfg }
        }
    }
}

function Disable-SessionShares {
    foreach ($share in @(Get-ActiveShares)) {
        if ($share.Id -and $share.Id -in @($state.wgGuid, $state.apGuid, $state.fallbackGuid)) {
            $share.Config.DisableSharing()
        }
    }
}

function Find-ShareConnections($pubGuid, $pubName, $privGuid, $privName) {
    for ($attempt = 0; $attempt -lt 16; $attempt++) {
        $mgr = New-Object -ComObject HNetCfg.HNetShare
        $pubConn = $null
        $privConn = $null
        foreach ($c in @($mgr.EnumEveryConnection)) {
            try {
                $props = $mgr.NetConnectionProps.Invoke($c)
                if (($pubGuid -and $props.Guid -ieq $pubGuid) -or (-not $pubConn -and $props.Name -eq $pubName)) {
                    $pubConn = $c
                } elseif (($privGuid -and $props.Guid -ieq $privGuid) -or (-not $privConn -and $props.Name -eq $privName)) {
                    $privConn = $c
                }
            } catch {}
        }
        if ($pubConn -and $privConn) {
            return @{ mgr = $mgr; pub = $pubConn; priv = $privConn }
        }
        Start-Sleep -Milliseconds 500
    }
    return $null
}

function Bind-IcsPair($pubGuid, $pubName, $privGuid, $privName, [bool]$privateFirst) {
    $found = Find-ShareConnections $pubGuid $pubName $privGuid $privName
    if (-not $found) {
        throw "未在网络连接共享列表中同时找到 WireGuard 网卡 ($pubName) 与移动热点网卡 ($privName)。"
    }
    $mgr = $found.mgr
    $pubCfg = $mgr.INetSharingConfigurationForINetConnection.Invoke($found.pub)
    $privCfg = $mgr.INetSharingConfigurationForINetConnection.Invoke($found.priv)
    if ($privateFirst) {
        Add-Trace "EnableSharing(1) on Private ($privName)"
        $privCfg.EnableSharing(1)
        Start-Sleep -Milliseconds 300
        Add-Trace "EnableSharing(0) on Public ($pubName)"
        $pubCfg.EnableSharing(0)
    } else {
        Add-Trace "EnableSharing(0) on Public ($pubName)"
        $pubCfg.EnableSharing(0)
        Start-Sleep -Milliseconds 300
        Add-Trace "EnableSharing(1) on Private ($privName)"
        $privCfg.EnableSharing(1)
    }
}

function Get-SessionManager([switch]$Required, [switch]$Starting) {
    $guid = if ($state.fallbackGuid) { $state.fallbackGuid } else { $state.wgGuid }
    if ($guid) {
        $p = Find-ConnectionProfileByGuid $guid
        if ($p) {
            if ($Starting) { return New-ProfileManager $p }
            return [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]::CreateFromConnectionProfile($p)
        }
    }
    if ($Required) { throw '指定的网络连接已消失，请重新启动热点。' }
    return Get-TetheringManager
}

function Start-AccessPoint($tm) {
    $ap = $tm.GetCurrentAccessPointConfiguration()
    if ($ap.Ssid -cne $inputObj.ssid -or $ap.Passphrase -cne $inputObj.passphrase) {
        if (!$state.oldAp) {
            $secure = ConvertTo-SecureString -String $ap.Passphrase -AsPlainText -Force
            $state.oldAp = @{ ssid = $ap.Ssid; secret = (ConvertFrom-SecureString $secure) }
            Save-State
        }
        $ap.Ssid = $inputObj.ssid
        $ap.Passphrase = $inputObj.passphrase
        Await-WinRTAction ($tm.ConfigureAccessPointAsync($ap))
    }
    $state.started = $true
    Save-State
    $result = Await-WinRT ($tm.StartTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
    Add-Trace "StartTetheringAsync $($result.Status)"
    if ($result.Status.ToString() -ne 'Success') { throw "热点启动失败：$($result.Status)" }
    for ($i=0; $i -lt 24; $i++) {
        $adapter = Get-HotspotAdapter
        if ($adapter -and $tm.TetheringOperationalState -eq 'On') {
            $state.apGuid = [string]$adapter.InterfaceGuid
            Save-State
            return $adapter
        }
        Start-Sleep -Milliseconds 350
    }
    throw '移动热点网卡未就绪。'
}

function Stop-AccessPoint($tm) {
    if ($tm.TetheringOperationalState -ne 'Off') {
        $result = Await-WinRT ($tm.StopTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
        if ($tm.TetheringOperationalState -ne 'Off') { throw "热点关闭失败：$($result.Status)" }
    }
}

function Test-DhcpListener($gateway) {
    $listeners = Get-NetUDPEndpoint -LocalPort 67 -ErrorAction SilentlyContinue
    return [bool]($listeners | Where-Object { $_.LocalAddress -in @($gateway, '0.0.0.0') })
}

function Test-ShareBinding {
    $shares = @(Get-ActiveShares)
    if ($shares.Count -and (!( $shares | Where-Object { $_.Id -eq $state.wgGuid -and $_.Kind -eq 0 }) -or
        !( $shares | Where-Object { $_.Id -eq $state.apGuid -and $_.Kind -eq 1 }))) {
        throw '系统共享的实际出口与 WireGuard 不一致。'
    }
    if ($state.fallbackGuid -and !$shares.Count) { throw '未检测到热点共享绑定。' }
    if (!$shares.Count) { Add-Trace 'WinRT profile selected; client forwarding unverified' }
}

function Test-SharedNetwork($adapter, $tm) {
    $binding = Get-NetAdapterBinding -Name $adapter.Name -ComponentID ms_tcpip6 -IncludeHidden
    if ($binding.Enabled) {
        $state.restoreV6 = $true
        Save-State
        $binding | Disable-NetAdapterBinding -Confirm:$false
        Start-Sleep -Milliseconds 700
    }
    for ($i=0; $i -lt 20; $i++) {
        $gateway = Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.AddressState -eq 'Preferred' -and $_.IPAddress -notmatch '^(169\.254\.|0\.)' } |
            Select-Object -First 1
        if ($gateway -and (Test-DhcpListener $gateway.IPAddress)) { break }
        Start-Sleep -Milliseconds 400
    }
    if (!$gateway -or $tm.TetheringOperationalState -ne 'On' -or (Get-Service SharedAccess).Status -ne 'Running') {
        throw '热点未分配有效的 IPv4 网关，或网络共享服务未就绪。'
    }
    if ($i -ge 20) { throw '热点 DHCP 服务未监听 UDP 67，手机无法获取地址。' }
    if ((Get-NetAdapterBinding -Name $adapter.Name -ComponentID ms_tcpip6 -IncludeHidden).Enabled) {
        throw '热点网卡的 IPv6 仍处于启用状态。'
    }
    Test-ShareBinding
    Add-Trace "Hotspot gateway=$($gateway.IPAddress) prefix=$($gateway.PrefixLength) DHCP=ready clients=$($tm.ClientCount)"
    $answers = @(Get-PublicAnswers $gateway.IPAddress)
    if (!$answers.Count -or ($answers | Where-Object { Test-FakeAddress $_ })) {
        throw '热点网关 DNS 未返回可用的公网地址。'
    }
    Add-Trace "Gateway DNS OK $($answers -join ',')"
}

function Restore-Hotspot {
    if (!$state) { return }
    $failures = New-Object 'System.Collections.Generic.List[string]'
    if ($state.started -or $state.oldAp) {
        try {
            $tm = Get-SessionManager
            if ($state.started) {
                Stop-AccessPoint $tm
                $state.started = $false
            }
            if ($state.oldAp) {
                $ap = $tm.GetCurrentAccessPointConfiguration()
                $ap.Ssid = $state.oldAp.ssid
                $secret = ConvertTo-SecureString $state.oldAp.secret
                $ap.Passphrase = [System.Net.NetworkCredential]::new('', $secret).Password
                Await-WinRTAction ($tm.ConfigureAccessPointAsync($ap))
                $state.oldAp = $null
            }
        } catch { $failures.Add("热点 $($_.Exception.Message)") }
    }
    if ($state.fallbackGuid) {
        try { Disable-SessionShares } catch { $failures.Add("共享 $($_.Exception.Message)") }
    }
    if ($state.restoreV6) {
        try {
            $nic = Get-NetAdapter -IncludeHidden | Where-Object { [string]$_.InterfaceGuid -eq $state.apGuid }
            if (!$nic) { throw '未找到原热点网卡' }
            Get-NetAdapterBinding -Name $nic.Name -IncludeHidden -ComponentID ms_tcpip6 | Enable-NetAdapterBinding -Confirm:$false
            $state.restoreV6 = $false
        } catch { $failures.Add("IPv6 $($_.Exception.Message)") }
    }
    if ($state.dns) {
        try {
            Get-OurRule | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }
            if (Get-OurRule) { throw 'DNS 规则残留' }
            $state.dns = $false
        } catch { $failures.Add("DNS $($_.Exception.Message)") }
    }
    if ($state.tunnel) {
        try {
            if (Get-Service -Name $WgServiceName -ErrorAction SilentlyContinue) {
                $null = Invoke-Native $WgExe @('/uninstalltunnelservice', $TunnelName)
                for ($i=0; $i -lt 12; $i++) {
                    if (!(Get-Service -Name $WgServiceName -ErrorAction SilentlyContinue)) { break }
                    Start-Sleep -Milliseconds 250
                }
                if (Get-Service -Name $WgServiceName -ErrorAction SilentlyContinue) {
                    Stop-Service -Name $WgServiceName -Force
                    throw '已停止隧道，服务卸载仍需重试'
                }
            }
            $state.tunnel = $false
        } catch { $failures.Add("WireGuard $($_.Exception.Message)") }
    }
    try {
        Get-OurRoute | Remove-NetRoute -Confirm:$false
        if (Get-OurRoute) { throw '绕行路由残留' }
        $state.route = $null
    } catch { $failures.Add("路由 $($_.Exception.Message)") }
    Clear-DnsClientCache -ErrorAction SilentlyContinue
    if (!$state.tunnel) { Remove-Item -LiteralPath $ConfPath -Force -ErrorAction SilentlyContinue }
    if ($failures.Count) {
        Save-State
        throw ("清理尚未完成，请再次点击关闭：" + ($failures -join '，'))
    }
    [IO.File]::Delete((Join-Path $PSScriptRoot "$($state.id).clients"))
    [IO.File]::Delete($StatePath)
    Add-Trace "Session $($state.id) cleaned"
}

function Start-Session {
    # Require an explicit stop before starting another session.
    if ((Read-State) -or (Get-Service -Name $WgServiceName -ErrorAction SilentlyContinue)) {
        throw '上次热点尚未关闭，请先点击关闭。'
    }
    if ((Get-TetheringManager).TetheringOperationalState -ne 'Off' -or (Get-HotspotAdapter) -or (Get-ActiveShares)) {
        throw '检测到已有移动热点或网络共享，请先关闭现有共享。'
    }
    $physical = Get-PhysicalDefault
    $fakeDns = Test-FakeDns
    Add-Trace "Virtual DNS detected=$fakeDns"
    $endpointIp = Resolve-TunnelEndpoint $inputObj
    $script:state = [pscustomobject]@{
        egress = $inputObj.egress
        id = [guid]::NewGuid().ToString('N')
        endpoint = $endpointIp
        route = $null
        wgGuid = ''
        fallbackGuid = ''
        apGuid = ''
        started = $false
        restoreV6 = $false
        tunnel = $false
        dns = $false
        oldAp = $null
        active = $false
    }
    Save-State
    $watchArgs = @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',('"'+$PSCommandPath+'"'),'-WatchOwner',$PID,'-WatchId',$state.id)
    $monitor = Start-Process -FilePath "$PSHOME\powershell.exe" -ArgumentList $watchArgs -PassThru -WindowStyle Hidden
    $armed = Join-Path $PSScriptRoot "$($state.id).armed"
    for ($i=0; $i -lt 40 -and !(Test-Path -LiteralPath $armed); $i++) { Start-Sleep -Milliseconds 200 }
    if ($monitor.HasExited -or !(Test-Path -LiteralPath $armed)) { throw '网络回滚保护未能启动。' }
    [IO.File]::Delete($armed)

    # Add /32 physical bypass route for VPS Endpoint IP BEFORE starting WireGuard,
    # otherwise AllowedIPs=0.0.0.0/1,128.0.0.0/1 routes WireGuard UDP handshake back into itself (routing loop)!
    Add-EndpointBypassRoute $physical
    # 1. Start WireGuard tunnel service FIRST so Windows registers its ConnectionProfile
    [IO.File]::WriteAllText($ConfPath, $inputObj.clientConfig, $utf8NoBom)
    $state.tunnel = $true
    Save-State
    $install = Invoke-Native $WgExe @('/installtunnelservice', $ConfPath)
    if ($install.code -ne 0) { throw "隧道安装失败，退出码 $($install.code)。" }
    for ($i=0; $i -lt 30; $i++) {
        $wgAdapter = Get-NetAdapter -Name $TunnelName -ErrorAction SilentlyContinue
        if ($wgAdapter.Status -eq 'Up') { break }
        Start-Sleep -Milliseconds 500
    }
    if ($wgAdapter.Status -ne 'Up') { throw 'WireGuard 网卡未就绪。' }
    $state.wgGuid = [string]$wgAdapter.InterfaceGuid
    Save-State
    # Verify real WireGuard UDP handshake BEFORE spinning up hotspot; if no handshake within 6s,
    # roll back immediately so the host PC is never left without internet access.
    $cli = Join-Path (Split-Path -Parent $WgExe) 'wg.exe'
    for ($i=0; $i -lt 12; $i++) {
        $hs = Invoke-Native $cli @('show', $TunnelName, 'latest-handshakes')
        if ($hs.code -eq 0 -and $hs.output -match '\s[1-9][0-9]*\s*$') { break }
        Start-Sleep -Milliseconds 500
    }
    if ($i -ge 12) { throw 'WireGuard 握手超时，请检查 VPS UDP 端口和防火墙。' }
    Add-Trace 'Handshake OK'
    Set-SessionDns $wgAdapter
    Test-Egress $wgAdapter $inputObj.egress

    # Wait briefly for WireGuard ConnectionProfile to appear in WinRT NetworkInformation
    for ($i=0; $i -lt 16; $i++) {
        $profile = Find-ConnectionProfileByGuid $state.wgGuid
        if ($profile) { break }
        Start-Sleep -Milliseconds 400
    }
    $adapter = $null
    if ($profile) {
        try {
            $tm = Get-SessionManager -Required -Starting
            $adapter = Start-AccessPoint $tm
            Test-ShareBinding
        } catch {
            Add-Trace "Direct sharing unavailable: $($_.Exception.Message)"
            if ($state.started) {
                Stop-AccessPoint $tm
                $state.started = $false
                $state.apGuid = ''
                Save-State
            }
            $adapter = $null
        }
    }
    if (!$adapter) {
        # Path B fallback: start Mobile Hotspot from physical internet profile, then bind ICS
        $state.fallbackGuid = [string](Get-NetAdapter -InterfaceIndex $physical.InterfaceIndex).InterfaceGuid
        Save-State
        $tm = Get-SessionManager -Required -Starting
        $adapter = Start-AccessPoint $tm
        Disable-SessionShares
        try {
            Bind-IcsPair $state.wgGuid $wgAdapter.Name $state.apGuid $adapter.Name $false
        } catch {
            Disable-SessionShares
            Bind-IcsPair $state.wgGuid $wgAdapter.Name $state.apGuid $adapter.Name $true
        }
    }
    Test-SharedNetwork $adapter $tm
    Test-Egress $wgAdapter $inputObj.egress
    if ($monitor.HasExited) { throw '网络回滚保护意外退出。' }
    Add-Trace 'Host connectivity and hotspot gateway verified'
}

function Write-ClientStatus($adapter, $tm) {
    $neighbors = @(Get-NetNeighbor -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.State -in @('Reachable','Stale','Delay','Probe') } | ForEach-Object IPAddress)
    $stats = $adapter | Get-NetAdapterStatistics
    $summary = "热点已接入 $($tm.ClientCount) 台设备"
    if ($tm.ClientCount -gt 0) {
        if ($neighbors.Count) { $summary += "，局域网地址 $($neighbors -join ', ')" }
        $summary += "。热点网卡累计接收 $($stats.ReceivedBytes) 字节，发送 $($stats.SentBytes) 字节"
    }
    $summary += '。请在设备上核实实际出口。'
    [IO.File]::WriteAllText((Join-Path $PSScriptRoot "$($state.id).clients"), $summary, $utf8NoBom)
}

function Watch-Session {
    $missing = 0
    $probeFailures = 0
    $nextProbe = (Get-Date).AddSeconds(45)
    while ($true) {
        Start-Sleep -Seconds 4
        $current = Read-State
        if ($current.id -ne $WatchId -or !$current.active) { return }
        if ((Get-Service -Name $WgServiceName -ErrorAction SilentlyContinue).Status -ne 'Running') { return }
        $adapter = Get-HotspotAdapter
        if (!$adapter) {
            $missing++
            if ($missing -ge 3) { return }
            continue
        }
        $missing = 0
        $tm = Get-SessionManager -Required
        if ($tm.TetheringOperationalState -eq 'Off') { return }
        try { Write-ClientStatus $adapter $tm } catch { Add-Trace 'Client statistics unavailable' }
        if ((Get-Date) -lt $nextProbe) { continue }
        $wg = Get-NetAdapter -Name $TunnelName -ErrorAction SilentlyContinue
        if (!$wg -or [string]$wg.InterfaceGuid -ne $state.wgGuid) { return }
        try {
            Test-ShareBinding
            Test-Egress $wg $state.egress
            $probeFailures = 0
            $nextProbe = (Get-Date).AddSeconds(45)
        } catch {
            Add-Trace "Health check: $($_.Exception.Message)"
            $probeFailures++
            if ($probeFailures -ge 2) { return }
            $nextProbe = (Get-Date).AddSeconds(5)
        }
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }

$lock = [Threading.Mutex]::new($false, 'Global\VpsDeskWireGuardHotspot')
function Enter-Control {
    try { return $lock.WaitOne(15000) }
    catch [Threading.AbandonedMutexException] { return $true }
}

if ($WatchOwner) {
    $owner = Get-Process -Id $WatchOwner
    $state = Read-State
    if ($state.id -ne $WatchId) { exit 1 }
    $WgExe = (Get-Command wireguard.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
    if (!$WgExe) { $WgExe = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe' }
    [IO.File]::WriteAllText((Join-Path $PSScriptRoot "$WatchId.armed"), 'ready')
    if (!$owner.WaitForExit(90000)) {
        $owner.Kill()
        $null = $owner.WaitForExit(3000)
    }
    $state = Read-State
    if ($state.id -eq $WatchId -and $state.active) {
        try { Watch-Session } catch { Add-Trace "Monitor stopped: $($_.Exception.Message)" }
    }
    [IO.File]::Delete((Join-Path $PSScriptRoot "$WatchId.clients"))
    if ($state.id -eq $WatchId -and (Enter-Control)) {
        try {
            $state = Read-State
            if ($state.id -eq $WatchId) {
                Add-Trace 'Watchdog restoring interrupted session'
                Restore-Hotspot
            }
        } finally { $lock.ReleaseMutex() }
    }
    exit
}

$inputObj = [IO.File]::ReadAllText($InputPath) | ConvertFrom-Json
[IO.File]::Delete($InputPath)
$WgExe = $inputObj.wireguardExe
$ResultPath = $inputObj.resultPath
$state = $null
$held = Enter-Control
try {
    if (!$held) { throw '其他热点操作尚未完成。' }
    if ($inputObj.action -eq 'start') {
        [IO.File]::WriteAllText($LogPath, '', $utf8NoBom)
        Start-Session
        $result = @{ ok = $true; ssid = $inputObj.ssid; note = "本机出口 $($inputObj.egress) 和热点网关 DNS 已验证。请在手机上确认实际出口。" }
    } elseif ($inputObj.action -eq 'stop') {
        $state = Read-State
        if (!$state -and (Get-Service -Name $WgServiceName -ErrorAction SilentlyContinue)) {
            # Older releases recorded only the endpoint and SSID.
            $state = [pscustomobject]@{
                id = [guid]::NewGuid().ToString('N')
                endpoint = $inputObj.endpointIp
                route = $null
                started = $false
                tunnel = $true
                active = $false
            }
            $manager = Get-TetheringManager
            $state.started = $inputObj.ssid -and $manager.GetCurrentAccessPointConfiguration().Ssid -eq $inputObj.ssid
            if ($state.endpoint) {
                $physical = Get-PhysicalDefault
                $state.route = @{ index = $physical.InterfaceIndex; hop = $physical.NextHop }
            }
            Save-State
        }
        Restore-Hotspot
        $result = @{ ok = $true; note = '热点与 WireGuard 隧道已关闭。' }
    } else { throw '未知热点操作。' }
    [IO.File]::WriteAllText($ResultPath, ($result | ConvertTo-Json -Compress), $utf8NoBom)
    if ($inputObj.action -eq 'start') {
        $state.active = $true
        Save-State
    }
} catch {
    $msg = $_.Exception.Message
    Add-Trace "Failed at $($_.InvocationInfo.ScriptLineNumber): $msg"
    if ($inputObj.action -eq 'start' -and $state) {
        try { Restore-Hotspot } catch { $msg += " $($_.Exception.Message)" }
    }
    [IO.File]::WriteAllText($ResultPath, (@{ ok = $false; error = $msg } | ConvertTo-Json -Compress), $utf8NoBom)
} finally {
    if ($held) { $lock.ReleaseMutex() }
    $lock.Dispose()
}
