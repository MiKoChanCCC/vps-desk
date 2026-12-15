use crate::models::{HotspotStatus, WireGuardConfig, WireGuardInfo};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const WG_TUNNEL_NAME: &str = "vps-desk-wg";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HelperResult {
    ok: bool,
    #[serde(default)]
    error: String,
    #[serde(default)]
    ssid: String,
    #[serde(default)]
    note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ActiveMeta {
    ssid: String,
    vps_endpoint: String,
    vps_egress_ip: String,
    platform_note: String,
}

fn wg_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("wireguard")
}

fn active_meta_path(data_dir: &Path) -> PathBuf {
    wg_dir(data_dir).join("active_meta.json")
}

fn read_active_meta(data_dir: &Path) -> Option<ActiveMeta> {
    let raw = fs::read_to_string(active_meta_path(data_dir)).ok()?;
    serde_json::from_str(&raw).ok()
}

fn write_active_meta(data_dir: &Path, meta: &ActiveMeta) {
    let dir = wg_dir(data_dir);
    let _ = fs::create_dir_all(&dir);
    if let Ok(bytes) = serde_json::to_vec_pretty(meta) {
        let _ = fs::write(active_meta_path(data_dir), bytes);
    }
}

fn clear_active_meta(data_dir: &Path) {
    let _ = fs::remove_file(active_meta_path(data_dir));
}

pub fn generate_default_passphrase() -> String {
    let raw = uuid::Uuid::new_v4().simple().to_string();
    format!("Vps-{}", &raw[..10])
}

pub(crate) fn extract_endpoint_ipv4(endpoint: &str) -> Option<String> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return None;
    }
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next()?
    } else {
        trimmed.split(':').next()?
    };
    let addr: std::net::Ipv4Addr = host.trim().parse().ok()?;
    Some(addr.to_string())
}

#[cfg(target_os = "windows")]
mod platform {
    use super::*;
    use serde_json::json;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x08000000;

    pub fn find_wireguard_exe() -> Option<PathBuf> {
        let candidates = [
            PathBuf::from(r"C:\Program Files\WireGuard\wireguard.exe"),
            PathBuf::from(r"C:\Program Files (x86)\WireGuard\wireguard.exe"),
        ];
        for p in candidates {
            if p.is_file() {
                return Some(p);
            }
        }
        let out = Command::new("where.exe")
            .arg("wireguard.exe")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        if out.status.success() {
            let first = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .map(str::trim)
                .unwrap_or("")
                .to_string();
            if !first.is_empty() {
                let p = PathBuf::from(first);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        None
    }

    pub fn ensure_wireguard_installed(data_dir: &Path) -> Result<PathBuf, String> {
        if let Some(exe) = find_wireguard_exe() {
            return Ok(exe);
        }
        // 1. Prefer built-in winget silent install on Windows 10/11
        let winget_ok = Command::new("winget.exe")
            .args([
                "install",
                "--id",
                "WireGuard.WireGuard",
                "-e",
                "--silent",
                "--accept-package-agreements",
                "--accept-source-agreements",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);

        if winget_ok {
            for _ in 0..10 {
                if let Some(exe) = find_wireguard_exe() {
                    return Ok(exe);
                }
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
        }

        // 2. Fallback: download official WireGuard Windows installer and launch elevated
        let dir = wg_dir(data_dir);
        let _ = fs::create_dir_all(&dir);
        let installer_path = dir.join("wireguard-installer.exe");
        let dl_cmd = format!(
            "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -UseBasicParsing -Uri 'https://download.wireguard.com/windows-client/wireguard-installer.exe' -OutFile '{}'",
            installer_path.to_string_lossy().replace('\'', "''")
        );
        let dl_ok = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &dl_cmd])
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if dl_ok && installer_path.is_file() {
            let run_cmd = format!(
                "$p = Start-Process -FilePath '{}' -Verb RunAs -Wait -PassThru; exit $p.ExitCode",
                installer_path.to_string_lossy().replace('\'', "''")
            );
            let _ = Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", &run_cmd])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let _ = fs::remove_file(&installer_path);
            for _ in 0..10 {
                if let Some(exe) = find_wireguard_exe() {
                    return Ok(exe);
                }
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
        }

        Err("自动安装本机 WireGuard 失败。请手动安装官方客户端（https://www.wireguard.com/install/ 或运行 winget install WireGuard.WireGuard）后重试。".into())
    }

    pub fn is_tunnel_running() -> bool {
        let service_name = format!("WireGuardTunnel${WG_TUNNEL_NAME}");
        let Ok(out) = Command::new("sc.exe")
            .args(["query", &service_name])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        text.contains("RUNNING")
    }

    pub fn is_hotspot_running() -> bool {
        let script = r#"
try {
  $p = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetInternetConnectionProfile()
  if (-not $p) {
    $p = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetConnectionProfiles() |
      Where-Object { $_.GetNetworkConnectivityLevel().ToString() -ne 'None' } |
      Select-Object -First 1
  }
  if (-not $p) { Write-Output 'OFF'; exit 0 }
  $m = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]::CreateFromConnectionProfile($p)
  if ($m.TetheringOperationalState -eq 'On') { Write-Output 'ON' } else { Write-Output 'OFF' }
} catch {
  Write-Output 'OFF'
}
"#;
        let Ok(out) = Command::new(powershell_exe_path())
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        else {
            return false;
        };
        String::from_utf8_lossy(&out.stdout).trim() == "ON"
    }

    fn powershell_exe_path() -> PathBuf {
        if let Ok(root) = std::env::var("SystemRoot") {
            let full = PathBuf::from(root)
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe");
            if full.is_file() {
                return full;
            }
        }
        PathBuf::from("powershell.exe")
    }

    pub(super) fn write_ps1_utf8_bom(path: &Path, content: &str) -> Result<(), String> {
        // Windows PowerShell 5.1 parses UTF-8 .ps1 files without BOM using the system ANSI code page (e.g. GBK),
        // which breaks Chinese string literals before line 1 executes. Always write UTF-8 with BOM.
        let mut bytes = Vec::with_capacity(3 + content.len());
        bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
        bytes.extend_from_slice(content.as_bytes());
        fs::write(path, bytes).map_err(|e| format!("写入 PowerShell 脚本失败：{e}"))
    }

    fn run_elevated_powershell(
        script_path: &Path,
        input_path: &Path,
        result_path: &Path,
    ) -> Result<HelperResult, String> {
        let _ = fs::remove_file(result_path);
        let ps_exe = powershell_exe_path();
        let ps_exe_esc = ps_exe.to_string_lossy().replace('\'', "''");
        let script_esc = script_path.to_string_lossy().replace('\'', "''");
        let input_esc = input_path.to_string_lossy().replace('\'', "''");
        let ps_launcher = format!(
            concat!(
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; ",
                "$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); ",
                "try {{ ",
                "  if ($isAdmin) {{ ",
                "    & '{ps}' -NoProfile -ExecutionPolicy Bypass -File '{script}' '{input}'; ",
                "    exit $LASTEXITCODE ",
                "  }} else {{ ",
                "    $argList = @('-NoProfile','-ExecutionPolicy','Bypass','-File','\"{script}\"','\"{input}\"'); ",
                "    $p = Start-Process -FilePath '{ps}' -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList $argList; ",
                "    exit $p.ExitCode ",
                "  }} ",
                "}} catch {{ ",
                "  $ex = $_.Exception; ",
                "  if (($ex -is [System.ComponentModel.Win32Exception] -and $ex.NativeErrorCode -eq 1223) -or ($ex.InnerException -is [System.ComponentModel.Win32Exception] -and $ex.InnerException.NativeErrorCode -eq 1223)) {{ ",
                "    [Console]::Error.WriteLine('UAC_CANCELED'); exit 1223 ",
                "  }} ",
                "  [Console]::Error.WriteLine($ex.Message); exit 1 ",
                "}}"
            ),
            ps = ps_exe_esc,
            script = script_esc,
            input = input_esc,
        );
        let output = Command::new(&ps_exe)
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps_launcher])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("启动管理员提权脚本失败：{e}"))?;

        let _ = fs::remove_file(input_path);
        let _ = fs::remove_file(script_path);

        if !result_path.is_file() {
            let code = output.status.code().unwrap_or(-1);
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if code == 1223 || stderr.contains("UAC_CANCELED") {
                return Err("已取消管理员权限授权（UAC），请在弹窗中点击「是」以启动热点。".into());
            }
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            if !detail.is_empty() {
                return Err(format!("提权脚本执行失败（退出码 {code}）：{detail}"));
            }
            if !output.status.success() {
                return Err(format!("提权脚本异常退出（退出码 {code}），未能写入执行结果。"));
            }
            return Err("热点控制脚本未返回执行结果，请检查系统权限或重试。".into());
        }
        let raw = fs::read_to_string(result_path)
            .map_err(|e| format!("读取热点执行结果失败：{e}"))?;
        let _ = fs::remove_file(result_path);
        let clean = raw.trim_start_matches('\u{feff}');
        serde_json::from_str::<HelperResult>(clean)
            .map_err(|e| format!("解析热点执行结果失败：{e}"))
    }

    pub(super) const START_PS1: &str = r#"
param([string]$InputPath)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$inputObj = [System.IO.File]::ReadAllText($InputPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
Remove-Item -LiteralPath $InputPath -Force -ErrorAction SilentlyContinue
$ResultPath = $inputObj.resultPath
$LogPath = $inputObj.logPath
$WgExe = $inputObj.wireguardExe
$ConfPath = $inputObj.confPath
$TunnelName = $inputObj.tunnelName
$EndpointIp = $inputObj.endpointIp
$Ssid = $inputObj.ssid
$Passphrase = $inputObj.passphrase
$WgServiceName = "WireGuardTunnel`$$TunnelName"
$script:TraceLines = New-Object System.Collections.Generic.List[string]

function Add-Trace($msg) {
    $line = "$(Get-Date -Format 'HH:mm:ss.fff') $msg"
    $script:TraceLines.Add($line) | Out-Null
    if ($LogPath) {
        try { [System.IO.File]::WriteAllLines($LogPath, $script:TraceLines.ToArray(), $utf8NoBom) } catch {}
    }
}

function Remove-EndpointBypassRoute($epIp) {
    if (-not $epIp) { return }
    try {
        Remove-NetRoute -DestinationPrefix "$epIp/32" -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
    } catch {}
}

function Add-EndpointBypassRoute($epIp) {
    if (-not $epIp) { return }
    Remove-EndpointBypassRoute $epIp
    $routes = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Where-Object {
            $_.InterfaceAlias -ne $TunnelName -and
            $_.NextHop -and $_.NextHop -ne '0.0.0.0' -and
            $_.NextHop -notlike '198.18.*' -and
            $_.InterfaceAlias -notlike '*Tailscale*' -and
            $_.InterfaceAlias -notlike '*WireGuard*' -and
            $_.InterfaceAlias -notlike '*ZeroTier*'
        } | Sort-Object { $_.RouteMetric + $_.InterfaceMetric }
    $phys = $null
    foreach ($r in @($routes)) {
        $ad = Get-NetAdapter -InterfaceIndex $r.InterfaceIndex -ErrorAction SilentlyContinue
        if ($ad -and $ad.Status -eq 'Up' -and $ad.InterfaceDescription -notlike '*Meta*' -and $ad.InterfaceDescription -notlike '*Wintun*' -and $ad.InterfaceDescription -notlike '*TAP-*' -and $ad.InterfaceDescription -notlike '*Tunnel*') {
            $phys = $r
            break
        }
    }
    if (-not $phys) {
        $phys = @($routes) | Select-Object -First 1
    }
    if ($phys) {
        Add-Trace "Adding endpoint bypass route $epIp/32 -> $($phys.NextHop) via $($phys.InterfaceAlias) (ifIndex=$($phys.InterfaceIndex))"
        try {
            New-NetRoute -DestinationPrefix "$epIp/32" -InterfaceIndex $phys.InterfaceIndex -NextHop $phys.NextHop -RouteMetric 1 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
            Add-Trace "Endpoint bypass route added via New-NetRoute"
        } catch {
            Add-Trace "New-NetRoute failed ($($_.Exception.Message)), falling back to route.exe"
            $rRes = Invoke-Native 'route.exe' @('ADD', $epIp, 'MASK', '255.255.255.255', $phys.NextHop, 'METRIC', '1', 'IF', "$($phys.InterfaceIndex)")
            Add-Trace "route.exe ADD exit=$($rRes.code) out=$($rRes.output)"
        }
    } else {
        Add-Trace "Warning: no physical default route found for endpoint bypass ($epIp)"
    }
}

function Write-Result($obj) {
    $json = $obj | ConvertTo-Json -Compress
    [System.IO.File]::WriteAllText($ResultPath, $json, $utf8NoBom)
}

function Disable-Ipv6IfEnabled($adapterName) {
    try {
        $b = Get-NetAdapterBinding -Name $adapterName -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue
        if ($b -and $b.Enabled) {
            Disable-NetAdapterBinding -Name $adapterName -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue | Out-Null
            Start-Sleep -Milliseconds 500
        }
    } catch {}
}

function Clear-AllIcsState {
    try {
        $m = New-Object -ComObject HNetCfg.HNetShare
        foreach ($c in @($m.EnumEveryConnection)) {
            try {
                $cfg = $m.INetSharingConfigurationForINetConnection.Invoke($c)
                if ($cfg.SharingEnabled) { $cfg.DisableSharing() }
            } catch {}
        }
    } catch {}
    try {
        $wmiProps = Get-WmiObject -Namespace 'root\Microsoft\HomeNet' -Class 'HNet_ConnectionProperties' -ErrorAction SilentlyContinue
        foreach ($p in @($wmiProps)) {
            if ($p.IsIcsPublic -or $p.IsIcsPrivate) {
                $p.IsIcsPublic = $false
                $p.IsIcsPrivate = $false
                $p.Put() | Out-Null
            }
        }
    } catch {}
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

function Uninstall-WgTunnelIfPresent {
    $svc = Get-Service -Name $WgServiceName -ErrorAction SilentlyContinue
    if ($svc) {
        $null = Invoke-Native $WgExe @('/uninstalltunnelservice', $TunnelName)
        Start-Sleep -Milliseconds 600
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
    $netTask.Wait(-1) | Out-Null
    return $netTask.Result
}

function Await-WinRTAction($WinRtAction) {
    $netTask = $asTaskAction.Invoke($null, @($WinRtAction))
    $netTask.Wait(-1) | Out-Null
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

$script:TetheringMgr = $null
function Rollback-All {
    try {
        $m = New-Object -ComObject HNetCfg.HNetShare
        foreach ($c in @($m.EnumEveryConnection)) {
            $cfg = $m.INetSharingConfigurationForINetConnection.Invoke($c)
            if ($cfg.SharingEnabled) { $cfg.DisableSharing() }
        }
    } catch {}
    try {
        Uninstall-WgTunnelIfPresent
    } catch {}
    Remove-EndpointBypassRoute $EndpointIp
    try {
        $tm = if ($script:TetheringMgr) { $script:TetheringMgr } else { Get-TetheringManager }
        if ($tm -and $tm.TetheringOperationalState -eq 'On') {
            $null = Await-WinRT ($tm.StopTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
        }
    } catch {}
}

try {
    Add-Trace "Start hotspot flow (tunnel=$TunnelName)"
    # Stop any stale hotspot / WireGuard tunnel cleanly before starting fresh
    try {
        $oldTm = Get-TetheringManager
        if ($oldTm -and $oldTm.TetheringOperationalState -eq 'On') {
            Add-Trace "Stopping existing Mobile Hotspot"
            $null = Await-WinRT ($oldTm.StopTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
            Start-Sleep -Milliseconds 700
        }
    } catch {}
    Uninstall-WgTunnelIfPresent

    # Add /32 physical bypass route for VPS Endpoint IP BEFORE starting WireGuard,
    # otherwise AllowedIPs=0.0.0.0/1,128.0.0.0/1 routes WireGuard UDP handshake back into itself (routing loop)!
    Add-EndpointBypassRoute $EndpointIp

    # 1. Start WireGuard tunnel service FIRST so Windows registers its ConnectionProfile
    Add-Trace "Installing WireGuard tunnel service"
    $installRes = Invoke-Native $WgExe @('/installtunnelservice', $ConfPath)
    if ($installRes.code -ne 0) {
        $detail = if ($installRes.output) { "：$($installRes.output)" } else { "" }
        throw "WireGuard 隧道服务安装失败（退出码 $($installRes.code)）$detail"
    }

    $wgAdapter = $null
    for ($i = 0; $i -lt 30; $i++) {
        $wgAdapter = Get-NetAdapter -Name $TunnelName -ErrorAction SilentlyContinue
        if ($wgAdapter -and $wgAdapter.Status -eq 'Up') { break }
        Start-Sleep -Milliseconds 500
    }
    if (-not $wgAdapter -or $wgAdapter.Status -ne 'Up') {
        throw "WireGuard 虚拟网卡 ($TunnelName) 未能在 15 秒内就绪，请检查 VPS 安全组是否已放行对应 UDP 端口。"
    }
    Add-Trace "WireGuard adapter ready: $($wgAdapter.Name) $($wgAdapter.InterfaceGuid)"

    # Verify real WireGuard UDP handshake BEFORE spinning up hotspot; if no handshake within 6s,
    # roll back immediately so the host PC is never left without internet access.
    $wgCli = Join-Path (Split-Path -Parent $WgExe) 'wg.exe'
    $handshakeOk = $false
    if (Test-Path -LiteralPath $wgCli) {
        Add-Trace "Probing WireGuard UDP handshake (up to 6s)"
        for ($i = 0; $i -lt 12; $i++) {
            $hsRes = Invoke-Native $wgCli @('show', $TunnelName, 'latest-handshakes')
            if ($hsRes.code -eq 0 -and $hsRes.output -match '\s([1-9][0-9]*)\s*$') {
                $handshakeOk = $true
                Add-Trace "WireGuard handshake succeeded: $($hsRes.output)"
                break
            }
            Start-Sleep -Milliseconds 500
        }
        if (-not $handshakeOk) {
            $txRes = Invoke-Native $wgCli @('show', $TunnelName, 'transfer')
            Add-Trace "WireGuard handshake timed out. transfer=$($txRes.output)"
            throw "未收到 VPS 的 WireGuard UDP 握手响应，已自动回滚以恢复本机网络。请检查：1）VPS 云厂商外部防火墙/安全组是否已放行对应 UDP 端口；2）国内宽带跨境可能阻断原生 WireGuard UDP 51820，可在「热点设置」尝试更换高位端口（如 45000）并重新应用，或先关闭本机代理软件的 TUN 模式后重试。"
        }
    }

    # Wait briefly for WireGuard ConnectionProfile to appear in WinRT NetworkInformation
    $wgProfile = $null
    for ($i = 0; $i -lt 16; $i++) {
        $candidate = Find-ConnectionProfileByGuid $wgAdapter.InterfaceGuid
        if ($candidate) {
            $wgProfile = $candidate
            $lvl = $candidate.GetNetworkConnectivityLevel().ToString()
            Add-Trace "Found WireGuard WinRT profile: $($candidate.ProfileName) (Level=$lvl)"
            if ($lvl -eq 'InternetAccess') { break }
        }
        Start-Sleep -Milliseconds 500
    }

    $tm = $null
    $usedNativeWgHotspot = $false
    if ($wgProfile) {
        try {
            Add-Trace "Path A: Creating Mobile Hotspot directly from WireGuard WinRT profile ($($wgProfile.ProfileName))"
            $tm = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]::CreateFromConnectionProfile($wgProfile)
            $script:TetheringMgr = $tm
            $apCfg = $tm.GetCurrentAccessPointConfiguration()
            if ($Ssid) { $apCfg.Ssid = $Ssid }
            if ($Passphrase) { $apCfg.Passphrase = $Passphrase }
            Await-WinRTAction ($tm.ConfigureAccessPointAsync($apCfg))
            $startRes = Await-WinRT ($tm.StartTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
            Add-Trace "Path A StartTetheringAsync result: $($startRes.Status) $($startRes.AdditionalErrorMessage)"
            if ($startRes.Status.ToString() -eq 'Success') {
                $usedNativeWgHotspot = $true
            }
        } catch {
            Add-Trace "Path A failed: $($_.Exception.Message)"
        }
    } else {
        Add-Trace "WireGuard WinRT profile not registered within timeout; falling back to Path B (ICS)"
    }

    $hotspotAdapter = $null
    if ($usedNativeWgHotspot) {
        for ($i = 0; $i -lt 24; $i++) {
            $hotspotAdapter = Get-NetAdapter | Where-Object {
                ($_.InterfaceDescription -like '*Wi-Fi Direct Virtual Adapter*' -or $_.InterfaceDescription -like '*Hosted Network*') -and $_.Status -eq 'Up'
            } | Select-Object -First 1
            if ($hotspotAdapter) { break }
            Start-Sleep -Milliseconds 500
        }
        if ($hotspotAdapter) {
            Add-Trace "Path A hotspot adapter ready: $($hotspotAdapter.Name) $($hotspotAdapter.InterfaceGuid)"
            Disable-Ipv6IfEnabled $hotspotAdapter.Name
        }
    } else {
        # Path B fallback: start Mobile Hotspot from physical internet profile, then bind ICS
        Add-Trace "Path B: Starting Mobile Hotspot from default internet profile"
        $tm = Get-TetheringManager
        $script:TetheringMgr = $tm
        if ($tm.TetheringOperationalState -eq 'On') {
            $null = Await-WinRT ($tm.StopTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
            Start-Sleep -Milliseconds 800
        }
        $apCfg = $tm.GetCurrentAccessPointConfiguration()
        if ($Ssid) { $apCfg.Ssid = $Ssid }
        if ($Passphrase) { $apCfg.Passphrase = $Passphrase }
        Await-WinRTAction ($tm.ConfigureAccessPointAsync($apCfg))

        $startRes = Await-WinRT ($tm.StartTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
        if ($startRes.Status.ToString() -ne 'Success') {
            throw "Windows 移动热点启动失败（$($startRes.Status)）：$($startRes.AdditionalErrorMessage)。请确认本机 Wi-Fi 已打开且无线网卡支持移动热点。"
        }

        for ($i = 0; $i -lt 24; $i++) {
            $hotspotAdapter = Get-NetAdapter | Where-Object {
                ($_.InterfaceDescription -like '*Wi-Fi Direct Virtual Adapter*' -or $_.InterfaceDescription -like '*Hosted Network*') -and $_.Status -eq 'Up'
            } | Select-Object -First 1
            if ($hotspotAdapter) { break }
            Start-Sleep -Milliseconds 500
        }
        if (-not $hotspotAdapter) {
            throw "移动热点已开启，但未找到激活的 Wi-Fi Direct 虚拟网卡。"
        }
        Add-Trace "Path B hotspot adapter ready: $($hotspotAdapter.Name) $($hotspotAdapter.InterfaceGuid)"
        Disable-Ipv6IfEnabled $hotspotAdapter.Name

        Add-Trace "Path B: Binding Windows ICS"
        Set-Service -Name SharedAccess -StartupType Automatic -ErrorAction SilentlyContinue
        Start-Service -Name SharedAccess -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 600
        Clear-AllIcsState
        Start-Sleep -Milliseconds 600

        $icsBound = $false
        $icsErrors = New-Object System.Collections.Generic.List[string]
        try {
            Bind-IcsPair $wgAdapter.InterfaceGuid $wgAdapter.Name $hotspotAdapter.InterfaceGuid $hotspotAdapter.Name $true
            $icsBound = $true
        } catch {
            $icsErrors.Add("Private->Public: $($_.Exception.Message)") | Out-Null
            Add-Trace "Path B attempt 1 failed: $($_.Exception.Message)"
        }
        if (-not $icsBound) {
            Clear-AllIcsState
            Start-Sleep -Milliseconds 600
            try {
                Bind-IcsPair $wgAdapter.InterfaceGuid $wgAdapter.Name $hotspotAdapter.InterfaceGuid $hotspotAdapter.Name $false
                $icsBound = $true
            } catch {
                $icsErrors.Add("Public->Private: $($_.Exception.Message)") | Out-Null
                Add-Trace "Path B attempt 2 failed: $($_.Exception.Message)"
            }
        }
        if (-not $icsBound) {
            $joined = $icsErrors -join ' | '
            throw "Windows 网络共享（ICS）绑定失败：$joined。若本机开启了 Clash/Mihomo TUN，请先关闭代理 TUN 模式后重试。"
        }
        Add-Trace "Path B ICS bound successfully"
    }

    $finalCfg = $tm.GetCurrentAccessPointConfiguration()
    $modeDesc = if ($usedNativeWgHotspot) { "Windows 移动热点直连 WireGuard 网卡" } else { "Windows ICS 网络共享" }
    $statusNote = "WireGuard 握手成功，已通过 $modeDesc 将热点流量绑定至 VPS 出口。"
    Add-Trace "SUCCESS: mode=$modeDesc handshakeOk=$handshakeOk ssid=$($finalCfg.Ssid)"
    Write-Result @{
        ok = $true
        ssid = $finalCfg.Ssid
        note = $statusNote
    }
} catch {
    $msg = $_.Exception.Message
    Add-Trace "FAILED: $msg"
    Rollback-All
    Write-Result @{ ok = $false; error = $msg }
}
"#;

    pub(super) const STOP_PS1: &str = r#"
param([string]$InputPath)
$ErrorActionPreference = 'Continue'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$inputObj = [System.IO.File]::ReadAllText($InputPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
Remove-Item -LiteralPath $InputPath -Force -ErrorAction SilentlyContinue
$ResultPath = $inputObj.resultPath
$WgExe = $inputObj.wireguardExe
$TunnelName = $inputObj.tunnelName
$EndpointIp = $inputObj.endpointIp

function Write-Result($obj) {
    $json = $obj | ConvertTo-Json -Compress
    [System.IO.File]::WriteAllText($ResultPath, $json, $utf8NoBom)
}

Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]
function Await-WinRT($WinRtTask, $ResultType) {
    $asTask = $asTaskGeneric.MakeGenericMethod($ResultType)
    $netTask = $asTask.Invoke($null, @($WinRtTask))
    $netTask.Wait(-1) | Out-Null
    return $netTask.Result
}

try {
    try {
        $mgr = New-Object -ComObject HNetCfg.HNetShare
        foreach ($c in @($mgr.EnumEveryConnection)) {
            $cfg = $mgr.INetSharingConfigurationForINetConnection.Invoke($c)
            if ($cfg.SharingEnabled) { $cfg.DisableSharing() }
        }
    } catch {}

    $svcName = "WireGuardTunnel`$$TunnelName"
    if ($WgExe -and (Test-Path -LiteralPath $WgExe) -and (Get-Service -Name $svcName -ErrorAction SilentlyContinue)) {
        & $WgExe /uninstalltunnelservice $TunnelName 2>&1 | Out-Null
        Start-Sleep -Milliseconds 500
    }
    if ($EndpointIp) {
        Remove-NetRoute -DestinationPrefix "$EndpointIp/32" -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
    }

    try {
        $profile = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetInternetConnectionProfile()
        if (-not $profile) {
            $profile = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetConnectionProfiles() |
                Where-Object { $_.GetNetworkConnectivityLevel().ToString() -ne 'None' } |
                Select-Object -First 1
        }
        if ($profile) {
            $tm = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]::CreateFromConnectionProfile($profile)
            if ($tm.TetheringOperationalState -eq 'On') {
                $null = Await-WinRT ($tm.StopTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
            }
        }
    } catch {}
    Write-Result @{ ok = $true; note = "已关闭移动热点与 WireGuard 隧道。" }
} catch {
    Write-Result @{ ok = $false; error = $_.Exception.Message }
}
"#;

    pub fn start(
        data_dir: &Path,
        wg_info: &WireGuardInfo,
        cfg: &WireGuardConfig,
        vps_egress_ip: &str,
    ) -> Result<HotspotStatus, String> {
        let wg_exe = ensure_wireguard_installed(data_dir)?;

        let dir = wg_dir(data_dir);
        fs::create_dir_all(&dir).map_err(|e| format!("创建 WireGuard 目录失败：{e}"))?;
        let conf_path = dir.join(format!("{WG_TUNNEL_NAME}.conf"));
        fs::write(&conf_path, &wg_info.client_config)
            .map_err(|e| format!("写入 WireGuard 配置文件失败：{e}"))?;

        let script_path = dir.join("start_hotspot.ps1");
        let input_path = dir.join("start_input.json");
        let result_path = dir.join("start_result.json");
        let log_path = dir.join("last_start.log");
        write_ps1_utf8_bom(&script_path, START_PS1)
            .map_err(|e| format!("写入热点启动脚本失败：{e}"))?;
        let endpoint_ip = extract_endpoint_ipv4(&wg_info.endpoint).unwrap_or_default();
        let payload = json!({
            "wireguardExe": wg_exe.to_string_lossy(),
            "confPath": conf_path.to_string_lossy(),
            "tunnelName": WG_TUNNEL_NAME,
            "endpointIp": endpoint_ip,
            "ssid": cfg.ssid.trim(),
            "passphrase": cfg.passphrase,
            "resultPath": result_path.to_string_lossy(),
            "logPath": log_path.to_string_lossy(),
        });
        fs::write(&input_path, payload.to_string())
            .map_err(|e| format!("写入热点启动参数失败：{e}"))?;

        let res = run_elevated_powershell(&script_path, &input_path, &result_path)?;
        if !res.ok {
            let _ = fs::remove_file(&conf_path);
            return Err(if res.error.is_empty() {
                "启动 WireGuard 热点失败。".into()
            } else {
                res.error
            });
        }

        let final_ssid = if res.ssid.is_empty() {
            cfg.ssid.trim().to_string()
        } else {
            res.ssid
        };
        let note = if res.note.is_empty() {
            "热点与 WireGuard 隧道均已启动。".into()
        } else {
            res.note
        };
        write_active_meta(
            data_dir,
            &ActiveMeta {
                ssid: final_ssid.clone(),
                vps_endpoint: wg_info.endpoint.clone(),
                vps_egress_ip: vps_egress_ip.to_string(),
                platform_note: note.clone(),
            },
        );
        Ok(HotspotStatus {
            active: true,
            wireguard_installed: true,
            tunnel_running: true,
            hotspot_running: true,
            ssid: final_ssid,
            passphrase: cfg.passphrase.clone(),
            vps_endpoint: wg_info.endpoint.clone(),
            vps_egress_ip: vps_egress_ip.to_string(),
            platform_note: note,
        })
    }

    pub fn stop(data_dir: &Path, cfg: &WireGuardConfig) -> Result<HotspotStatus, String> {
        let wg_exe = find_wireguard_exe();
        let dir = wg_dir(data_dir);
        fs::create_dir_all(&dir).map_err(|e| format!("创建 WireGuard 目录失败：{e}"))?;
        let script_path = dir.join("stop_hotspot.ps1");
        let input_path = dir.join("stop_input.json");
        let result_path = dir.join("stop_result.json");
        write_ps1_utf8_bom(&script_path, STOP_PS1)
            .map_err(|e| format!("写入热点关闭脚本失败：{e}"))?;
        let saved_endpoint_ip = read_active_meta(data_dir)
            .and_then(|m| extract_endpoint_ipv4(&m.vps_endpoint))
            .unwrap_or_default();
        let payload = json!({
            "wireguardExe": wg_exe.as_ref().map(|p| p.to_string_lossy().to_string()).unwrap_or_default(),
            "tunnelName": WG_TUNNEL_NAME,
            "endpointIp": saved_endpoint_ip,
            "resultPath": result_path.to_string_lossy(),
        });
        fs::write(&input_path, payload.to_string())
            .map_err(|e| format!("写入热点关闭参数失败：{e}"))?;

        let res = run_elevated_powershell(&script_path, &input_path, &result_path)?;
        let _ = fs::remove_file(dir.join(format!("{WG_TUNNEL_NAME}.conf")));
        clear_active_meta(data_dir);
        if !res.ok && !res.error.is_empty() {
            return Err(res.error);
        }
        Ok(HotspotStatus {
            active: false,
            wireguard_installed: wg_exe.is_some(),
            tunnel_running: false,
            hotspot_running: false,
            ssid: cfg.ssid.clone(),
            passphrase: cfg.passphrase.clone(),
            vps_endpoint: String::new(),
            vps_egress_ip: String::new(),
            platform_note: "热点与 WireGuard 隧道已关闭。".into(),
        })
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use std::process::Command;

    pub fn find_wg_quick() -> Option<PathBuf> {
        for p in ["/opt/homebrew/bin/wg-quick", "/usr/local/bin/wg-quick"] {
            let path = PathBuf::from(p);
            if path.is_file() {
                return Some(path);
            }
        }
        None
    }

    pub fn find_wireguard_exe() -> Option<PathBuf> {
        find_wg_quick()
    }

    pub fn ensure_wireguard_installed(_data_dir: &Path) -> Result<PathBuf, String> {
        if let Some(p) = find_wg_quick() {
            return Ok(p);
        }
        for brew in ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"] {
            if Path::new(brew).is_file() {
                let ok = Command::new(brew)
                    .args(["install", "wireguard-tools"])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if ok {
                    if let Some(p) = find_wg_quick() {
                        return Ok(p);
                    }
                }
            }
        }
        Err("未检测到 wireguard-tools（且未能通过 Homebrew 自动安装）。请在终端运行 brew install wireguard-tools 后重试。".into())
    }

    pub fn is_tunnel_running() -> bool {
        let Ok(out) = Command::new("ifconfig").output() else {
            return false;
        };
        String::from_utf8_lossy(&out.stdout).contains("10.66.66.2")
    }

    pub fn is_hotspot_running() -> bool {
        let Ok(out) = Command::new("ifconfig").arg("bridge100").output() else {
            return false;
        };
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("status: active")
    }

    fn run_osascript_admin(shell_cmd: &str) -> Result<String, String> {
        let escaped = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!("do shell script \"{escaped}\" with administrator privileges");
        let out = Command::new("osascript")
            .args(["-e", &script])
            .output()
            .map_err(|e| format!("调用 macOS 管理员授权失败：{e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if err.contains("-128") || err.to_lowercase().contains("user canceled") {
                return Err("已取消 macOS 管理员权限授权。".into());
            }
            return Err(if err.is_empty() {
                "管理员授权已取消或执行失败。".into()
            } else {
                err
            });
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    pub fn start(
        data_dir: &Path,
        wg_info: &WireGuardInfo,
        cfg: &WireGuardConfig,
        vps_egress_ip: &str,
    ) -> Result<HotspotStatus, String> {
        let wg_quick = ensure_wireguard_installed(data_dir)?;
        let dir = wg_dir(data_dir);
        fs::create_dir_all(&dir).map_err(|e| format!("创建 WireGuard 目录失败：{e}"))?;
        // Stage config at a space-free path with 0600 permissions because macOS app_data_dir
        // contains "Application Support" which wg-quick may mishandle.
        let staged_conf = PathBuf::from(format!("/tmp/{WG_TUNNEL_NAME}.conf"));
        let staged_pf = PathBuf::from(format!("/tmp/{WG_TUNNEL_NAME}-pf.conf"));
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&staged_conf)
                .map_err(|e| format!("写入 WireGuard 配置文件失败：{e}"))?;
            f.write_all(wg_info.client_config.as_bytes())
                .map_err(|e| format!("写入 WireGuard 配置文件失败：{e}"))?;
        }

        let endpoint_ip = extract_endpoint_ipv4(&wg_info.endpoint).unwrap_or_default();
        let route_add = if endpoint_ip.is_empty() {
            String::new()
        } else {
            format!(
                "GW=$(route -n get default 2>/dev/null | awk '/gateway:/{{print $2; exit}}'); \
                 if [ -n \"$GW\" ]; then route -n delete -host '{endpoint_ip}' >/dev/null 2>&1 || true; route -n add -host '{endpoint_ip}' \"$GW\" >/dev/null 2>&1 || true; fi; "
            )
        };
        let route_del_fail = if endpoint_ip.is_empty() {
            String::new()
        } else {
            format!("route -n delete -host '{endpoint_ip}' >/dev/null 2>&1 || true; ")
        };
        let cmd = format!(
            "export PATH=/opt/homebrew/bin:/usr/local/bin:/usr/sbin:/sbin:/usr/bin:/bin; \
             chmod 600 '{conf}'; \
             '{wg}' down '{conf}' >/dev/null 2>&1 || true; \
             {route_add}\
             '{wg}' up '{conf}'; \
             UTUN=$(ifconfig | awk '/^utun[0-9]+:/{{i=$1; sub(\":\",\"\",i)}} /inet 10\\.66\\.66\\.2 /{{print i; exit}}'); \
             HS_OK=0; \
             if [ -n \"$UTUN\" ] && command -v wg >/dev/null 2>&1; then \
               for _i in 1 2 3 4 5 6 7 8 9 10 11 12; do \
                 if wg show \"$UTUN\" latest-handshakes 2>/dev/null | grep -Eq '[[:space:]][1-9][0-9]*$'; then HS_OK=1; break; fi; \
                 sleep 0.5; \
               done; \
               if [ \"$HS_OK\" -ne 1 ]; then \
                 '{wg}' down '{conf}' >/dev/null 2>&1 || true; \
                 {route_del_fail}\
                 echo 'HANDSHAKE_TIMEOUT' >&2; exit 2; \
               fi; \
             fi; \
             sysctl -w net.inet.ip.forwarding=1 >/dev/null; \
             if [ -n \"$UTUN\" ]; then \
               BRIDGE_NET='192.168.2.0/24'; \
               if ifconfig bridge100 >/dev/null 2>&1; then BRIDGE_NET='bridge100:network'; fi; \
               printf 'nat on %s inet from %s to any -> (%s)\\npass all\\n' \"$UTUN\" \"$BRIDGE_NET\" \"$UTUN\" > '{pf}'; \
               pfctl -f '{pf}' >/dev/null 2>&1 || true; \
               pfctl -e >/dev/null 2>&1 || true; \
             fi",
            wg = wg_quick.to_string_lossy(),
            conf = staged_conf.to_string_lossy(),
            pf = staged_pf.to_string_lossy(),
            route_add = route_add,
            route_del_fail = route_del_fail,
        );
        run_osascript_admin(&cmd).map_err(|err| {
            if err.contains("HANDSHAKE_TIMEOUT") {
                "未收到 VPS 的 WireGuard UDP 握手响应，已自动回滚以恢复本机网络。请确认云厂商安全组已放行对应 UDP 端口，或更换高位 UDP 端口（如 45000）后重试。".to_string()
            } else {
                err
            }
        })?;

        let hotspot_on = is_hotspot_running();
        let note: String = if hotspot_on {
            "macOS WireGuard 隧道与 pf NAT 已就绪，bridge100 互联网共享流量正通过 VPS 出口转发。".into()
        } else {
            "WireGuard 隧道与 pf NAT 已就绪。请在 macOS「系统设置 → 通用 → 共享 → 互联网共享」中打开 Wi-Fi 共享（建议 Mac 通过有线网口/USB 上网）以广播热点。".into()
        };
        write_active_meta(
            data_dir,
            &ActiveMeta {
                ssid: cfg.ssid.clone(),
                vps_endpoint: wg_info.endpoint.clone(),
                vps_egress_ip: vps_egress_ip.to_string(),
                platform_note: note.clone(),
            },
        );
        Ok(HotspotStatus {
            active: true,
            wireguard_installed: true,
            tunnel_running: true,
            hotspot_running: hotspot_on,
            ssid: cfg.ssid.clone(),
            passphrase: cfg.passphrase.clone(),
            vps_endpoint: wg_info.endpoint.clone(),
            vps_egress_ip: vps_egress_ip.to_string(),
            platform_note: note,
        })
    }

    pub fn stop(data_dir: &Path, cfg: &WireGuardConfig) -> Result<HotspotStatus, String> {
        let wg_quick = find_wg_quick();
        let staged_conf = PathBuf::from(format!("/tmp/{WG_TUNNEL_NAME}.conf"));
        let staged_pf = PathBuf::from(format!("/tmp/{WG_TUNNEL_NAME}-pf.conf"));
        let saved_endpoint_ip = read_active_meta(data_dir)
            .and_then(|m| extract_endpoint_ipv4(&m.vps_endpoint))
            .unwrap_or_default();
        let route_del = if saved_endpoint_ip.is_empty() {
            String::new()
        } else {
            format!("route -n delete -host '{saved_endpoint_ip}' >/dev/null 2>&1 || true; ")
        };
        if let Some(ref wg) = wg_quick {
            let cmd = format!(
                "export PATH=/opt/homebrew/bin:/usr/local/bin:/usr/sbin:/sbin:/usr/bin:/bin; \
                 '{wg}' down '{conf}' >/dev/null 2>&1 || true; \
                 {route_del}\
                 pfctl -f /etc/pf.conf >/dev/null 2>&1 || true; \
                 rm -f '{pf}'",
                wg = wg.to_string_lossy(),
                conf = staged_conf.to_string_lossy(),
                pf = staged_pf.to_string_lossy(),
                route_del = route_del,
            );
            let _ = run_osascript_admin(&cmd);
        }
        let _ = fs::remove_file(&staged_conf);
        let _ = fs::remove_file(&staged_pf);
        clear_active_meta(data_dir);
        Ok(HotspotStatus {
            active: false,
            wireguard_installed: wg_quick.is_some(),
            tunnel_running: false,
            hotspot_running: is_hotspot_running(),
            ssid: cfg.ssid.clone(),
            passphrase: cfg.passphrase.clone(),
            vps_endpoint: String::new(),
            vps_egress_ip: String::new(),
            platform_note: "WireGuard 隧道与 NAT 转发已关闭。".into(),
        })
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
mod platform {
    use super::*;
    pub fn find_wireguard_exe() -> Option<PathBuf> {
        None
    }
    pub fn ensure_wireguard_installed(_data_dir: &Path) -> Result<PathBuf, String> {
        Err("当前操作系统不支持自动安装 WireGuard 客户端。".into())
    }

    pub fn is_tunnel_running() -> bool {
        false
    }
    pub fn is_hotspot_running() -> bool {
        false
    }
    pub fn start(
        _data_dir: &Path,
        _wg_info: &WireGuardInfo,
        _cfg: &WireGuardConfig,
        _vps_egress_ip: &str,
    ) -> Result<HotspotStatus, String> {
        Err("当前操作系统不支持本机 WireGuard 热点一键启动。".into())
    }
    pub fn stop(_data_dir: &Path, cfg: &WireGuardConfig) -> Result<HotspotStatus, String> {
        Ok(HotspotStatus {
            active: false,
            wireguard_installed: false,
            tunnel_running: false,
            hotspot_running: false,
            ssid: cfg.ssid.clone(),
            passphrase: cfg.passphrase.clone(),
            vps_endpoint: String::new(),
            vps_egress_ip: String::new(),
            platform_note: String::new(),
        })
    }
}

pub fn get_status(data_dir: &Path, cfg: &WireGuardConfig) -> HotspotStatus {
    let installed = platform::find_wireguard_exe().is_some();
    let tunnel = platform::is_tunnel_running();
    let hotspot = platform::is_hotspot_running();
    let meta = read_active_meta(data_dir);
    #[cfg(target_os = "macos")]
    let active = tunnel;
    #[cfg(not(target_os = "macos"))]
    let active = tunnel && hotspot;

    HotspotStatus {
        active,
        wireguard_installed: installed,
        tunnel_running: tunnel,
        hotspot_running: hotspot,
        ssid: meta
            .as_ref()
            .map(|m| m.ssid.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| cfg.ssid.clone()),
        passphrase: cfg.passphrase.clone(),
        vps_endpoint: meta.as_ref().map(|m| m.vps_endpoint.clone()).unwrap_or_default(),
        vps_egress_ip: meta.as_ref().map(|m| m.vps_egress_ip.clone()).unwrap_or_default(),
        platform_note: meta
            .as_ref()
            .map(|m| m.platform_note.clone())
            .unwrap_or_default(),
    }
}

pub fn ensure_local_wireguard_installed(data_dir: &Path) -> Result<(), String> {
    platform::ensure_wireguard_installed(data_dir).map(|_| ())
}

pub fn start_hotspot(
    data_dir: &Path,
    wg_info: &WireGuardInfo,
    cfg: &WireGuardConfig,
    vps_egress_ip: &str,
) -> Result<HotspotStatus, String> {
    cfg.validate_hotspot()?;
    platform::start(data_dir, wg_info, cfg, vps_egress_ip)
}

pub fn stop_hotspot(data_dir: &Path, cfg: &WireGuardConfig) -> Result<HotspotStatus, String> {
    platform::stop(data_dir, cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_default_passphrase_satisfies_wpa2_constraints() {
        let pass = generate_default_passphrase();
        let cfg = WireGuardConfig {
            listen_port: 51820,
            ssid: "VPS-Desk-Hotspot".into(),
            passphrase: pass,
        };
        assert!(cfg.validate_hotspot().is_ok());
    }

    #[test]
    fn extract_endpoint_ipv4_parses_host_port_and_rejects_invalid() {
        assert_eq!(
            extract_endpoint_ipv4("203.236.144.19:51820").as_deref(),
            Some("203.236.144.19")
        );
        assert_eq!(extract_endpoint_ipv4("203.236.144.19").as_deref(), Some("203.236.144.19"));
        assert_eq!(extract_endpoint_ipv4("example.com:51820"), None);
        assert_eq!(extract_endpoint_ipv4(""), None);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_hotspot_ps1_scripts_have_utf8_bom_and_parse_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        for (name, script) in [("start.ps1", platform::START_PS1), ("stop.ps1", platform::STOP_PS1)] {
            let path = tmp.path().join(name);
            platform::write_ps1_utf8_bom(&path, script).unwrap();
            let raw = fs::read(&path).unwrap();
            assert_eq!(&raw[..3], &[0xEF, 0xBB, 0xBF], "{name} must start with UTF-8 BOM");
            let cmd = format!(
                "$e=$null;$t=$null;$null=[System.Management.Automation.Language.Parser]::ParseFile('{}',[ref]$t,[ref]$e); if ($e.Count -gt 0) {{ $e | ForEach-Object {{ [Console]::Error.WriteLine($_.Message) }}; exit 1 }}",
                path.to_string_lossy().replace('\'', "''")
            );
            let out = std::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", &cmd])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{name} failed PowerShell 5.1 parse: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
