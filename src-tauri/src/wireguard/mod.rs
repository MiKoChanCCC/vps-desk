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

pub(crate) fn device_id(data_dir: &Path) -> Result<String, String> {
    // A roaming Windows profile can be used on several physical computers.
    #[cfg(windows)]
    let local = std::env::var_os("APPDATA").zip(std::env::var_os("LOCALAPPDATA"))
        .filter(|(roaming, _)| data_dir.parent() == Some(Path::new(roaming)))
        .and_then(|(_, local)| data_dir.file_name().map(|name| PathBuf::from(local).join(name)));
    #[cfg(windows)]
    let data_dir = local.as_deref().unwrap_or(data_dir);
    let dir = wg_dir(data_dir);
    let path = dir.join("device-id");
    if !path.exists() {
        fs::create_dir_all(&dir).map_err(|e| format!("创建设备目录失败：{e}"))?;
        let id = uuid::Uuid::new_v4().simple().to_string();
        let temp = dir.join(format!("{id}.tmp"));
        fs::write(&temp, id).map_err(|e| format!("写入设备标识失败：{e}"))?;
        // Publish a complete ID once, even if two app instances start concurrently.
        let published = fs::hard_link(&temp, &path);
        let _ = fs::remove_file(temp);
        if let Err(e) = published {
            if e.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(format!("保存设备标识失败：{e}"));
            }
        }
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("读取设备标识失败：{e}"))?;
    uuid::Uuid::parse_str(raw.trim())
        .map(|id| id.simple().to_string())
        .map_err(|_| "WireGuard 设备标识损坏，请恢复原文件。".into())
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
        text.lines().any(|line| {
            line.split_once(':')
                .and_then(|(_, value)| value.split_whitespace().next()) == Some("4")
        })
    }

    pub fn is_hotspot_running() -> bool {
        let script = r#"
try {
  $net = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]
  $wg = Get-NetAdapter -Name 'vps-desk-wg' -ErrorAction SilentlyContinue
  if ($wg) {
    $p = $net::GetConnectionProfiles() | Where-Object {
      $_.NetworkAdapter.NetworkAdapterId -eq [guid]$wg.InterfaceGuid
    } | Select-Object -First 1
  }
  if (!$p) { $p = $net::GetInternetConnectionProfile() }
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
                "    $p = Start-Process -FilePath '{ps}' -Verb RunAs -PassThru -WindowStyle Hidden -ArgumentList $argList; ",
                // Wait for the helper only. Start-Process -Wait includes its session watchdog.
                "    $p.WaitForExit(); exit $p.ExitCode ",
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

    pub(super) const HOTSPOT_PS1: &str = include_str!("hotspot.ps1");

    pub fn client_status(data_dir: &Path) -> Option<String> {
        let dir = wg_dir(data_dir);
        let raw = fs::read(dir.join("hotspot_state.json")).ok()?;
        let state: serde_json::Value = serde_json::from_slice(&raw).ok()?;
        let id = uuid::Uuid::parse_str(state["id"].as_str()?).ok()?;
        fs::read_to_string(dir.join(format!("{}.clients", id.simple()))).ok()
    }

    fn run_hotspot(dir: &Path, mut request: serde_json::Value) -> Result<HelperResult, String> {
        fs::create_dir_all(dir).map_err(|e| format!("创建 WireGuard 目录失败：{e}"))?;
        let id = uuid::Uuid::new_v4().simple().to_string();
        let script = dir.join(format!("{id}.ps1"));
        let input = dir.join(format!("{id}.json"));
        let result = dir.join(format!("{id}.result.json"));
        request["resultPath"] = json!(&result);
        let run = || {
            write_ps1_utf8_bom(&script, HOTSPOT_PS1)?;
            crate::store::atomic_write_json(&input, request.to_string().as_bytes())?;
            run_elevated_powershell(&script, &input, &result)
        };
        let response = run();
        for path in [&input, &script, &result] {
            let _ = fs::remove_file(path);
        }
        response
    }

    pub fn start(
        data_dir: &Path,
        wg_info: &WireGuardInfo,
        cfg: &WireGuardConfig,
        vps_egress_ip: &str,
    ) -> Result<HotspotStatus, String> {
        let wg_exe = ensure_wireguard_installed(data_dir)?;
        let egress = vps_egress_ip.parse::<std::net::Ipv4Addr>()
            .map_err(|_| "请先刷新 VPS 出口 IPv4 地址。")?;
        let res = run_hotspot(&wg_dir(data_dir), json!({
            "action": "start",
            "wireguardExe": wg_exe,
            "clientConfig": wg_info.client_config,
            "endpointHost": wg_info.endpoint_host,
            "endpoint": wg_info.endpoint,
            "listenPort": wg_info.listen_port,
            "egress": egress.to_string(),
            "ssid": cfg.ssid.trim(),
            "passphrase": cfg.passphrase,
        }))?;
        if !res.ok {
            return Err(res.error);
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
            system_sharing: false,
            cleanup_pending: false,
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
        let meta = read_active_meta(data_dir);
        let endpoint = meta.as_ref().and_then(|m| extract_endpoint_ipv4(&m.vps_endpoint));
        let res = run_hotspot(&wg_dir(data_dir), json!({
            "action": "stop",
            "wireguardExe": wg_exe,
            "endpointIp": endpoint,
            "ssid": meta.map(|m| m.ssid),
        }))?;
        if !res.ok {
            return Err(res.error);
        }
        clear_active_meta(data_dir);
        Ok(HotspotStatus {
            active: false,
            system_sharing: false,
            cleanup_pending: false,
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

    const SESSION: &str = "/var/run/vps-desk-wg";
    pub(super) const SCRIPT: &str = include_str!("hotspot-macos.sh");

    pub fn is_tunnel_running() -> bool {
        let Ok(name) = fs::read_to_string(Path::new(SESSION).join("utun")) else {
            return false;
        };
        let name = name.trim();
        name.starts_with("utun") && Command::new("/sbin/ifconfig").arg(name)
            .output().is_ok_and(|r| r.status.success())
    }

    pub fn has_session() -> bool {
        Path::new(SESSION).is_dir()
    }

    fn sharing_bridge() -> Option<String> {
        let out = Command::new("/sbin/ifconfig").arg("-a").output().ok()?;
        super::mac_sharing_bridge(&String::from_utf8_lossy(&out.stdout))
    }

    pub fn is_hotspot_running() -> bool {
        sharing_bridge().is_some()
    }

    fn run_admin(quick: &Path, args: &[&str]) -> Result<(), String> {
        let quote = crate::ssh::session::shell_quote;
        let cmd = format!("/bin/sh -c {} vps-desk {} {}", quote(SCRIPT), quote(&quick.to_string_lossy()),
            args.iter().map(|s| quote(s)).collect::<Vec<_>>().join(" "));
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
        let script = format!("do shell script \"{escaped}\" with administrator privileges");
        let out = Command::new("/usr/bin/osascript").args(["-e", &script]).output()
            .map_err(|e| format!("调用 macOS 管理员授权失败：{e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(())
    }

    pub fn start(
        data_dir: &Path,
        wg_info: &WireGuardInfo,
        cfg: &WireGuardConfig,
        vps_egress_ip: &str,
    ) -> Result<HotspotStatus, String> {
        use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
        use std::os::unix::fs::OpenOptionsExt;
        use std::io::Write;

        let bridge = sharing_bridge().ok_or("请先在系统设置中开启 Wi-Fi 互联网共享，确认只使用一个共享网桥。")?;
        let quick = ensure_wireguard_installed(data_dir)?;
        let client = wg_info.client_address.trim_end_matches("/32").parse::<Ipv4Addr>()
            .map_err(|_| "无效的隧道地址。")?;
        let expected = vps_egress_ip.parse::<Ipv4Addr>().map_err(|_| "VPS 出口 IPv4 无效。")?;
        let endpoint = (wg_info.endpoint_host.as_str(), wg_info.listen_port).to_socket_addrs()
            .map_err(|_| "无法解析 WireGuard 入口。")?
            .find_map(|addr| match addr {
                SocketAddr::V4(v4) if !matches!(v4.ip().octets(), [198, 18 | 19, _, _]) => Some(*v4.ip()),
                _ => None,
            }).ok_or("请使用真实的 IPv4 入口地址。")?;
        let line = format!("Endpoint = {}", wg_info.endpoint);
        if !wg_info.client_config.lines().any(|l| l == line) {
            return Err("WireGuard 入口与配置不匹配。".into());
        }
        let config = wg_info.client_config.replace(&line, &format!("Endpoint = {endpoint}:{}", wg_info.listen_port));
        let stage = std::env::temp_dir().join(format!("{}.conf", uuid::Uuid::new_v4().simple()));
        let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
            .open(&stage).map_err(|e| format!("无法创建临时配置：{e}"))?;
        let result = file.write_all(config.as_bytes()).map_err(|e| e.to_string()).and_then(|_| {
            run_admin(&quick, &["start", &stage.to_string_lossy(), &endpoint.to_string(),
                &client.to_string(), &expected.to_string(), &bridge])
        });
        let _ = fs::remove_file(stage);
        result?;
        let note = format!("已验证隧道出口 {expected} 和 {bridge} 的 NAT 规则。请使用系统共享中的 Wi-Fi 名称和密码，并在手机上验证出口。");
        write_active_meta(data_dir, &ActiveMeta {
            ssid: "macOS 互联网共享".into(), vps_endpoint: wg_info.endpoint.clone(),
            vps_egress_ip: expected.to_string(), platform_note: note.clone(),
        });
        let status = super::get_status(data_dir, cfg);
        if !status.active {
            stop(data_dir, cfg)?;
            return Err("共享或隧道已中断，已清理本次配置。".into());
        }
        Ok(status)
    }

    pub fn stop(data_dir: &Path, cfg: &WireGuardConfig) -> Result<HotspotStatus, String> {
        if has_session() {
            let quick = find_wg_quick().ok_or("请先恢复 wireguard-tools，以便关闭隧道。")?;
            run_admin(&quick, &["stop"])?;
        }
        if is_tunnel_running() || has_session() {
            return Err("仍检测到同名隧道或旧版会话，请检查 WireGuard 状态。".into());
        }
        clear_active_meta(data_dir);
        let mut status = super::get_status(data_dir, cfg);
        status.platform_note = "隧道已关闭。请在系统设置中关闭互联网共享。".into();
        Ok(status)
    }
}

#[cfg(any(target_os = "macos", test))]
fn mac_sharing_bridge(all: &str) -> Option<String> {
    let mut candidates = Vec::new();
    for block in all.split("\nbridge").skip(1) {
        let Some((index, _)) = block.split_once(':') else { continue };
        let Ok(index) = index.parse::<u32>() else { continue };
        let lines: Vec<_> = block.lines().skip(1)
            .take_while(|line| line.starts_with(char::is_whitespace))
            .map(str::trim).collect();
        if lines.contains(&"status: active") && lines.iter().any(|l| l.starts_with("inet "))
            && (index == 100 || lines.iter().any(|l| l.starts_with("member: ap"))) {
            candidates.push(format!("bridge{index}"));
        }
    }
    if candidates.len() == 1 { candidates.pop() } else { None }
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
            system_sharing: false,
            cleanup_pending: false,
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
    #[cfg(windows)]
    let cleanup_pending = (!tunnel || !hotspot) && wg_dir(data_dir).join("hotspot_state.json").is_file();
    #[cfg(target_os = "macos")]
    let cleanup_pending = (!tunnel || !hotspot) && platform::has_session();
    #[cfg(not(any(windows, target_os = "macos")))]
    let cleanup_pending = false;
    let active = tunnel && hotspot;
    let note = meta.as_ref().map(|m| m.platform_note.clone()).unwrap_or_default();
    #[cfg(windows)]
    let note = if active { platform::client_status(data_dir).unwrap_or(note) } else { note };

    HotspotStatus {
        active,
        system_sharing: cfg!(target_os = "macos"),
        wireguard_installed: installed,
        tunnel_running: tunnel,
        cleanup_pending,
        hotspot_running: hotspot,
        ssid: meta
            .as_ref()
            .map(|m| m.ssid.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| cfg.ssid.clone()),
        passphrase: cfg.passphrase.clone(),
        vps_endpoint: meta.as_ref().map(|m| m.vps_endpoint.clone()).unwrap_or_default(),
        vps_egress_ip: meta.as_ref().map(|m| m.vps_egress_ip.clone()).unwrap_or_default(),
        platform_note: if active { note } else { String::new() },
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
    fn mac_bridge_must_be_active_unique_and_have_an_address() {
        let active = "\nbridge101: flags\n\tmember: ap1\n\tinet 192.168.2.1\n\tstatus: active\n";
        assert_eq!(mac_sharing_bridge(active).as_deref(), Some("bridge101"));
        assert_eq!(mac_sharing_bridge(&active.replace("active", "inactive")), None);
        assert_eq!(mac_sharing_bridge(&active.replace("inet ", "inet6 ")), None);
        assert_eq!(mac_sharing_bridge(&format!("{active}{}", active.replace("101", "100"))), None);
    }

    #[test]
    fn device_identity_survives_restart_and_distinguishes_installations() {
        let first = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let id = device_id(first.path()).unwrap();
        assert_eq!(id.len(), 32);
        assert_eq!(id, device_id(first.path()).unwrap());
        assert_ne!(id, device_id(other.path()).unwrap());
    }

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

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_hotspot_script_checks_static_route_and_overrides_sharing_rtable() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("hotspot-macos.sh");
        fs::write(&path, platform::SCRIPT).unwrap();
        let syntax = std::process::Command::new("/bin/sh")
            .args(["-n"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(syntax.status.success(), "{}", String::from_utf8_lossy(&syntax.stderr));

        let harness = r#"
set -eu
FUNCS=$(awk '/^is_static_host_route\(\)/,/^cleanup\(\)/' "$VPS_DESK_TEST_SCRIPT" | sed '$d')
eval "$FUNCS"

route() {
    case "$3" in
        cloned) printf '   route to: 203.0.113.10\n    gateway: 192.0.2.1\n  interface: en0\n      flags: <UP,GATEWAY,HOST,DONE,WASCLONED,IFSCOPE,IFREF,GLOBAL>\n' ;;
        static) printf '   route to: 203.0.113.10\n    gateway: 192.0.2.1\n  interface: en0\n      flags: <UP,GATEWAY,HOST,DONE,STATIC>\n' ;;
        subnet) printf '   route to: 203.0.113.10\n    gateway: 192.0.2.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC>\n' ;;
        both)   printf '   route to: 203.0.113.10\n    gateway: 192.0.2.1\n  interface: en0\n      flags: <UP,GATEWAY,HOST,DONE,WASCLONED,STATIC>\n' ;;
        fail)   return 1 ;;
    esac
}
! is_static_host_route cloned
is_static_host_route static
is_static_host_route static 192.0.2.1
! is_static_host_route static 198.51.100.1
! is_static_host_route subnet
! is_static_host_route both
! is_static_host_route fail

ifconfig() {
    case "$1" in
        bridge100) printf 'bridge100: flags=8a63 mtu 1500\n\tinet 192.168.2.1 netmask 0xffffff00 broadcast 192.168.2.255\n' ;;
        bridge101) printf 'bridge101: flags=8a63 mtu 1500\n\tinet 10.20.30.5 netmask 0xfffffc00 broadcast 10.20.31.255\n' ;;
        badmask)   printf 'badmask: flags=8a63 mtu 1500\n\tinet 10.20.30.5 netmask invalid broadcast 10.20.31.255\n' ;;
        badhex)    printf 'badhex: flags=8a63 mtu 1500\n\tinet 10.20.30.5 netmask 0x123xyz broadcast 10.20.31.255\n' ;;
        emptyhex)  printf 'emptyhex: flags=8a63 mtu 1500\n\tinet 10.20.30.5 netmask 0x broadcast 10.20.31.255\n' ;;
        none)      printf 'none: flags=8a63 mtu 1500\n\tstatus: active\n' ;;
    esac
}
[ "$(iface_ipv4_cidr bridge100)" = "192.168.2.0/24" ]
[ "$(iface_ipv4_cidr bridge101)" = "10.20.28.0/22" ]
! iface_ipv4_cidr badmask
! iface_ipv4_cidr badhex
! iface_ipv4_cidr emptyhex
! iface_ipv4_cidr none

TEST_WG_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_WG_DIR"' EXIT
wg_mode=empty
wg() {
    case "$wg_mode" in
        empty) printf '\n' ;;
        other) printf 'utun4 utun5\n' ;;
        live)  printf 'utun4 utun10\n' ;;
        fail)  return 1 ;;
    esac
}
printf 'utun10\n' > "$TEST_WG_DIR/vps-desk-wg.name"
: > "$TEST_WG_DIR/utun10.sock"
wg_mode=live
! clear_stale_wg_name "$TEST_WG_DIR"
[ -f "$TEST_WG_DIR/vps-desk-wg.name" ]
wg_mode=fail
! clear_stale_wg_name "$TEST_WG_DIR"
[ -f "$TEST_WG_DIR/vps-desk-wg.name" ]
wg_mode=other
clear_stale_wg_name "$TEST_WG_DIR"
[ ! -e "$TEST_WG_DIR/vps-desk-wg.name" ]
[ ! -e "$TEST_WG_DIR/utun10.sock" ]
printf 'utun10/../evil\n' > "$TEST_WG_DIR/vps-desk-wg.name"
wg_mode=empty
! clear_stale_wg_name "$TEST_WG_DIR"
[ -f "$TEST_WG_DIR/vps-desk-wg.name" ]
printf 'utun10\n../evil\n' > "$TEST_WG_DIR/vps-desk-wg.name"
! clear_stale_wg_name "$TEST_WG_DIR"
[ -f "$TEST_WG_DIR/vps-desk-wg.name" ]

wg_job_label=com.vpsdesk.wg
PLIST_OUT="$TEST_WG_DIR/wg.plist"
write_wg_launchd_plist "/opt/homebrew/bin/wg-quick" "/private/var/run/vps-desk-wg/vps-desk-wg.conf" "/private/var/run/vps-desk-wg/wg-quick.log" "/private/var/run/vps-desk-wg/wg.done" > "$PLIST_OUT"
/usr/bin/plutil -lint "$PLIST_OUT" >/dev/null
DECODED_CMD=$(/usr/bin/plutil -extract ProgramArguments.2 raw -o - "$PLIST_OUT")
printf '%s\n' "$DECODED_CMD" | /bin/sh -n
printf '%s\n' "$DECODED_CMD" | grep -Fq "umask 077;"
printf '%s\n' "$DECODED_CMD" | grep -Fq "export PATH="
printf '%s\n' "$DECODED_CMD" | grep -Fq 'mv -f "$4.tmp" "$4"'
awk '/<key>AbandonProcessGroup<\/key>/{getline; if ($0 ~ /<false\/>/) found=1} END{exit !found}' "$PLIST_OUT"
grep -Fq "<string>Interactive</string>" "$PLIST_OUT"
! grep -Fq "EnablePressuredExit" "$PLIST_OUT"
ESCAPED=$(xml_escape 'a&b<c>d')
[ "$ESCAPED" = 'a&amp;b&lt;c&gt;d' ]

launchd_polls=2
sleep() { :; }
launchctl() {
    case "$1" in
        bootout) return 0 ;;
        print)
            if [ "$launchd_polls" -gt 0 ]; then
                launchd_polls=$((launchd_polls - 1))
                return 0
            fi
            return 113
            ;;
    esac
}
bootout_wg_job
[ "$launchd_polls" -eq 0 ]

CLEANUP_FN=$(awk '/^cleanup\(\)/,/^if \[ "\$action" = stop \]/' "$VPS_DESK_TEST_SCRIPT" | sed '$d')
eval "$CLEANUP_FN"
TRACE_LOG="$TEST_WG_DIR/trace.log"
session="$TEST_WG_DIR/session"
conf="$session/vps-desk-wg.conf"
wg_plist="$session/wg.plist"
wg_log="$session/wg-quick.log"
wg_done="$session/wg.done"
anchor=com.apple/vps-desk-wg
quick="$TEST_WG_DIR/mock-wg-quick"
cat <<'MOCK' > "$quick"
#!/bin/sh
echo "wg-quick $*" >> "$TRACE_LOG"
exit 0
MOCK
chmod +x "$quick"
export TRACE_LOG
pfctl() { echo "pfctl $*" >> "$TRACE_LOG"; }
sysctl() { echo "sysctl $*" >> "$TRACE_LOG"; }
launchctl() {
    echo "launchctl $*" >> "$TRACE_LOG"
    case "$1" in
        bootout) return 0 ;;
        print) return 113 ;;
    esac
}

# Case 1: Startup timeout (wg.done missing) boots out LaunchDaemon BEFORE wg-quick down
mkdir -p "$session"
: > "$TRACE_LOG"
: > "$session/pf"
printf '192.168.2.0/24\n' > "$session/bridge_cidr"
printf '42\n' > "$session/token"
: > "$session/up"
: > "$wg_plist"
: > "$wg_log"
: > "$wg_done.tmp"
cleanup
[ ! -d "$session" ]
grep -Fq "pfctl -k 192.168.2.0/24" "$TRACE_LOG"
BOOTOUT_LINE=$(grep -n "^launchctl bootout system/com.vpsdesk.wg$" "$TRACE_LOG" | head -n1 | cut -d: -f1)
DOWN_LINE=$(grep -n "^wg-quick down " "$TRACE_LOG" | head -n1 | cut -d: -f1)
[ -n "$BOOTOUT_LINE" ] && [ -n "$DOWN_LINE" ] && [ "$BOOTOUT_LINE" -lt "$DOWN_LINE" ]

# Case 2: Normal stop (wg.done present) runs wg-quick down BEFORE booting out LaunchDaemon
mkdir -p "$session"
: > "$TRACE_LOG"
: > "$session/pf"
printf '192.168.2.0/24\n' > "$session/bridge_cidr"
printf '42\n' > "$session/token"
: > "$session/up"
printf '0\n' > "$wg_done"
: > "$wg_plist"
: > "$wg_log"
cleanup
[ ! -d "$session" ]
grep -Fq "pfctl -k 192.168.2.0/24" "$TRACE_LOG"
BOOTOUT_LINE=$(grep -n "^launchctl bootout system/com.vpsdesk.wg$" "$TRACE_LOG" | head -n1 | cut -d: -f1)
DOWN_LINE=$(grep -n "^wg-quick down " "$TRACE_LOG" | head -n1 | cut -d: -f1)
[ -n "$BOOTOUT_LINE" ] && [ -n "$DOWN_LINE" ] && [ "$DOWN_LINE" -lt "$BOOTOUT_LINE" ]
"#;
        let out = std::process::Command::new("/bin/sh")
            .env("VPS_DESK_TEST_SCRIPT", &path)
            .args(["-c", harness])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

        assert!(platform::SCRIPT.contains("pfctl -sn 2>/dev/null | grep -Fq 'rdr-anchor \"com.apple/*\"'"));
        assert!(platform::SCRIPT.contains("chown root:wheel \"$wg_plist\""));
        assert!(platform::SCRIPT.contains("scrub in on $bridge inet proto tcp all max-mss $max_mss"));
        assert!(platform::SCRIPT.contains("rdr on $bridge inet proto { udp tcp } from ($bridge:network) to ($bridge) port 53 -> 1.1.1.1 port 53"));
        assert!(platform::SCRIPT.contains("pass in quick on $bridge inet from ($bridge:network) to any flags any keep state rtable $utun_index"));
        assert!(platform::SCRIPT.contains("block return in quick on $bridge inet6 all"));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_hotspot_script_parses_and_rejects_fake_dns_and_wrong_egress() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("hotspot.ps1");
        platform::write_ps1_utf8_bom(&path, platform::HOTSPOT_PS1).unwrap();
        let raw = fs::read(&path).unwrap();
        assert_eq!(&raw[..3], &[0xEF, 0xBB, 0xBF]);
        let cmd = r#"
$ErrorActionPreference = 'Stop'
. $env:VPS_DESK_TEST_SCRIPT
foreach ($address in '198.18.0.1','198.19.255.255') {
    if (!(Test-FakeAddress $address)) { throw 'fake DNS accepted' }
}
foreach ($address in '198.17.0.1','198.20.0.1','1.1.1.1') {
    if (Test-FakeAddress $address) { throw 'false positive' }
}
$good = '192.0.2.1|10.66.66.2|203.0.113.5'
if (!(Test-ProbeResult $good '192.0.2.1' @('10.66.66.2'))) { throw 'valid result rejected' }
foreach ($bad in '','html','192.0.2.2|10.66.66.2|203.0.113.5',
         '192.0.2.1|192.168.1.2|203.0.113.5','192.0.2.1|10.66.66.2|198.18.1.2') {
    if (Test-ProbeResult $bad '192.0.2.1' @('10.66.66.2')) { throw 'invalid result accepted' }
}
$state = [pscustomobject]@{id='abc'; endpoint='192.0.2.1'; route=$null}
function Get-DnsClientNrptRule {
    [pscustomobject]@{DisplayName='VPS Desk abc'}
    [pscustomobject]@{DisplayName='VPS Desk another'}
    [pscustomobject]@{DisplayName='other'}
}
if (@(Get-OurRule).Count -ne 1 -or (Get-OurRule).DisplayName -ne 'VPS Desk abc') {throw 'unrelated DNS policy included'}
function Get-NetRoute {
    param($DestinationPrefix,$InterfaceIndex,$NextHop,$PolicyStore,$ErrorAction)
    if ($DestinationPrefix -ne '192.0.2.1/32' -or $InterfaceIndex -ne 7 -or
        $NextHop -ne '192.0.2.2' -or $PolicyStore -ne 'ActiveStore') {throw 'route scope lost'}
    [pscustomobject]@{RouteMetric=1}
    [pscustomobject]@{RouteMetric=100}
}
if (Get-OurRoute) {throw 'unowned route'}
$state.route = @{index=7;hop='192.0.2.2'}
if (@(Get-OurRoute).Count -ne 1 -or (Get-OurRoute).RouteMetric -ne 1) {throw 'wrong route'}
function Get-Addresses($domain) {
    if ($domain -ne 'vpn.example') { throw 'unexpected DNS lookup' }
    '198.18.0.5','203.0.113.10','203.0.113.11'
}
foreach ($hostName in 'vpn.example','203.0.113.10') {
    $request = [pscustomobject]@{
        endpointHost=$hostName
        endpoint="$($hostName):51200"
        listenPort=51200
        clientConfig="Endpoint = $($hostName):51200"
    }
    if ((Resolve-TunnelEndpoint $request) -ne '203.0.113.10' -or
        $request.clientConfig -ne 'Endpoint = 203.0.113.10:51200') { throw 'peer and route differ' }
}
function Get-Addresses { '198.18.0.1' }
$request.endpointHost = 'vpn.example'
$rejected = $false
try { Resolve-TunnelEndpoint $request } catch { $rejected = $true }
if (!$rejected) { throw 'fake endpoint accepted' }
function Get-NetUDPEndpoint($LocalPort) {
    if ($LocalPort -ne 67) { throw 'wrong DHCP port' }
    [pscustomobject]@{LocalAddress=$listener}
}
foreach ($listener in '0.0.0.0','192.168.137.1') {
    if (!(Test-DhcpListener '192.168.137.1')) { throw 'DHCP listener missed' }
}
$listener='192.168.20.1'
if (Test-DhcpListener '192.168.137.1') { throw 'unrelated DHCP listener accepted' }
function Clear-DnsClientCache {}
$state = [pscustomobject]@{id='old'; route=$null; started=$false; tunnel=$false}
Restore-Hotspot
Save-State
Restore-Hotspot
if (Test-Path -LiteralPath $StatePath) { throw 'stale session left behind' }
function Get-NetAdapter {
    [pscustomobject]@{Status='Up'; InterfaceType=71; Virtual=$true; InterfaceGuid='ap'; InterfaceDescription='Localized'}
}
if ((Get-HotspotAdapter).InterfaceGuid -ne 'ap') { throw 'virtual Wi-Fi missed' }
$state = [pscustomobject]@{wgGuid='wg';apGuid='ap';fallbackGuid='lan'}
function Find-ConnectionProfileByGuid {}
function Get-TetheringManager { throw 'unexpected default profile' }
$rejected=$false
try { Get-SessionManager -Required } catch { $rejected=$_.Exception.Message -ne 'unexpected default profile' }
if (!$rejected) { throw 'lost profile accepted' }
function Get-ActiveShares { [pscustomobject]@{Id='lan';Kind=0} }
$rejected=$false
try { Test-ShareBinding } catch { $rejected=$true }
if (!$rejected) { throw 'wrong sharing profile accepted' }
function Get-ActiveShares {
    [pscustomobject]@{Id='wg';Kind=0}
    [pscustomobject]@{Id='ap';Kind=1}
}
Test-ShareBinding
"#;
        let out = std::process::Command::new("powershell.exe")
            .env("VPS_DESK_TEST_SCRIPT", &path)
            .args(["-NoProfile", "-NonInteractive", "-Command", cmd])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }
}
