// VPS Desk — Copyright (c) 2026 MiKoChanCCC (https://github.com/MiKoChanCCC)
// Repository: https://github.com/MiKoChanCCC/vps-desk

use crate::intel::ip_lookup::{detect_local_public_ip as probe_local_ip, lookup_ip};
use crate::models::{
    ConnectOutcome, ConnectRequest, DeployLogEvent, DeployStepRequest, HotspotStatus,
    IpIntelligence, MagpieConnectionMode, MagpieInfo, RdpLaunchOutcome, RdpPreferences,
    SavedProfileView, ServerInfo, ServerProfile, WireGuardConfig, WireGuardInfo, WorkAccountInfo,
};
use crate::rdp::launcher::{cleanup_windows_rdp_credential, launch_remote_desktop};
use crate::rdp::terminal::launch_ssh_terminal;
use crate::ssh::jobs::watch_job;
use crate::ssh::session::{ConnectSessionResult, SshSession};
use crate::ssh::tunnel::{
    probe_http_gateway, probe_rdp_handshake, MagpieTunnel, RdpTunnel, DEFAULT_MAGPIE_LOCAL_PORT,
};
use crate::store::profiles::ProfileStore;
use crate::store::secrets::{KeyringSecretStore, SecretStore};
use crate::store::trust::HostTrustStore;
use crate::wireguard::{
    ensure_local_wireguard_installed, generate_default_passphrase, get_status as wg_get_status,
    start_hotspot as wg_start_hotspot, stop_hotspot as wg_stop_hotspot,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::{AppHandle, Emitter, State};
use tokio::sync::Mutex;

pub struct ActiveConnection {
    pub profile_id: String,
    pub session: Arc<SshSession>,
    pub tunnel: Option<RdpTunnel>,
    pub magpie_tunnel: Option<MagpieTunnel>,
    pub observed_egress_ip: String,
}

pub struct AppState {
    pub data_dir: PathBuf,
    pub profiles: ProfileStore,
    pub trust: HostTrustStore,
    pub secrets: KeyringSecretStore,
    pub active: Mutex<Option<ActiveConnection>>,
    pub tunnel_lock: Mutex<()>,
    pub tunnel_active: AtomicBool,
    pub magpie_tunnel_lock: Mutex<()>,
    pub magpie_tunnel_active: AtomicBool,
    pub hotspot_lock: Mutex<()>,
}

impl AppState {
    pub fn new(data_dir: PathBuf) -> Self {
        Self {
            profiles: ProfileStore::new(data_dir.clone()),
            trust: HostTrustStore::new(data_dir.clone()),
            secrets: KeyringSecretStore,
            data_dir,
            active: Mutex::new(None),
            tunnel_lock: Mutex::new(()),
            tunnel_active: AtomicBool::new(false),
            magpie_tunnel_lock: Mutex::new(()),
            magpie_tunnel_active: AtomicBool::new(false),
            hotspot_lock: Mutex::new(()),
        }
    }

    pub fn has_active_tunnel_sync(&self) -> bool {
        self.tunnel_active.load(Ordering::SeqCst)
            || self.magpie_tunnel_active.load(Ordering::SeqCst)
    }

    pub async fn teardown_active(&self) {
        let prev = self.active.lock().await.take();
        self.tunnel_active.store(false, Ordering::SeqCst);
        self.magpie_tunnel_active.store(false, Ordering::SeqCst);
        cleanup_windows_rdp_credential();
        if let Some(mut conn) = prev {
            if let Some(tunnel) = conn.tunnel.take() {
                tunnel.stop();
            }
            if let Some(tunnel) = conn.magpie_tunnel.take() {
                tunnel.stop();
            }
            conn.session.disconnect().await;
        }
    }
}

pub fn build_profile_id(host: &str, port: u16, username: &str) -> String {
    let seed = format!("{}:{}:{}", host.trim().to_ascii_lowercase(), port, username.trim());
    let digest = Sha256::digest(seed.as_bytes());
    hex::encode(&digest[..8])
}

pub fn validate_connect_request(req: &ConnectRequest) -> Result<(), String> {
    if req.host.trim().is_empty() {
        return Err("请填写服务器 IP 或主机地址。".into());
    }
    if req.port == 0 {
        return Err("SSH 端口必须在 1 到 65535 之间。".into());
    }
    if req.username.trim().is_empty() {
        return Err("请填写 SSH 登录用户名。".into());
    }
    if !req.use_saved_password && req.password.is_empty() {
        return Err("请填写 SSH 登录密码。".into());
    }
    Ok(())
}

#[tauri::command]
pub async fn list_profiles(state: State<'_, AppState>) -> Result<Vec<SavedProfileView>, String> {
    let profiles = state.profiles.list()?;
    let mut views = Vec::with_capacity(profiles.len());
    for p in profiles {
        let has_saved = state
            .secrets
            .get_ssh_password(&p.id)
            .ok()
            .flatten()
            .is_some();
        views.push(SavedProfileView {
            id: p.id,
            host: p.host,
            port: p.port,
            username: p.username,
            note: p.note,
            has_saved_password: has_saved,
        });
    }
    Ok(views)
}

#[tauri::command]
pub async fn delete_profile(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let _ = state.secrets.delete_ssh_password(&id);
    state.profiles.delete(&id)
}

#[tauri::command]
pub async fn confirm_host_key(
    state: State<'_, AppState>,
    host: String,
    port: u16,
    fingerprint: String,
) -> Result<(), String> {
    state.trust.record(&host, port, &fingerprint)
}

#[tauri::command]
pub async fn has_active_rdp_tunnel(state: State<'_, AppState>) -> Result<bool, String> {
    Ok(state.has_active_tunnel_sync())
}

#[tauri::command]
pub async fn connect_server(
    state: State<'_, AppState>,
    req: ConnectRequest,
) -> Result<ConnectOutcome, String> {
    validate_connect_request(&req)?;
    let host = req.host.trim().to_string();
    let username = req.username.trim().to_string();
    let profile_id = build_profile_id(&host, req.port, &username);

    let password = if req.use_saved_password && req.password.is_empty() {
        state
            .secrets
            .get_ssh_password(&profile_id)?
            .ok_or_else(|| "本机钥匙串中未找到该服务器的已保存密码，请手动输入密码。".to_string())?
    } else {
        req.password.clone()
    };

    match SshSession::connect(&host, req.port, &username, &password, state.trust.clone()).await? {
        ConnectSessionResult::NeedsTrust(challenge) => Ok(ConnectOutcome::NeedsTrust { challenge }),
        ConnectSessionResult::Connected(session) => {
            // Tear down any previous single-active connection cleanly
            state.teardown_active().await;

            let session = Arc::new(session);
            let mut server = session.inspect().await?;
            let egress = session.egress_probe().await.unwrap_or_default();
            server.observed_egress_ip = egress.clone();
            server.ingress_ip = host.clone();

            let profile = ServerProfile {
                id: profile_id.clone(),
                host,
                port: req.port,
                username,
                note: req.note.trim().to_string(),
            };
            let _ = state.profiles.upsert(profile);
            if req.remember_password {
                let _ = state.secrets.set_ssh_password(&profile_id, &password);
            }

            *state.active.lock().await = Some(ActiveConnection {
                profile_id: profile_id.clone(),
                session,
                tunnel: None,
                magpie_tunnel: None,
                observed_egress_ip: egress,
            });
            Ok(ConnectOutcome::Connected { profile_id, server })
        }
    }
}

#[tauri::command]
pub async fn disconnect_server(state: State<'_, AppState>) -> Result<(), String> {
    state.teardown_active().await;
    Ok(())
}

async fn current_session(state: &State<'_, AppState>) -> Result<(Arc<SshSession>, String), String> {
    let guard = state.active.lock().await;
    let conn = guard.as_ref().ok_or_else(|| "尚未连接服务器。".to_string())?;
    Ok((conn.session.clone(), conn.observed_egress_ip.clone()))
}

#[tauri::command]
pub async fn inspect_server(state: State<'_, AppState>) -> Result<ServerInfo, String> {
    let (session, egress) = current_session(&state).await?;
    let mut info = session.inspect().await?;
    info.observed_egress_ip = egress;
    Ok(info)
}

#[tauri::command]
pub async fn probe_egress_ip(state: State<'_, AppState>) -> Result<String, String> {
    let (session, _) = current_session(&state).await?;
    let ip = session.egress_probe().await?;
    if let Some(conn) = state.active.lock().await.as_mut() {
        conn.observed_egress_ip = ip.clone();
    }
    Ok(ip)
}

#[tauri::command]
pub async fn lookup_ip_intel(ip: String) -> Result<IpIntelligence, String> {
    lookup_ip(&ip).await
}

#[tauri::command]
pub async fn detect_local_public_ip() -> Result<String, String> {
    probe_local_ip().await
}

#[tauri::command]
pub async fn start_deploy_step(
    app: AppHandle,
    state: State<'_, AppState>,
    req: DeployStepRequest,
) -> Result<ServerInfo, String> {
    let (session, egress) = current_session(&state).await?;
    let options = match req.step.as_str() {
        "account" => {
            let cfg = req.account.ok_or_else(|| "缺少工作账户配置参数。".to_string())?;
            cfg.validate()?;
            serde_json::to_value(cfg).map_err(|e| e.to_string())?
        }
        "localization" => {
            let cfg = req.locale.ok_or_else(|| "请先确认时区和 Locale 设置。".to_string())?;
            cfg.validate()?;
            serde_json::to_value(cfg).map_err(|e| e.to_string())?
        }
        "desktop" | "chrome" | "claude" => json!({}),
        "magpie" => {
            let cfg = req.magpie.unwrap_or_default();
            let allowed_ips = cfg.validate()?;
            if cfg.mode != MagpieConnectionMode::SshTunnel {
                let mut guard = state.active.lock().await;
                if let Some(conn) = guard.as_mut() {
                    if let Some(stale) = conn.magpie_tunnel.take() {
                        stale.stop();
                    }
                }
                state.magpie_tunnel_active.store(false, Ordering::SeqCst);
            }
            json!({
                "mode": cfg.mode.as_str(),
                "allowedIps": allowed_ips,
                "publicHost": session.host,
            })
        }
        "wireguard" => {
            let cfg = req.wireguard.unwrap_or_default();
            cfg.validate_server()?;
            json!({
                "listenPort": cfg.listen_port,
                "publicHost": session.host,
                "deviceId": crate::wireguard::device_id(&state.data_dir)?,
            })
        }
        other => return Err(format!("不支持的部署步骤：{other}")),
    };

    let job = session.start_background_op(&req.step, options).await?;
    let step_name = req.step.clone();
    let mut info = watch_job(&session, &job.job_id, |line| {
        let _ = app.emit(
            "deploy-log",
            DeployLogEvent {
                step: step_name.clone(),
                line,
            },
        );
    })
    .await?;
    if req.step == "wireguard" {
        let _ = app.emit(
            "deploy-log",
            DeployLogEvent {
                step: step_name.clone(),
                line: "正在检测并自动准备本机 WireGuard 客户端…".into(),
            },
        );
        let data_dir = state.data_dir.clone();
        match tokio::task::spawn_blocking(move || ensure_local_wireguard_installed(&data_dir)).await {
            Ok(Ok(())) => {
                let _ = app.emit(
                    "deploy-log",
                    DeployLogEvent {
                        step: step_name.clone(),
                        line: "本机 WireGuard 客户端已就绪。".into(),
                    },
                );
            }
            Ok(Err(err)) => {
                let _ = app.emit(
                    "deploy-log",
                    DeployLogEvent {
                        step: step_name.clone(),
                        line: format!("提示（本机 WireGuard 自动安装未完成，可稍后手动安装）：{err}"),
                    },
                );
            }
            Err(_) => {}
        }
    }
    info.observed_egress_ip = egress;
    Ok(info)
}

#[tauri::command]
pub async fn resume_job(
    app: AppHandle,
    state: State<'_, AppState>,
    job_id: String,
    step: String,
) -> Result<ServerInfo, String> {
    let (session, egress) = current_session(&state).await?;
    let step_name = step.clone();
    let mut info = watch_job(&session, &job_id, |line| {
        let _ = app.emit(
            "deploy-log",
            DeployLogEvent {
                step: step_name.clone(),
                line,
            },
        );
    })
    .await?;
    info.observed_egress_ip = egress;
    Ok(info)
}

#[tauri::command]
pub async fn get_work_account(state: State<'_, AppState>) -> Result<WorkAccountInfo, String> {
    let (session, _) = current_session(&state).await?;
    session.account_info().await
}

fn enrich_magpie_info(
    mut info: MagpieInfo,
    session: &SshSession,
    active_tunnel_port: Option<u16>,
) -> MagpieInfo {
    let local_port = active_tunnel_port.unwrap_or(DEFAULT_MAGPIE_LOCAL_PORT);
    info.tunnel_active = active_tunnel_port.is_some();
    info.tunnel_port = local_port;
    if info.mode == MagpieConnectionMode::SshTunnel {
        info.gateway_url = format!("http://127.0.0.1:{local_port}");
    }
    let port_flag = if session.port == 22 {
        String::new()
    } else {
        format!(" -p {}", session.port)
    };
    info.ssh_tunnel_command = format!(
        "ssh -N -L {local_port}:127.0.0.1:{} {}@{}{port_flag}",
        info.gateway_port, session.login_username, session.host
    );
    info
}

#[tauri::command]
pub async fn get_magpie_info(state: State<'_, AppState>) -> Result<MagpieInfo, String> {
    let (session, active_port) = {
        let guard = state.active.lock().await;
        let conn = guard.as_ref().ok_or_else(|| "尚未连接服务器。".to_string())?;
        (
            conn.session.clone(),
            conn.magpie_tunnel.as_ref().map(MagpieTunnel::local_port),
        )
    };
    let mut verified_port = active_port;
    if let Some(port) = active_port {
        if probe_http_gateway(port).await.is_err() {
            let mut guard = state.active.lock().await;
            if let Some(conn) = guard.as_mut() {
                if let Some(stale) = conn.magpie_tunnel.take() {
                    stale.stop();
                }
            }
            state.magpie_tunnel_active.store(false, Ordering::SeqCst);
            verified_port = None;
        }
    }
    let info = session.magpie_info().await?;
    Ok(enrich_magpie_info(info, &session, verified_port))
}

#[tauri::command]
pub async fn start_magpie_tunnel(state: State<'_, AppState>) -> Result<MagpieInfo, String> {
    let _guard = state.magpie_tunnel_lock.lock().await;
    let (session, existing_port) = {
        let guard = state.active.lock().await;
        let conn = guard.as_ref().ok_or_else(|| "尚未连接服务器。".to_string())?;
        (
            conn.session.clone(),
            conn.magpie_tunnel.as_ref().map(MagpieTunnel::local_port),
        )
    };
    let info = session.magpie_info().await?;
    if !info.running {
        return Err("VPS 上的 Magpie 容器未在运行，请先完成步骤 6。".into());
    }

    if let Some(port) = existing_port {
        if probe_http_gateway(port).await.is_ok() {
            return Ok(enrich_magpie_info(info, &session, Some(port)));
        }
        let mut guard = state.active.lock().await;
        if let Some(conn) = guard.as_mut() {
            if let Some(stale) = conn.magpie_tunnel.take() {
                stale.stop();
            }
        }
        state.magpie_tunnel_active.store(false, Ordering::SeqCst);
    }

    let tunnel = MagpieTunnel::start(session.clone(), info.gateway_port).await?;
    let port = tunnel.local_port();
    {
        let mut guard = state.active.lock().await;
        if let Some(conn) = guard.as_mut() {
            conn.magpie_tunnel = Some(tunnel);
            state.magpie_tunnel_active.store(true, Ordering::SeqCst);
        } else {
            tunnel.stop();
            return Err("SSH 连接已断开，请重新连接。".into());
        }
    }
    Ok(enrich_magpie_info(info, &session, Some(port)))
}

#[tauri::command]
pub async fn stop_magpie_tunnel(state: State<'_, AppState>) -> Result<MagpieInfo, String> {
    let _guard = state.magpie_tunnel_lock.lock().await;
    let session = {
        let mut guard = state.active.lock().await;
        let conn = guard.as_mut().ok_or_else(|| "尚未连接服务器。".to_string())?;
        if let Some(tunnel) = conn.magpie_tunnel.take() {
            tunnel.stop();
        }
        state.magpie_tunnel_active.store(false, Ordering::SeqCst);
        conn.session.clone()
    };
    let info = session.magpie_info().await?;
    Ok(enrich_magpie_info(info, &session, None))
}

#[tauri::command]
pub async fn get_rdp_preferences(state: State<'_, AppState>) -> Result<RdpPreferences, String> {
    Ok(state.profiles.read_rdp_preferences())
}

#[tauri::command]
pub async fn save_rdp_preferences(
    state: State<'_, AppState>,
    prefs: RdpPreferences,
) -> Result<(), String> {
    state.profiles.save_rdp_preferences(&prefs)
}

fn load_full_wireguard_config(state: &AppState) -> WireGuardConfig {
    let mut cfg = state.profiles.read_wireguard_prefs();
    let pass = state
        .secrets
        .get_hotspot_passphrase()
        .ok()
        .flatten()
        .filter(|p| p.len() >= 8)
        .unwrap_or_else(|| {
            let generated = generate_default_passphrase();
            let _ = state.secrets.set_hotspot_passphrase(&generated);
            generated
        });
    cfg.passphrase = pass;
    cfg
}

#[tauri::command]
pub async fn get_wireguard_config(state: State<'_, AppState>) -> Result<WireGuardConfig, String> {
    Ok(load_full_wireguard_config(&state))
}

#[tauri::command]
pub async fn save_wireguard_config(
    state: State<'_, AppState>,
    cfg: WireGuardConfig,
) -> Result<WireGuardConfig, String> {
    cfg.validate_hotspot()?;
    state.profiles.save_wireguard_prefs(&cfg)?;
    let _ = state.secrets.set_hotspot_passphrase(&cfg.passphrase);
    Ok(cfg)
}

#[tauri::command]
pub async fn get_wireguard_info(state: State<'_, AppState>) -> Result<WireGuardInfo, String> {
    let (session, _) = current_session(&state).await?;
    let device = crate::wireguard::device_id(&state.data_dir)?;
    session.wireguard_info_for_device(&device, false).await
}

#[tauri::command]
pub async fn get_hotspot_status(state: State<'_, AppState>) -> Result<HotspotStatus, String> {
    let cfg = load_full_wireguard_config(&state);
    let data_dir = state.data_dir.clone();
    tokio::task::spawn_blocking(move || wg_get_status(&data_dir, &cfg))
        .await
        .map_err(|e| format!("查询热点状态失败：{e}"))
}

#[tauri::command]
pub async fn start_wireguard_hotspot(
    state: State<'_, AppState>,
    cfg: Option<WireGuardConfig>,
) -> Result<HotspotStatus, String> {
    let _guard = state.hotspot_lock.lock().await;
    let effective_cfg = match cfg {
        Some(c) => {
            c.validate_hotspot()?;
            state.profiles.save_wireguard_prefs(&c)?;
            let _ = state.secrets.set_hotspot_passphrase(&c.passphrase);
            c
        }
        None => load_full_wireguard_config(&state),
    };
    let (session, _) = current_session(&state).await?;
    let device = crate::wireguard::device_id(&state.data_dir)?;
    let egress = session.egress_probe().await?;
    let wg_info = session.wireguard_info_for_device(&device, true).await?;
    if !wg_info.running {
        return Err("VPS 上的 WireGuard 服务未在运行，请先完成步骤 7 配置。".into());
    }
    if wg_info.client_config.is_empty() {
        return Err("未能取得本机独立的 WireGuard 配置。".into());
    }
    if let Some(conn) = state.active.lock().await.as_mut().filter(|c| Arc::ptr_eq(&c.session, &session)) {
        conn.observed_egress_ip = egress.clone();
    } else {
        return Err("服务器连接已切换，请重新启动热点。".into());
    }
    let data_dir = state.data_dir.clone();
    tokio::task::spawn_blocking(move || {
        wg_start_hotspot(&data_dir, &wg_info, &effective_cfg, &egress)
    })
    .await
    .map_err(|e| format!("启动 WireGuard 热点任务异常：{e}"))?
}

#[tauri::command]
pub async fn stop_wireguard_hotspot(state: State<'_, AppState>) -> Result<HotspotStatus, String> {
    let _guard = state.hotspot_lock.lock().await;
    let cfg = load_full_wireguard_config(&state);
    let data_dir = state.data_dir.clone();
    tokio::task::spawn_blocking(move || wg_stop_hotspot(&data_dir, &cfg))
        .await
        .map_err(|e| format!("关闭 WireGuard 热点任务异常：{e}"))?
}

#[tauri::command]
pub async fn open_remote_desktop(state: State<'_, AppState>) -> Result<RdpLaunchOutcome, String> {
    let _tunnel_guard = state.tunnel_lock.lock().await;
    let (session, profile_id, existing_port) = {
        let guard = state.active.lock().await;
        let conn = guard.as_ref().ok_or_else(|| "尚未连接服务器。".to_string())?;
        (
            conn.session.clone(),
            conn.profile_id.clone(),
            conn.tunnel.as_ref().map(RdpTunnel::local_port),
        )
    };

    let info = session.inspect().await?;
    if !info.desktop_ready {
        return Err("请先完成步骤 3（安装虚拟桌面）后再打开远程桌面。".into());
    }
    let creds = session.account_info().await?;

    let mut reusable_port = None;
    if let Some(port) = existing_port {
        if probe_rdp_handshake(port).await.is_ok() {
            reusable_port = Some(port);
        } else {
            let mut guard = state.active.lock().await;
            if let Some(conn) = guard.as_mut() {
                if let Some(stale) = conn.tunnel.take() {
                    stale.stop();
                }
            }
            state.tunnel_active.store(false, Ordering::SeqCst);
        }
    }

    let local_port = if let Some(port) = reusable_port {
        port
    } else {
        let seed = format!(
            "{}:{}|{}|{}",
            session.host, session.port, session.fingerprint, creds.username
        );
        let tunnel = RdpTunnel::start(session.clone(), &seed).await?;
        let port = tunnel.local_port();
        let mut guard = state.active.lock().await;
        if let Some(conn) = guard.as_mut() {
            conn.tunnel = Some(tunnel);
            state.tunnel_active.store(true, Ordering::SeqCst);
        } else {
            tunnel.stop();
            return Err("SSH 连接已断开，请重新连接。".into());
        }
        port
    };

    let prefs = state.profiles.read_rdp_preferences();
    launch_remote_desktop(&state.data_dir, &profile_id, local_port, &creds, &prefs)
}

#[tauri::command]
pub async fn open_ssh_terminal(state: State<'_, AppState>) -> Result<(), String> {
    let (session, _) = current_session(&state).await?;
    let info = session.inspect().await?;
    let target_user = if !info.work_username.is_empty() {
        info.work_username
    } else {
        session.login_username.clone()
    };
    launch_ssh_terminal(&session.host, session.port, &target_user)
}

pub fn validate_external_https_url(url: &str) -> Result<&str, String> {
    let trimmed = url.trim();
    if !trimmed.starts_with("https://")
        || trimmed.len() > 512
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("仅允许打开有效的 HTTPS 链接。".into());
    }
    Ok(trimmed)
}

#[tauri::command]
pub async fn open_external_url(url: String) -> Result<(), String> {
    let clean = validate_external_https_url(&url)?;
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        std::process::Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", clean])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("无法打开默认浏览器：{e}"))?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/usr/bin/open")
            .arg(clean)
            .spawn()
            .map_err(|e| format!("无法打开默认浏览器：{e}"))?;
        Ok(())
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(clean)
            .spawn()
            .map_err(|e| format!("无法打开默认浏览器：{e}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ConnectRequest, RdpPreferences, RdpResizeMode};

    #[test]
    fn validate_connect_request_rejects_empty_host_or_zero_port() {
        let bad_host = ConnectRequest {
            host: "   ".into(),
            port: 22,
            username: "root".into(),
            password: "pw".into(),
            use_saved_password: false,
            remember_password: false,
            note: String::new(),
        };
        assert!(validate_connect_request(&bad_host).is_err());

        let bad_port = ConnectRequest {
            host: "1.2.3.4".into(),
            port: 0,
            username: "root".into(),
            password: "pw".into(),
            use_saved_password: false,
            remember_password: false,
            note: String::new(),
        };
        assert!(validate_connect_request(&bad_port).is_err());
    }

    #[test]
    fn profile_id_is_deterministic_for_host_port_user() {
        let a = build_profile_id("203.0.113.10", 22, "root");
        let b = build_profile_id("203.0.113.10", 22, "root");
        let c = build_profile_id("203.0.113.10", 2222, "root");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn app_state_validates_rdp_preferences_before_saving() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(dir.path().to_path_buf());
        let bad = RdpPreferences {
            width: 300,
            height: 200,
            resize_mode: RdpResizeMode::Original,
            fullscreen: false,
        };
        assert!(state.profiles.save_rdp_preferences(&bad).is_err());
        assert!(!state.has_active_tunnel_sync());
    }

    #[test]
    fn validate_external_https_url_allows_clean_https_and_rejects_other_schemes() {
        assert!(validate_external_https_url("https://www.rainyun.com/MTMxNTY4Mw==_").is_ok());
        assert!(validate_external_https_url("https://github.com/MiKoChanCCC/vps-desk").is_ok());
        assert!(validate_external_https_url("http://example.com").is_err());
        assert!(validate_external_https_url("file:///etc/passwd").is_err());
        assert!(validate_external_https_url("https://example.com/a b").is_err());
    }
}
