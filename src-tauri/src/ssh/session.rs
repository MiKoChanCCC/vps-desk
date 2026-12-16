use crate::models::{
    HostKeyChallenge, MagpieInfo, RemoteJob, ServerInfo, WireGuardInfo, WorkAccountInfo,
};
use crate::store::trust::{HostTrustStore, TrustOutcome};
use russh::client::{self, Config, Handle};
use russh::keys::ssh_key::HashAlg;
use russh::{Channel, ChannelMsg, Disconnect};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex as AsyncMutex;

const AGENT_PY: &str = include_str!("../../remote/agent.py");

pub enum ConnectSessionResult {
    Connected(SshSession),
    NeedsTrust(HostKeyChallenge),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobPollResult {
    pub lines: Vec<String>,
    pub next_offset: u64,
    pub done: bool,
    pub ok: bool,
    pub error: Option<String>,
}

struct ClientHandler {
    host: String,
    port: u16,
    trust_store: HostTrustStore,
    challenge: Arc<Mutex<Option<HostKeyChallenge>>>,
    accepted_fingerprint: Arc<Mutex<Option<String>>>,
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::ssh_key::PublicKey,
    ) -> Result<bool, Self::Error> {
        let fingerprint = server_public_key.fingerprint(HashAlg::Sha256).to_string();
        match self.trust_store.check(&self.host, self.port, &fingerprint) {
            Ok(TrustOutcome::Trusted) => {
                *self.accepted_fingerprint.lock().unwrap() = Some(fingerprint);
                Ok(true)
            }
            Ok(TrustOutcome::FirstSeen) => {
                *self.challenge.lock().unwrap() = Some(HostKeyChallenge {
                    host: self.host.clone(),
                    port: self.port,
                    fingerprint,
                    previous_fingerprint: None,
                });
                Ok(false)
            }
            Ok(TrustOutcome::Changed { previous, current }) => {
                *self.challenge.lock().unwrap() = Some(HostKeyChallenge {
                    host: self.host.clone(),
                    port: self.port,
                    fingerprint: current,
                    previous_fingerprint: Some(previous),
                });
                Ok(false)
            }
            Err(_) => Ok(false),
        }
    }
}

pub struct SshSession {
    handle: Arc<AsyncMutex<Handle<ClientHandler>>>,
    pub host: String,
    pub port: u16,
    pub login_username: String,
    pub fingerprint: String,
    remote_dir: String,
    sudo_prefix: String,
}

pub enum ChannelEventKind {
    Eof,
    ExitStatus(u32),
    ExitSignal,
    Close,
}

pub fn apply_channel_exit_event(event: ChannelEventKind, exit_status: &mut u32) -> bool {
    match event {
        ChannelEventKind::Eof => false,
        ChannelEventKind::ExitStatus(code) => {
            *exit_status = code;
            false
        }
        ChannelEventKind::ExitSignal => {
            if *exit_status == 0 {
                *exit_status = 1;
            }
            false
        }
        ChannelEventKind::Close => true,
    }
}

pub fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

pub fn validate_ubuntu_os_release(content: &str) -> Result<(), String> {
    let mut map = HashMap::new();
    for line in content.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
        }
    }
    let id = map.get("ID").map(String::as_str).unwrap_or("");
    let version = map.get("VERSION_ID").map(String::as_str).unwrap_or("");
    if id != "ubuntu" {
        return Err(format!("本程序仅支持 Ubuntu 22.04 / 24.04，当前系统为 {id}。"));
    }
    if version != "22.04" && version != "24.04" {
        return Err(format!("本程序仅支持 Ubuntu 22.04 / 24.04，当前版本为 Ubuntu {version}。"));
    }
    Ok(())
}

pub fn extract_vd_result(output: &str) -> Result<Value, String> {
    let line = output
        .lines()
        .rev()
        .find(|l| l.starts_with("VD_RESULT:"))
        .ok_or_else(|| "远端部署模块未返回结构化结果。".to_string())?;
    let payload: Value = serde_json::from_str(&line["VD_RESULT:".len()..])
        .map_err(|e| format!("解析远端结果失败：{e}"))?;
    if let Some(err) = payload.get("__error__").and_then(Value::as_str) {
        return Err(err.to_string());
    }
    Ok(payload)
}

impl SshSession {
    pub async fn connect(
        host: &str,
        port: u16,
        username: &str,
        password: &str,
        trust_store: HostTrustStore,
    ) -> Result<ConnectSessionResult, String> {
        let config = Arc::new(Config {
            inactivity_timeout: Some(Duration::from_secs(120)),
            keepalive_interval: Some(Duration::from_secs(20)),
            keepalive_max: 3,
            ..Default::default()
        });
        let challenge = Arc::new(Mutex::new(None));
        let accepted_fingerprint = Arc::new(Mutex::new(None));
        let handler = ClientHandler {
            host: host.to_string(),
            port,
            trust_store,
            challenge: challenge.clone(),
            accepted_fingerprint: accepted_fingerprint.clone(),
        };

        let connect_fut = client::connect(config, (host, port), handler);
        let mut handle = match tokio::time::timeout(Duration::from_secs(30), connect_fut).await {
            Ok(Ok(h)) => h,
            Ok(Err(e)) => {
                if let Some(ch) = challenge.lock().unwrap().take() {
                    return Ok(ConnectSessionResult::NeedsTrust(ch));
                }
                return Err(format!("SSH 连接失败：{e}"));
            }
            Err(_) => return Err("SSH 连接超时，请检查服务器 IP、端口及网络。".into()),
        };

        let fingerprint = accepted_fingerprint
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_default();

        let auth = handle
            .authenticate_password(username, password)
            .await
            .map_err(|e| format!("SSH 认证失败：{e}"))?;
        if !auth.success() {
            return Err("SSH 用户名或密码错误。".into());
        }

        let handle = Arc::new(AsyncMutex::new(handle));
        let os_release = Self::exec_raw(&handle, "cat /etc/os-release", 15).await?;
        validate_ubuntu_os_release(&os_release.stdout)?;

        let uid_out = Self::exec_raw(&handle, "id -u", 10).await?;
        let sudo_prefix = if uid_out.stdout.trim() == "0" {
            String::new()
        } else {
            let check = Self::exec_raw(&handle, "sudo -n true", 10).await?;
            if check.exit_status != 0 {
                return Err("当前账户不是 root 且未配置免密 sudo，请使用 root 或免密 sudo 账户登录。".into());
            }
            "sudo -n ".to_string()
        };

        let mktemp = Self::exec_raw(&handle, "mktemp -d /tmp/vps-desk.XXXXXXXX", 10).await?;
        if mktemp.exit_status != 0 {
            return Err("无法在服务器上创建临时部署目录。".into());
        }
        let remote_dir = mktemp.stdout.trim().to_string();
        if !remote_dir.starts_with("/tmp/vps-desk.") {
            return Err("服务器返回的临时目录路径异常。".into());
        }
        let _ = Self::exec_raw(&handle, &format!("chmod 700 {}", shell_quote(&remote_dir)), 10).await;

        let session = Self {
            handle,
            host: host.to_string(),
            port,
            login_username: username.to_string(),
            fingerprint,
            remote_dir,
            sudo_prefix,
        };

        session
            .upload_file(&format!("{}/agent.py", session.remote_dir), AGENT_PY.as_bytes(), 0o700)
            .await?;

        Ok(ConnectSessionResult::Connected(session))
    }

    async fn exec_raw(
        handle: &Arc<AsyncMutex<Handle<ClientHandler>>>,
        command: &str,
        timeout_secs: u64,
    ) -> Result<ExecOutput, String> {
        let mut channel = {
            let guard = handle.lock().await;
            guard
                .channel_open_session()
                .await
                .map_err(|e| format!("无法打开 SSH 命令通道：{e}"))?
        };
        channel
            .exec(true, command)
            .await
            .map_err(|e| format!("执行远端命令失败：{e}"))?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_status = 0u32;

        let read_fut = async {
            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                    ChannelMsg::ExtendedData { data, ext } if ext == 1 => stderr.extend_from_slice(&data),
                    ChannelMsg::ExitStatus { exit_status: code } => {
                        apply_channel_exit_event(ChannelEventKind::ExitStatus(code), &mut exit_status);
                    }
                    ChannelMsg::ExitSignal { .. } => {
                        apply_channel_exit_event(ChannelEventKind::ExitSignal, &mut exit_status);
                    }
                    ChannelMsg::Eof => {
                        if apply_channel_exit_event(ChannelEventKind::Eof, &mut exit_status) {
                            break;
                        }
                    }
                    ChannelMsg::Close => {
                        if apply_channel_exit_event(ChannelEventKind::Close, &mut exit_status) {
                            break;
                        }
                    }
                    _ => {}
                }
            }
        };

        tokio::time::timeout(Duration::from_secs(timeout_secs), read_fut)
            .await
            .map_err(|_| "远端命令执行超时。".to_string())?;

        Ok(ExecOutput {
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
            exit_status,
        })
    }

    async fn upload_file(&self, remote_path: &str, bytes: &[u8], mode: u32) -> Result<(), String> {
        let channel = {
            let guard = self.handle.lock().await;
            guard
                .channel_open_session()
                .await
                .map_err(|e| format!("无法打开 SFTP 通道：{e}"))?
        };
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| format!("无法启动 SFTP 子系统：{e}"))?;
        let sftp = SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| format!("SFTP 初始化失败：{e}"))?;

        let mut file = sftp
            .open_with_flags(
                remote_path,
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
            )
            .await
            .map_err(|e| format!("SFTP 创建远端文件失败：{e}"))?;
        file.write_all(bytes)
            .await
            .map_err(|e| format!("SFTP 写入数据失败：{e}"))?;
        file.shutdown()
            .await
            .map_err(|e| format!("SFTP 关闭文件失败：{e}"))?;
        let _ = sftp
            .set_metadata(
                remote_path,
                FileAttributes {
                    permissions: Some(mode),
                    ..Default::default()
                },
            )
            .await;
        let _ = sftp.close().await;
        Ok(())
    }

    async fn request_agent(
        &self,
        op: &str,
        options: Value,
        background: bool,
        timeout_secs: u64,
    ) -> Result<Value, String> {
        let req_path = format!("{}/req-{}.json", self.remote_dir, uuid::Uuid::new_v4().simple());
        let body = serde_json::to_vec(&json!({
            "op": op,
            "options": options,
            "background": background,
        }))
        .map_err(|e| format!("序列化远端请求失败：{e}"))?;

        self.upload_file(&req_path, &body, 0o600).await?;
        let cmd = format!(
            "{}python3 -u {} {}",
            self.sudo_prefix,
            shell_quote(&format!("{}/agent.py", self.remote_dir)),
            shell_quote(&req_path)
        );
        let out = Self::exec_raw(&self.handle, &cmd, timeout_secs).await;
        // Best-effort cleanup if agent failed before unlinking
        let _ = Self::exec_raw(
            &self.handle,
            &format!("{}rm -f -- {}", self.sudo_prefix, shell_quote(&req_path)),
            5,
        )
        .await;

        let out = out?;
        match extract_vd_result(&out.stdout) {
            Ok(val) => Ok(val),
            Err(e) => {
                if !out.stderr.trim().is_empty() && e == "远端部署模块未返回结构化结果。" {
                    Err(format!("远端执行异常：{}", out.stderr.trim()))
                } else {
                    Err(e)
                }
            }
        }
    }

    pub async fn inspect(&self) -> Result<ServerInfo, String> {
        let val = self.request_agent("inspect", json!({}), false, 30).await?;
        let mut info: ServerInfo =
            serde_json::from_value(val).map_err(|e| format!("解析服务器状态失败：{e}"))?;
        info.ingress_ip = self.host.clone();
        Ok(info)
    }

    pub async fn egress_probe(&self) -> Result<String, String> {
        let val = self.request_agent("egress_probe", json!({}), false, 45).await?;
        val.get("ip")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| "服务器未返回有效的出口 IPv4。".to_string())
    }

    pub async fn account_info(&self) -> Result<WorkAccountInfo, String> {
        let val = self.request_agent("account_info", json!({}), false, 15).await?;
        serde_json::from_value(val).map_err(|e| format!("读取工作账户信息失败：{e}"))
    }

    pub async fn magpie_info(&self) -> Result<MagpieInfo, String> {
        let val = self
            .request_agent("magpie_info", json!({ "publicHost": self.host }), false, 15)
            .await?;
        serde_json::from_value(val).map_err(|e| format!("读取 Magpie 配置信息失败：{e}"))
    }

    pub async fn wireguard_info(&self) -> Result<WireGuardInfo, String> {
        self.wireguard_info_for_device("", false).await
    }

    pub async fn wireguard_info_for_device(&self, device: &str, register: bool) -> Result<WireGuardInfo, String> {
        let val = self
            .request_agent("wireguard_info", json!({
                "publicHost": self.host, "deviceId": device, "register": register
            }), false, 35)
            .await?;
        serde_json::from_value(val).map_err(|e| format!("读取 WireGuard 配置信息失败：{e}"))
    }

    pub async fn start_background_op(&self, op: &str, options: Value) -> Result<RemoteJob, String> {
        let val = self.request_agent(op, options, true, 30).await?;
        serde_json::from_value(val).map_err(|e| format!("启动后台部署任务失败：{e}"))
    }

    pub async fn poll_job(&self, job_id: &str, offset: u64) -> Result<JobPollResult, String> {
        let val = self
            .request_agent("job_poll", json!({ "jobId": job_id, "offset": offset }), false, 15)
            .await?;
        serde_json::from_value(val).map_err(|e| format!("读取后台任务进度失败：{e}"))
    }

    pub async fn open_direct_tcpip(
        &self,
        dest_host: &str,
        dest_port: u16,
        origin_host: &str,
        origin_port: u16,
    ) -> Result<Channel<client::Msg>, String> {
        let guard = self.handle.lock().await;
        guard
            .channel_open_direct_tcpip(dest_host, dest_port as u32, origin_host, origin_port as u32)
            .await
            .map_err(|e| format!("建立 SSH 端口转发通道失败：{e}"))
    }

    pub async fn disconnect(&self) {
        let _ = Self::exec_raw(
            &self.handle,
            &format!("{}rm -rf -- {}", self.sudo_prefix, shell_quote(&self.remote_dir)),
            5,
        )
        .await;
        let guard = self.handle.lock().await;
        let _ = guard
            .disconnect(Disconnect::ByApplication, "closed", "en")
            .await;
    }
}

struct ExecOutput {
    stdout: String,
    stderr: String,
    exit_status: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quote_handles_single_quotes_and_spaces() {
        assert_eq!(shell_quote("simple"), "'simple'");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("it's"), "'it'\"'\"'s'");
    }

    #[test]
    fn parse_os_release_accepts_ubuntu_22_and_24_and_rejects_debian() {
        let u24 = "ID=ubuntu\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n";
        assert!(validate_ubuntu_os_release(u24).is_ok());

        let u22 = "ID=ubuntu\nVERSION_ID=\"22.04\"\n";
        assert!(validate_ubuntu_os_release(u22).is_ok());

        let deb = "ID=debian\nVERSION_ID=\"12\"\n";
        assert!(validate_ubuntu_os_release(deb).is_err());

        let u20 = "ID=ubuntu\nVERSION_ID=\"20.04\"\n";
        assert!(validate_ubuntu_os_release(u20).is_err());
    }

    #[test]
    fn extract_vd_result_parses_last_marker_line() {
        let out = "some warning\nVD_RESULT:{\"ip\":\"1.2.3.4\"}\n";
        let val = extract_vd_result(out).unwrap();
        assert_eq!(val["ip"], "1.2.3.4");
    }

    #[test]
    fn channel_loop_continues_past_eof_to_capture_nonzero_exit_status() {
        let mut exit_status = 0u32;
        assert!(!apply_channel_exit_event(ChannelEventKind::Eof, &mut exit_status));
        assert!(!apply_channel_exit_event(ChannelEventKind::ExitStatus(1), &mut exit_status));
        assert!(apply_channel_exit_event(ChannelEventKind::Close, &mut exit_status));
        assert_eq!(exit_status, 1);
    }
}
