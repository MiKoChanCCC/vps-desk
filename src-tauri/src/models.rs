use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ServerProfile {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SavedProfileView {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub note: String,
    pub has_saved_password: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectRequest {
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub use_saved_password: bool,
    #[serde(default)]
    pub remember_password: bool,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HostKeyChallenge {
    pub host: String,
    pub port: u16,
    pub fingerprint: String,
    pub previous_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum ConnectOutcome {
    Connected {
        profile_id: String,
        server: ServerInfo,
    },
    NeedsTrust {
        challenge: HostKeyChallenge,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct StepStatuses {
    #[serde(default)]
    pub account: bool,
    #[serde(default)]
    pub localization: bool,
    #[serde(default)]
    pub desktop: bool,
    #[serde(default)]
    pub chrome: bool,
    #[serde(default)]
    pub claude: bool,
    #[serde(default)]
    pub magpie: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RemoteJob {
    pub job_id: String,
    pub operation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ServerInfo {
    #[serde(default)]
    pub ingress_ip: String,
    #[serde(default)]
    pub observed_egress_ip: String,
    #[serde(default)]
    pub assigned_ips: Vec<String>,
    #[serde(default)]
    pub os_id: String,
    #[serde(default)]
    pub os_name: String,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub architecture: String,
    #[serde(default)]
    pub cpu_count: u32,
    #[serde(default)]
    pub cpu_percent: Option<f64>,
    #[serde(default)]
    pub memory_used_bytes: u64,
    #[serde(default)]
    pub memory_total_bytes: u64,
    #[serde(default)]
    pub disk_used_bytes: u64,
    #[serde(default)]
    pub disk_total_bytes: u64,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub work_username: String,
    #[serde(default)]
    pub work_has_sudo: bool,
    #[serde(default)]
    pub timezone: String,
    #[serde(default)]
    pub system_locale: String,
    #[serde(default)]
    pub chrome_version: String,
    #[serde(default)]
    pub claude_version: String,
    #[serde(default)]
    pub desktop_ready: bool,
    #[serde(default)]
    pub magpie_ready: bool,
    #[serde(default)]
    pub magpie_mode: String,
    #[serde(default)]
    pub wireguard_ready: bool,
    #[serde(default)]
    pub wireguard_port: u16,
    #[serde(default)]
    pub reboot_required: bool,
    #[serde(default)]
    pub statuses: HashMap<String, bool>,
    #[serde(default)]
    pub active_jobs: Vec<RemoteJob>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LocaleRecommendation {
    pub country_code: String,
    pub region_label: String,
    pub timezone: String,
    pub locale: String,
    pub language_label: String,
    pub auto_matched: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IpIntelligence {
    pub ip: String,
    pub location: String,
    pub country_code: String,
    pub city: String,
    pub trust_score: Option<i32>,
    pub is_subnet_score: bool,
    pub geo_source: String,
    pub has_conflict: bool,
    pub conflict_detail: Option<String>,
    pub recommendation: Option<LocaleRecommendation>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AccountConfig {
    pub username: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub grant_sudo: bool,
}

impl AccountConfig {
    pub fn new(
        username: impl Into<String>,
        hostname: impl Into<String>,
        password: impl Into<String>,
        grant_sudo: bool,
    ) -> Self {
        Self {
            username: username.into(),
            hostname: hostname.into(),
            password: password.into(),
            grant_sudo,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        static USER_RE: OnceLock<Regex> = OnceLock::new();
        static HOST_RE: OnceLock<Regex> = OnceLock::new();

        let user_re = USER_RE.get_or_init(|| Regex::new(r"^[a-z][a-z0-9_-]{1,30}$").unwrap());
        let host_re = HOST_RE
            .get_or_init(|| Regex::new(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$").unwrap());

        if self.username == "root" {
            return Err("工作用户不能使用 root。".into());
        }
        if !user_re.is_match(&self.username) {
            return Err("用户名须为 2–31 位小写字母、数字、下划线或短横线，并以小写字母开头。".into());
        }
        if !self.hostname.is_empty() && !host_re.is_match(&self.hostname) {
            return Err("机器名称须为 1–63 位字母、数字或短横线，首尾须为字母或数字。".into());
        }
        if !self.password.is_empty() {
            if self.password.len() < 12
                || self.password.len() > 256
                || self.password.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
            {
                return Err("工作密码须为 12–256 位，不能包含换行或空字符。".into());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LocaleConfig {
    pub timezone: String,
    pub locale: String,
}

impl LocaleConfig {
    pub fn validate(&self) -> Result<(), String> {
        static TZ_RE: OnceLock<Regex> = OnceLock::new();
        static LOCALE_RE: OnceLock<Regex> = OnceLock::new();

        let tz_re = TZ_RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+){0,2}$").unwrap());
        let locale_re = LOCALE_RE.get_or_init(|| Regex::new(r"^[a-z]{2}_[A-Z]{2}\.UTF-8$").unwrap());

        if self.timezone.contains("..") || !tz_re.is_match(&self.timezone) {
            return Err("请输入有效的 IANA 时区（例如 America/Los_Angeles）。".into());
        }
        if !locale_re.is_match(&self.locale) {
            return Err("请输入有效的 UTF-8 Locale（例如 en_US.UTF-8）。".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum MagpieConnectionMode {
    #[default]
    Tailscale,
    DirectIp,
    SshTunnel,
}

impl MagpieConnectionMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tailscale => "tailscale",
            Self::DirectIp => "direct_ip",
            Self::SshTunnel => "ssh_tunnel",
        }
    }
}

pub fn validate_ip_or_cidr(entry: &str) -> Result<String, String> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return Err("白名单 IP 不能为空。".into());
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let addr: std::net::IpAddr = ip_part
            .trim()
            .parse()
            .map_err(|_| format!("无效的网段地址：{trimmed}"))?;
        let prefix: u8 = prefix_part
            .trim()
            .parse()
            .map_err(|_| format!("无效的 CIDR 前缀长度：{trimmed}"))?;
        let max_prefix = match addr {
            std::net::IpAddr::V4(_) => 32,
            std::net::IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return Err(format!("CIDR 前缀长度超出范围：{trimmed}"));
        }
        Ok(format!("{addr}/{prefix}"))
    } else {
        let addr: std::net::IpAddr = trimmed
            .parse()
            .map_err(|_| format!("无效的 IP 地址：{trimmed}"))?;
        Ok(addr.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct MagpieConfig {
    #[serde(default)]
    pub mode: MagpieConnectionMode,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
}

impl MagpieConfig {
    pub fn validate(&self) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        for raw in &self.allowed_ips {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let canonical = validate_ip_or_cidr(trimmed)?;
            if !out.contains(&canonical) {
                out.push(canonical);
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WireGuardConfig {
    pub listen_port: u16,
    #[serde(default)]
    pub ssid: String,
    #[serde(default)]
    pub passphrase: String,
}

impl Default for WireGuardConfig {
    fn default() -> Self {
        Self {
            listen_port: 51820,
            ssid: "VPS-Desk-Hotspot".into(),
            passphrase: String::new(),
        }
    }
}

impl WireGuardConfig {
    pub fn validate_server(&self) -> Result<(), String> {
        if self.listen_port == 0 {
            return Err("WireGuard 监听端口必须在 1 到 65535 之间。".into());
        }
        Ok(())
    }

    pub fn validate_hotspot(&self) -> Result<(), String> {
        self.validate_server()?;
        let ssid = self.ssid.trim();
        if ssid.is_empty() || ssid.len() > 32 || ssid.chars().any(|c| c.is_control()) {
            return Err("热点 Wi-Fi 名称（SSID）须为 1–32 个有效 UTF-8 字节。".into());
        }
        if self.passphrase.len() < 8
            || self.passphrase.len() > 63
            || !self.passphrase.chars().all(|c| c.is_ascii_graphic() || c == ' ')
        {
            return Err("热点 Wi-Fi 密码须为 8–63 位可见 ASCII 字符（WPA2 要求）。".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeployStepRequest {
    pub step: String,
    pub account: Option<AccountConfig>,
    pub locale: Option<LocaleConfig>,
    pub magpie: Option<MagpieConfig>,
    pub wireguard: Option<WireGuardConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WireGuardInfo {
    pub running: bool,
    pub listen_port: u16,
    pub endpoint_host: String,
    pub endpoint: String,
    #[serde(default)]
    pub outbound_interface: String,
    #[serde(default)]
    pub server_public_key: String,
    #[serde(default)]
    pub client_address: String,
    pub client_config: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HotspotStatus {
    pub active: bool,
    #[serde(default)]
    pub system_sharing: bool,
    pub wireguard_installed: bool,
    pub tunnel_running: bool,
    pub hotspot_running: bool,
    #[serde(default)]
    pub cleanup_pending: bool,
    pub ssid: String,
    pub passphrase: String,
    pub vps_endpoint: String,
    pub vps_egress_ip: String,
    pub platform_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeployLogEvent {
    pub step: String,
    pub line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WorkAccountInfo {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub hostname: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MagpieInfo {
    pub running: bool,
    #[serde(default)]
    pub mode: MagpieConnectionMode,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub claude_code_installed: bool,
    #[serde(default)]
    pub tailscale_installed: bool,
    #[serde(default)]
    pub tailscale_ip: String,
    pub web_url: String,
    pub web_port: u16,
    pub gateway_url: String,
    pub gateway_port: u16,
    pub gateway_key: String,
    #[serde(default)]
    pub tunnel_active: bool,
    #[serde(default)]
    pub tunnel_port: u16,
    #[serde(default)]
    pub ssh_tunnel_command: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum RdpResizeMode {
    Original,
    Scale,
    Dynamic,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RdpPreferences {
    pub width: u32,
    pub height: u32,
    pub resize_mode: RdpResizeMode,
    pub fullscreen: bool,
}

impl Default for RdpPreferences {
    fn default() -> Self {
        Self {
            width: 1280,
            height: 800,
            resize_mode: RdpResizeMode::Original,
            fullscreen: false,
        }
    }
}

impl RdpPreferences {
    pub fn validate(&self) -> Result<(), String> {
        if !(800..=7680).contains(&self.width) || !(600..=4320).contains(&self.height) {
            return Err("分辨率须在 800×600 到 7680×4320 之间。".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum RdpLaunchOutcome {
    Launched {
        local_address: String,
        username: String,
        password_injected: bool,
    },
    MissingClient {
        install_url: String,
        local_address: String,
        username: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rdp_launch_outcome_matches_frontend_fields() {
        let outcome = RdpLaunchOutcome::Launched {
            local_address: "127.0.0.1:24567".into(),
            username: "work".into(),
            password_injected: true,
        };
        let json = serde_json::to_value(outcome).unwrap();
        assert_eq!(json["localAddress"], "127.0.0.1:24567");
        assert_eq!(json["passwordInjected"], true);
    }

    #[test]
    fn rdp_preferences_default_matches_spec() {
        let prefs = RdpPreferences::default();
        assert_eq!(prefs.width, 1280);
        assert_eq!(prefs.height, 800);
        assert_eq!(prefs.resize_mode, RdpResizeMode::Original);
        assert!(!prefs.fullscreen);
    }

    #[test]
    fn account_config_validation_rejects_root_and_short_password() {
        assert!(AccountConfig::new("root", "", "", false).validate().is_err());
        assert!(AccountConfig::new("work", "bad host!", "", false).validate().is_err());
        assert!(AccountConfig::new("work", "dev-1234", "short", false).validate().is_err());
        assert!(AccountConfig::new("work", "dev-a1b2c3d4", "", false).validate().is_ok());
        assert!(AccountConfig::new("work", "", "ValidPass1234!", true).validate().is_ok());
    }

    #[test]
    fn magpie_config_validates_ipv4_ipv6_and_cidr_entries() {
        let cfg = MagpieConfig {
            mode: MagpieConnectionMode::DirectIp,
            allowed_ips: vec![
                "203.0.113.5".into(),
                " 203.0.113.5 ".into(),
                "198.51.100.0/24".into(),
                "2001:db8::/32".into(),
            ],
        };
        let normalized = cfg.validate().unwrap();
        assert_eq!(
            normalized,
            vec!["203.0.113.5", "198.51.100.0/24", "2001:db8::/32"]
        );

        let bad = MagpieConfig {
            mode: MagpieConnectionMode::DirectIp,
            allowed_ips: vec!["not-an-ip".into()],
        };
        assert!(bad.validate().is_err());

        let bad_prefix = MagpieConfig {
            mode: MagpieConnectionMode::DirectIp,
            allowed_ips: vec!["203.0.113.5/33".into()],
        };
        assert!(bad_prefix.validate().is_err());
    }

    #[test]
    fn wireguard_config_validates_port_ssid_and_wpa2_passphrase() {
        let ok = WireGuardConfig {
            listen_port: 51820,
            ssid: "VPS-Hotspot".into(),
            passphrase: "StrongWifi123!".into(),
        };
        assert!(ok.validate_hotspot().is_ok());

        let bad_port = WireGuardConfig {
            listen_port: 0,
            ..ok.clone()
        };
        assert!(bad_port.validate_server().is_err());

        let bad_pass = WireGuardConfig {
            passphrase: "short".into(),
            ..ok.clone()
        };
        assert!(bad_pass.validate_hotspot().is_err());

        let bad_ssid = WireGuardConfig {
            ssid: "   ".into(),
            ..ok
        };
        assert!(bad_ssid.validate_hotspot().is_err());
    }
}
