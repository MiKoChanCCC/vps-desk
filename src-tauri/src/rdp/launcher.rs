use crate::models::{RdpLaunchOutcome, RdpPreferences, RdpResizeMode, WorkAccountInfo};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(target_os = "windows")]
use std::sync::atomic::{AtomicU64, Ordering};

pub const MACOS_WINDOWS_APP_STORE_URL: &str =
    "https://apps.apple.com/app/windows-app/id1295203466";

#[cfg(target_os = "windows")]
static RDP_LAUNCH_GEN: AtomicU64 = AtomicU64::new(0);

pub fn should_cleanup_for_generation(my_gen: u64, current_gen: u64) -> bool {
    my_gen == current_gen
}

pub fn sanitize_rdp_username(username: &str) -> Result<&str, String> {
    let trimmed = username.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err("工作用户名包含非法字符，无法生成远程桌面配置。".into());
    }
    Ok(trimmed)
}

pub fn render_rdp_file(port: u16, username: &str, prefs: &RdpPreferences) -> Result<String, String> {
    prefs.validate()?;
    let user = sanitize_rdp_username(username)?;
    let lines = [
        format!("full address:s:127.0.0.1:{port}"),
        format!("username:s:{user}"),
        "prompt for credentials:i:0".to_string(),
        format!("screen mode id:i:{}", if prefs.fullscreen { 2 } else { 1 }),
        format!(
            "dynamic resolution:i:{}",
            if prefs.resize_mode == RdpResizeMode::Dynamic { 1 } else { 0 }
        ),
        format!(
            "smart sizing:i:{}",
            if prefs.resize_mode == RdpResizeMode::Scale { 1 } else { 0 }
        ),
        format!("desktopwidth:i:{}", prefs.width),
        format!("desktopheight:i:{}", prefs.height),
        "authentication level:i:2".to_string(),
        "redirectclipboard:i:1".to_string(),
        "bandwidthautodetect:i:1".to_string(),
        "networkautodetect:i:1".to_string(),
    ];
    Ok(lines.join("\r\n") + "\r\n")
}

pub fn write_rdp_file(dir: &Path, profile_hash: &str, content: &str) -> Result<PathBuf, String> {
    let folder = dir.join("rdp-sessions");
    fs::create_dir_all(&folder).map_err(|e| format!("创建远程桌面配置目录失败：{e}"))?;
    let safe_hash: String = profile_hash
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    let target = folder.join(format!("vps-desk-{safe_hash}.rdp"));
    let tmp = folder.join(format!(".vps-desk-{}.tmp", uuid::Uuid::new_v4().simple()));
    {
        let mut file = fs::File::create(&tmp).map_err(|e| format!("写入 .rdp 文件失败：{e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
        file.write_all(content.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("保存 .rdp 文件失败：{e}"))?;
    }
    fs::rename(&tmp, &target).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("更新 .rdp 文件失败：{e}")
    })?;
    Ok(target)
}

#[cfg(target_os = "windows")]
mod win_cred {
    use std::ptr;

    const CRED_TYPE_GENERIC: u32 = 1;
    const CRED_PERSIST_SESSION: u32 = 1;
    const TARGET_NAME: &str = "TERMSRV/127.0.0.1";

    #[repr(C)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    struct CredentialW {
        flags: u32,
        cred_type: u32,
        target_name: *mut u16,
        comment: *mut u16,
        last_written: FileTime,
        credential_blob_size: u32,
        credential_blob: *mut u8,
        persist: u32,
        attribute_count: u32,
        attributes: *mut core::ffi::c_void,
        target_alias: *mut u16,
        user_name: *mut u16,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn CredWriteW(credential: *const CredentialW, flags: u32) -> i32;
        fn CredDeleteW(target_name: *const u16, cred_type: u32, flags: u32) -> i32;
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn write_session_rdp_credential(username: &str, password: &str) -> bool {
        let mut target = to_wide_null(TARGET_NAME);
        let mut user = to_wide_null(username);
        // Windows RDP expects UTF-16LE password bytes without null terminator in CredentialBlob
        let pass_u16: Vec<u16> = password.encode_utf16().collect();
        let mut blob: Vec<u8> = pass_u16.iter().flat_map(|c| c.to_le_bytes()).collect();

        let cred = CredentialW {
            flags: 0,
            cred_type: CRED_TYPE_GENERIC,
            target_name: target.as_mut_ptr(),
            comment: ptr::null_mut(),
            last_written: FileTime {
                dw_low_date_time: 0,
                dw_high_date_time: 0,
            },
            credential_blob_size: blob.len() as u32,
            credential_blob: blob.as_mut_ptr(),
            persist: CRED_PERSIST_SESSION,
            attribute_count: 0,
            attributes: ptr::null_mut(),
            target_alias: ptr::null_mut(),
            user_name: user.as_mut_ptr(),
        };
        let ok = unsafe { CredWriteW(&cred, 0) != 0 };
        // Best-effort zeroize password buffer in memory
        for byte in &mut blob {
            *byte = 0;
        }
        ok
    }

    pub fn delete_session_rdp_credential() {
        let target = to_wide_null(TARGET_NAME);
        unsafe {
            let _ = CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0);
        }
    }
}

pub fn cleanup_windows_rdp_credential() {
    #[cfg(target_os = "windows")]
    {
        win_cred::delete_session_rdp_credential();
    }
}

#[cfg(any(target_os = "windows", test))]
fn mstsc_command(
    local_address: &str,
    prefs: &RdpPreferences,
    password_injected: bool,
    rdp_file: impl FnOnce() -> Result<PathBuf, String>,
) -> Result<std::process::Command, String> {
    let mut command = std::process::Command::new("mstsc.exe");
    // File launches require separate resource consent. Only the file supports
    // smart sizing, dynamic resolution and a username for manual sign-in.
    if prefs.resize_mode != RdpResizeMode::Original || !password_injected {
        command.arg(rdp_file()?);
    } else {
        command.arg(format!("/v:{local_address}"));
        if prefs.fullscreen {
            command.arg("/f");
        } else {
            command.arg(format!("/w:{}", prefs.width));
            command.arg(format!("/h:{}", prefs.height));
        }
    }
    Ok(command)
}

pub fn launch_remote_desktop(
    app_data_dir: &Path,
    profile_hash: &str,
    port: u16,
    creds: &WorkAccountInfo,
    prefs: &RdpPreferences,
) -> Result<RdpLaunchOutcome, String> {
    prefs.validate()?;
    let username = sanitize_rdp_username(&creds.username)?;
    let rdp_file = || {
        let content = render_rdp_file(port, username, prefs)?;
        write_rdp_file(app_data_dir, profile_hash, &content)
    };
    #[cfg(not(target_os = "windows"))]
    let rdp_path = rdp_file()?;
    let local_address = format!("127.0.0.1:{port}");

    #[cfg(target_os = "windows")]
    {
        let my_gen = RDP_LAUNCH_GEN.fetch_add(1, Ordering::SeqCst) + 1;
        let injected = !creds.password.is_empty()
            && win_cred::write_session_rdp_credential(username, &creds.password);
        let mut child = mstsc_command(&local_address, prefs, injected, rdp_file)
            .and_then(|mut command| {
                command
                    .spawn()
                    .map_err(|e| format!("无法启动 Windows 远程桌面客户端 (mstsc.exe)：{e}"))
            })
            .inspect_err(|_| {
                if injected && should_cleanup_for_generation(my_gen, RDP_LAUNCH_GEN.load(Ordering::SeqCst)) {
                    cleanup_windows_rdp_credential();
                }
            })?;
        if injected {
            std::thread::spawn(move || {
                let _ = child.wait();
                if should_cleanup_for_generation(my_gen, RDP_LAUNCH_GEN.load(Ordering::SeqCst)) {
                    cleanup_windows_rdp_credential();
                }
            });
        }
        Ok(RdpLaunchOutcome::Launched {
            local_address,
            username: creds.username.clone(),
            password_injected: injected,
        })
    }

    #[cfg(target_os = "macos")]
    {
        let candidates = [
            "/Applications/Windows App.app",
            "/Applications/Microsoft Remote Desktop.app",
        ];
        if let Some(app_path) = candidates.iter().find(|p| Path::new(p).exists()) {
            let status = std::process::Command::new("/usr/bin/open")
                .arg("-a")
                .arg(app_path)
                .arg(&rdp_path)
                .status()
                .map_err(|e| format!("无法唤起远程桌面应用：{e}"))?;
            if !status.success() {
                return Err("唤起 Windows App 失败，请确认应用已正确安装。".into());
            }
            return Ok(RdpLaunchOutcome::Launched {
                local_address,
                username: creds.username.clone(),
                password_injected: false,
            });
        }
        Ok(RdpLaunchOutcome::MissingClient {
            install_url: MACOS_WINDOWS_APP_STORE_URL.to_string(),
            local_address,
            username: creds.username.clone(),
        })
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = rdp_path;
        Ok(RdpLaunchOutcome::MissingClient {
            install_url: String::new(),
            local_address,
            username: creds.username.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{RdpPreferences, RdpResizeMode};

    #[test]
    fn mstsc_uses_tunnel_without_a_file_for_windowed_and_fullscreen_sessions() {
        let mut prefs = RdpPreferences::default();
        let direct = |prefs: &RdpPreferences| {
            let command = mstsc_command("127.0.0.1:49152", prefs, true, || {
                panic!("direct launch should not write a file")
            })
            .unwrap();
            assert_eq!(command.get_program(), "mstsc.exe");
            command.get_args().map(|arg| arg.to_owned()).collect::<Vec<_>>()
        };
        assert_eq!(direct(&prefs), ["/v:127.0.0.1:49152", "/w:1280", "/h:800"]);
        prefs.width = 1920;
        prefs.height = 1080;
        assert_eq!(direct(&prefs), ["/v:127.0.0.1:49152", "/w:1920", "/h:1080"]);
        prefs.fullscreen = true;
        assert_eq!(direct(&prefs), ["/v:127.0.0.1:49152", "/f"]);
    }

    #[test]
    fn mstsc_keeps_file_settings_for_resize_modes_and_manual_sign_in() {
        for (mode, injected) in [
            (RdpResizeMode::Dynamic, true),
            (RdpResizeMode::Scale, true),
            (RdpResizeMode::Original, false),
        ] {
            let prefs = RdpPreferences { resize_mode: mode, ..Default::default() };
            let command = mstsc_command("127.0.0.1:24567", &prefs, injected, || {
                Ok(PathBuf::from("test session.rdp"))
            })
            .unwrap();
            assert_eq!(command.get_args().collect::<Vec<_>>(), ["test session.rdp"]);
        }
    }

    #[test]
    fn rdp_file_uses_loopback_port_crlf_and_display_modes() {
        let prefs = RdpPreferences {
            width: 1920,
            height: 1080,
            resize_mode: RdpResizeMode::Dynamic,
            fullscreen: false,
        };
        let text = render_rdp_file(24567, "work", &prefs).unwrap();
        assert!(text.contains("full address:s:127.0.0.1:24567\r\n"));
        assert!(text.contains("username:s:work\r\n"));
        assert!(text.contains("prompt for credentials:i:0\r\n"));
        assert!(text.contains("dynamic resolution:i:1\r\n"));
        assert!(text.contains("smart sizing:i:0\r\n"));
        assert!(text.contains("screen mode id:i:1\r\n"));
        assert!(text.contains("authentication level:i:2\r\n"));
        assert!(text.contains("redirectclipboard:i:1\r\n"));
        assert!(!text.to_lowercase().contains("password"));
    }

    #[test]
    fn credential_cleanup_only_runs_for_latest_launch_generation() {
        assert!(should_cleanup_for_generation(3, 3));
        assert!(!should_cleanup_for_generation(2, 3));
    }

    #[test]
    fn rdp_file_rejects_newline_injection_in_username() {
        let prefs = RdpPreferences::default();
        assert!(render_rdp_file(24567, "work\r\nfull address:s:evil", &prefs).is_err());
        assert!(render_rdp_file(24567, "work", &prefs).is_ok());
    }
}
