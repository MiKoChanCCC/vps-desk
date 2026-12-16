#[derive(Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ClipboardStatus {
    Windows,
    WindowsDefaultOff,
    WindowsPolicyOff,
    MacOs,
    Unknown,
}

#[cfg(any(windows, test))]
fn default_clipboard_off(bytes: &[u8]) -> bool {
    // MSTSC normally saves UTF-16LE. Also accept text editors' UTF-8 and ANSI files.
    let utf16_le = bytes.starts_with(&[0xff, 0xfe])
        || bytes.chunks_exact(2).any(|pair| pair == [b':', 0]);
    let text = if utf16_le {
        let units = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
        char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect()
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };
    text.trim_start_matches('\u{feff}').lines().rev().find_map(|line| {
        let mut parts = line.splitn(3, ':');
        if !parts.next()?.trim().eq_ignore_ascii_case("redirectclipboard")
            || !parts.next()?.trim().eq_ignore_ascii_case("i")
        {
            return None;
        }
        parts.next()?.trim().parse::<u32>().ok()
    }) == Some(0)
}

#[cfg(windows)]
fn windows_status(app: &tauri::AppHandle) -> ClipboardStatus {
    use tauri::Manager;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        let disabled = RegKey::predef(hive)
            .open_subkey(r"Software\Microsoft\Terminal Server Client")
            .and_then(|key| key.get_value::<u32, _>("DisableClipboardRedirection"));
        if matches!(disabled, Ok(1)) {
            return ClipboardStatus::WindowsPolicyOff;
        }
    }

    let Ok(documents) = app.path().document_dir() else {
        return ClipboardStatus::Unknown;
    };
    match std::fs::read(documents.join("Default.rdp")) {
        Ok(data) if default_clipboard_off(&data) => ClipboardStatus::WindowsDefaultOff,
        Ok(_) => ClipboardStatus::Windows,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ClipboardStatus::Windows,
        Err(_) => ClipboardStatus::Unknown,
    }
}

#[tauri::command]
pub async fn get_rdp_clipboard_status(app: tauri::AppHandle) -> ClipboardStatus {
    #[cfg(windows)]
    {
        windows_status(&app)
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        if cfg!(target_os = "macos") {
            ClipboardStatus::MacOs
        } else {
            ClipboardStatus::Unknown
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_disabled_clipboard_in_mstsc_and_editor_encodings() {
        let text = "用户名:s:测试\r\nRedirectClipboard:i:0\r\n";
        let wide: Vec<_> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(default_clipboard_off(&wide));
        assert!(default_clipboard_off(&[&[0xff, 0xfe][..], &wide].concat()));
        assert!(default_clipboard_off(b"\xef\xbb\xbfredirectclipboard:i:0\n"));
        assert!(default_clipboard_off(b"username:s:\xff\r\nredirectclipboard:i:0"));
    }

    #[test]
    fn ignores_other_settings_and_uses_last_valid_value() {
        assert!(!default_clipboard_off(b""));
        assert!(!default_clipboard_off(b"username:s:redirectclipboard:i:0"));
        assert!(!default_clipboard_off(b"redirectclipboard:s:0"));
        assert!(!default_clipboard_off(b"redirectclipboard:i:0\nredirectclipboard:i:1"));
        assert!(default_clipboard_off(b"redirectclipboard:i:1\nredirectclipboard:i:0"));
    }
}
