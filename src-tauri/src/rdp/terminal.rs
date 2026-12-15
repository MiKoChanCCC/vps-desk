use regex::Regex;
use std::sync::OnceLock;

pub fn ssh_cli_args(host: &str, port: u16, username: &str) -> Result<Vec<String>, String> {
    static HOST_RE: OnceLock<Regex> = OnceLock::new();
    static USER_RE: OnceLock<Regex> = OnceLock::new();

    let host_re = HOST_RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9._:\-\[\]]{1,253}$").unwrap());
    let user_re = USER_RE.get_or_init(|| Regex::new(r"^[a-zA-Z_][a-zA-Z0-9_.-]{0,31}$").unwrap());

    let h = host.trim();
    let u = username.trim();
    if !host_re.is_match(h) || port == 0 {
        return Err("无效的服务器地址或端口。".into());
    }
    if !user_re.is_match(u) {
        return Err("无效的 SSH 用户名。".into());
    }
    Ok(vec!["-p".to_string(), port.to_string(), format!("{u}@{h}")])
}

pub fn launch_ssh_terminal(host: &str, port: u16, username: &str) -> Result<(), String> {
    let args = ssh_cli_args(host, port, username)?;

    #[cfg(target_os = "windows")]
    {
        if std::process::Command::new("wt.exe")
            .arg("ssh")
            .args(&args)
            .spawn()
            .is_ok()
        {
            return Ok(());
        }
        let cmd_str = format!("ssh {}", args.join(" "));
        std::process::Command::new("cmd.exe")
            .args(["/C", "start", "powershell.exe", "-NoExit", "-Command", &cmd_str])
            .spawn()
            .map_err(|e| format!("无法打开 SSH 终端：{e}"))?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        let ssh_cmd = format!("/usr/bin/ssh {}", args.join(" "));
        let literal = format!(
            "\"{}\"",
            ssh_cmd.replace('\\', "\\\\").replace('"', "\\\"")
        );
        let status = std::process::Command::new("/usr/bin/osascript")
            .args([
                "-e",
                "tell application \"Terminal\"",
                "-e",
                "activate",
                "-e",
                &format!("do script {literal}"),
                "-e",
                "end tell",
            ])
            .status()
            .map_err(|e| format!("无法打开 macOS 终端：{e}"))?;
        if !status.success() {
            return Err("打开 macOS 终端失败。".into());
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = args;
        Err("当前系统暂不支持一键打开本机终端。".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_command_args_include_port_and_target_without_password() {
        let args = ssh_cli_args("203.0.113.10", 2222, "work").unwrap();
        assert_eq!(args, vec!["-p", "2222", "work@203.0.113.10"]);
        assert!(ssh_cli_args("bad host", 22, "work").is_err());
        assert!(ssh_cli_args("203.0.113.10", 22, "bad\nuser").is_err());
    }
}
