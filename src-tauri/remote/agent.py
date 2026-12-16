#!/usr/bin/env python3
"""VPS Desk zero-dependency Ubuntu remote provisioning agent.

Author: MiKoChanCCC (https://github.com/MiKoChanCCC)
Repository: https://github.com/MiKoChanCCC/vps-desk
"""

__author__ = "MiKoChanCCC"
__homepage__ = "https://github.com/MiKoChanCCC"
__repository__ = "https://github.com/MiKoChanCCC/vps-desk"

import base64
import hashlib
import http.client
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows test host
    fcntl = None

try:
    import pwd
except ImportError:  # pragma: no cover - Windows test host
    pwd = None

STATE = Path("/var/lib/vps-desk")
JOBS_DIR = STATE / "jobs"
XRDP_INI = Path("/etc/xrdp/xrdp.ini")
SESMAN_INI = Path("/etc/xrdp/sesman.ini")
LONG_OPERATIONS = {"account", "localization", "desktop", "chrome", "claude", "magpie", "wireguard"}
MAGPIE_IMAGE = "ghcr.io/yetone/magpie:latest"
MAGPIE_CONTAINER = "magpie"
MAGPIE_VOLUME = "magpie-config"
MAGPIE_GATEWAY_PORT = 3425
MAGPIE_WEB_PORT = 3430
MAGPIE_LOCAL_TUNNEL_PORT = 13425
MAGPIE_MODES = {"tailscale", "direct_ip", "ssh_tunnel"}
MAGPIE_LOCAL_BRIDGE_CIDRS = ["127.0.0.1", "::1", "172.16.0.0/12"]
TAILSCALE_CIDRS = ["100.64.0.0/10", "fd7a:115c:a1e0::/48"]
WG_INTERFACE = "wg0"
WG_DEFAULT_PORT = 51820
WG_SERVER_IP = "10.66.66.1/24"
WG_CLIENT_IP = "10.66.66.2/32"
WG_SUBNET = "10.66.66.0/24"
WG_FORWARD_PATH = Path("/etc/sysctl.d/99-vps-desk-wireguard.conf")
WG_CONF_PATH = Path("/etc/wireguard/wg0.conf")

_LOG_FILE = None


def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def result(value):
    print("VD_RESULT:" + json.dumps(value, ensure_ascii=False), flush=True)


def log(message):
    line = str(message).rstrip()
    if not line:
        return
    if _LOG_FILE is not None:
        _LOG_FILE.write(line + "\n")
        _LOG_FILE.flush()
    else:
        print(line, flush=True)


def run(args, check=True, env=None, stdin=None, timeout=180):
    proc = subprocess.run(
        args,
        input=stdin,
        text=True,
        capture_output=True,
        env=env,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[-1200:]
        raise RuntimeError(f"命令执行失败 ({args[0]}): {detail}")
    return proc


def stream(args, env=None, timeout=1800):
    proc = subprocess.Popen(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
    )
    started = time.monotonic()
    last_lines = []
    assert proc.stdout is not None
    for raw in proc.stdout:
        text = raw.strip()
        if text:
            last_lines.append(text)
            if len(last_lines) > 20:
                last_lines.pop(0)
            log(text)
        if time.monotonic() - started > timeout:
            proc.kill()
            raise RuntimeError(f"命令执行超时: {args[0]}")
    code = proc.wait()
    if code != 0:
        raise RuntimeError("命令执行失败: " + " | ".join(last_lines[-5:]))


def atomic_write(path, content, mode=0o644):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.{secrets.token_hex(4)}.new")
    tmp.write_text(content, encoding="utf-8")
    os.chmod(tmp, mode)
    os.replace(tmp, target)


def read_account_config():
    path = STATE / "account.json"
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def require_account():
    cfg = read_account_config()
    if not cfg or not cfg.get("username"):
        raise RuntimeError("请先完成步骤 1：更新系统并设置工作用户。")
    return cfg


def validate_account(username, hostname, password):
    if username == "root":
        raise RuntimeError("工作用户不能使用 root。")
    if not re.fullmatch(r"[a-z][a-z0-9_-]{1,30}", username or ""):
        raise RuntimeError("用户名须为 2–31 位小写字母、数字、下划线或短横线，并以小写字母开头。")
    if hostname and not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", hostname):
        raise RuntimeError("机器名称须为 1–63 位字母、数字或短横线，首尾须为字母或数字。")
    if password and (len(password) < 12 or len(password) > 256 or any(c in password for c in "\r\n\0")):
        raise RuntimeError("工作密码须为 12–256 位，不能包含换行或空字符。")


def update_hosts_content(text, hostname):
    lines = text.splitlines()
    replaced = False
    out = []
    for line in lines:
        if re.match(r"^\s*127\.0\.1\.1\s+", line):
            out.append(f"127.0.1.1 {hostname}")
            replaced = True
        else:
            out.append(line)
    if not replaced:
        out.append(f"127.0.1.1 {hostname}")
    return "\n".join(out) + "\n"


def locale_packages(locale):
    if not re.fullmatch(r"[a-z]{2}_[A-Z]{2}\.UTF-8", locale or ""):
        raise RuntimeError("请选择有效的 UTF-8 Locale（例如 en_US.UTF-8）。")
    lang = locale.split("_", 1)[0]
    if lang == "zh":
        lang = "zh-hant" if locale.startswith(("zh_TW", "zh_HK", "zh_MO")) else "zh-hans"
    return [f"language-pack-{lang}", f"language-pack-gnome-{lang}"]


def desktop_font_packages(locale):
    packages = ["fonts-liberation"]
    loc = locale or ""
    if loc.startswith("ja_"):
        packages.append("fonts-ipafont-gothic")
    elif loc.startswith("ko_"):
        packages.append("fonts-nanum")
    return packages


def upsert_ini_section_keys(text, section, updates):
    lines = text.splitlines()
    out = []
    in_section = False
    found_section = False
    remaining = dict(updates)
    section_header = f"[{section}]"

    def flush_remaining():
        for k, v in remaining.items():
            out.append(f"{k}={v}")
        remaining.clear()

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if in_section:
                flush_remaining()
            in_section = stripped.lower() == section_header.lower()
            if in_section:
                found_section = True
            out.append(line)
            continue

        if in_section:
            matched_key = None
            for k in list(remaining.keys()):
                if re.match(rf"^\s*[#;]?\s*{re.escape(k)}\s*=", line):
                    matched_key = k
                    break
            if matched_key is not None:
                out.append(f"{matched_key}={remaining.pop(matched_key)}")
                continue
        out.append(line)

    if in_section:
        flush_remaining()
    elif not found_section:
        if out and out[-1].strip():
            out.append("")
        out.append(section_header)
        flush_remaining()

    return "\n".join(out) + "\n"


def rewrite_xrdp_ini(text):
    updated, count = re.subn(
        r"(?m)^port=(?:3389|tcp://[^\n]+:3389)\s*$",
        "port=tcp://127.0.0.1:3389",
        text,
        count=1,
    )
    if count != 1:
        raise RuntimeError("无法安全识别 xrdp 监听设置，未修改 /etc/xrdp/xrdp.ini。")
    updated = upsert_ini_section_keys(
        updated,
        "Globals",
        {
            "allow_channels": "true",
        },
    )
    updated = upsert_ini_section_keys(
        updated,
        "Channels",
        {
            "cliprdr": "true",
            "rdpdr": "true",
            "drdynvc": "true",
        },
    )
    return updated


def rewrite_sesman_ini(text):
    updated = upsert_ini_section_keys(
        text,
        "Security",
        {
            "AllowRootLogin": "false",
            "RestrictOutboundClipboard": "none",
            "RestrictInboundClipboard": "none",
        },
    )
    updated = upsert_ini_section_keys(
        updated,
        "Sessions",
        {
            "MaxSessions": "1",
            "KillDisconnected": "false",
            "DisconnectedTimeLimit": "0",
            "IdleTimeLimit": "0",
        },
    )
    return updated


def parse_claude_manifest_checksum(manifest, machine):
    arch_map = {"x86_64": "linux-x64", "aarch64": "linux-arm64"}
    if machine not in arch_map:
        raise RuntimeError(f"暂不支持架构 {machine} 的 Claude Code CLI 自动安装。")
    platform_key = arch_map[machine]
    checksum = manifest.get("platforms", {}).get(platform_key, {}).get("checksum", "")
    if not isinstance(checksum, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", checksum):
        raise RuntimeError("Claude Code 官方校验信息无效。")
    return platform_key, checksum.lower()


def package_environment():
    return {
        **os.environ,
        "DEBIAN_FRONTEND": "noninteractive",
        "NEEDRESTART_MODE": "l",
        "LC_ALL": "C.UTF-8",
    }


def package_options():
    return [
        "apt-get",
        "-o",
        "DPkg::Lock::Timeout=900",
        "-o",
        "Acquire::Retries=3",
        "-o",
        "APT::Update::Error-Mode=any",
        "-o",
        "Dpkg::Options::=--force-confdef",
        "-o",
        "Dpkg::Options::=--force-confold",
    ]


def package_installed(name):
    proc = run(["dpkg-query", "-W", "-f=${Status}", name], check=False, timeout=15)
    return proc.returncode == 0 and "install ok installed" in proc.stdout


def wait_package_manager(timeout=900):
    if fcntl is None:
        return
    deadline = time.monotonic() + timeout
    locks = [
        "/var/lib/dpkg/lock-frontend",
        "/var/lib/dpkg/lock",
        "/var/lib/apt/lists/lock",
        "/var/cache/apt/archives/lock",
    ]
    while True:
        busy = False
        for lock_path in locks:
            if not Path(lock_path).exists():
                continue
            try:
                with open(lock_path, "a") as handle:
                    fcntl.lockf(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    fcntl.lockf(handle, fcntl.LOCK_UN)
            except BlockingIOError:
                busy = True
                break
        if not busy:
            return
        if time.monotonic() >= deadline:
            raise RuntimeError("系统包管理器被占用超过 15 分钟，请稍后重试。")
        log("检测到系统正在后台更新，正在等待 dpkg/apt 锁释放…")
        time.sleep(10)


def refresh_apt_index(force=False):
    marker = STATE / "apt-index.json"
    if not force and marker.is_file():
        try:
            saved = json.loads(marker.read_text(encoding="utf-8"))
            if 0 <= time.time() - saved.get("updatedAt", 0) < 900:
                return
        except (OSError, ValueError):
            pass
    log("正在更新软件源索引…")
    stream(package_options() + ["update"], env=package_environment())
    atomic_write(marker, json.dumps({"updatedAt": time.time()}), mode=0o600)


def apt(packages):
    missing = [p for p in packages if not package_installed(p)]
    if not missing:
        log("所需软件包已安装，跳过重复下载。")
        return
    wait_package_manager()
    refresh_apt_index()
    log("正在安装软件包：" + " ".join(missing))
    stream(
        package_options() + ["install", "-y", "--no-install-recommends"] + missing,
        env=package_environment(),
    )


def prepare_system():
    marker = STATE / "system-prepared.json"
    if marker.is_file():
        log("系统基础更新已完成，跳过重复升级。")
        return
    log("准备系统：等待包管理器空闲并检查未完成配置…")
    wait_package_manager()
    audit = run(["dpkg", "--audit"], check=False)
    if audit.stdout.strip():
        log("检测到未完成的软件包配置，正在执行 dpkg --configure -a…")
        stream(["dpkg", "--configure", "-a"], env=package_environment())
    refresh_apt_index(force=True)
    log("正在升级系统软件包（首次可能需要 1–3 分钟）…")
    stream(
        package_options() + ["upgrade", "-y", "--with-new-pkgs", "--no-remove"],
        env=package_environment(),
    )
    atomic_write(marker, json.dumps({"completedAt": int(time.time())}), mode=0o600)
    if Path("/var/run/reboot-required").exists():
        log("提示：系统更新包含内核或基础库升级，建议部署完成后择机重启。")


def write_user_file(username, relative_path, content, mode=0o644):
    assert pwd is not None
    entry = pwd.getpwnam(username)
    home = Path(entry.pw_dir).resolve()
    target = (home / relative_path).resolve()
    if home not in target.parents and target != home:
        raise RuntimeError("拒绝写入工作用户主目录之外的路径。")
    target.parent.mkdir(parents=True, exist_ok=True)
    # Fix ownership of any newly created subdirectories under home
    cur = target.parent
    while cur != home and home in cur.parents:
        os.chown(cur, entry.pw_uid, entry.pw_gid)
        cur = cur.parent
    tmp = target.with_name(f".{target.name}.{secrets.token_hex(4)}.new")
    tmp.write_text(content, encoding="utf-8")
    os.chown(tmp, entry.pw_uid, entry.pw_gid)
    os.chmod(tmp, mode)
    os.replace(tmp, target)


def append_unique_user_line(username, relative_path, line, mode=0o644):
    assert pwd is not None
    entry = pwd.getpwnam(username)
    target = Path(entry.pw_dir) / relative_path
    existing = target.read_text(encoding="utf-8") if target.is_file() else ""
    if line in existing.splitlines():
        return
    new_content = (existing.rstrip("\n") + "\n" + line + "\n") if existing.strip() else (line + "\n")
    write_user_file(username, relative_path, new_content, mode=mode)


def update_user_xsessionrc(username, locale):
    assert pwd is not None
    entry = pwd.getpwnam(username)
    target = Path(entry.pw_dir) / ".xsessionrc"
    existing = target.read_text(encoding="utf-8") if target.is_file() else ""
    locale_line = f"export LANG={locale}"
    lines = [ln for ln in existing.splitlines() if not re.match(r"^\s*export\s+LANG=", ln)]
    new_content = "\n".join([locale_line] + lines).rstrip("\n") + "\n"
    write_user_file(username, ".xsessionrc", new_content, mode=0o644)


def run_as_user(username, args, timeout=15):
    assert pwd is not None
    entry = pwd.getpwnam(username)
    path_env = f"{entry.pw_dir}/.local/bin:/usr/local/bin:/usr/bin:/bin"
    return run(
        [
            "runuser",
            "-u",
            username,
            "--",
            "env",
            "-i",
            f"HOME={entry.pw_dir}",
            f"PATH={path_env}",
            "LANG=C.UTF-8",
            "setpriv",
            "--no-new-privs",
            *args,
        ],
        check=False,
        timeout=timeout,
    )


def setup_account(options):
    prepare_system()
    existing = read_account_config()
    username = (options.get("username") or "").strip() or (existing["username"] if existing else "work")
    hostname = (options.get("hostname") or "").strip() or (existing or {}).get("hostname", "") or f"dev-{secrets.token_hex(4)}"
    password = options.get("password") or ""
    grant_sudo = bool(options.get("grantSudo", False))
    validate_account(username, hostname, password)

    log(f"正在设置主机名：{hostname}")
    run(["hostnamectl", "set-hostname", hostname])
    hosts_path = Path("/etc/hosts")
    if hosts_path.is_file():
        atomic_write(hosts_path, update_hosts_content(hosts_path.read_text(encoding="utf-8"), hostname), mode=0o644)

    if existing and existing.get("username") == username:
        if run(["id", username], check=False).returncode != 0:
            raise RuntimeError("工作用户记录与系统状态不一致，请手动核查。")
        final_password = password or existing["password"]
        if password:
            log("正在更新工作用户密码…")
            run(["chpasswd"], stdin=f"{username}:{password}\n")
        if grant_sudo:
            run(["usermod", "-aG", "sudo", username])
        else:
            run(["gpasswd", "-d", username, "sudo"], check=False)
        atomic_write(
            STATE / "account.json",
            json.dumps(
                {
                    "username": username,
                    "password": final_password,
                    "hostname": hostname,
                    "grantSudo": grant_sudo,
                },
                ensure_ascii=False,
            ),
            mode=0o600,
        )
        log("工作账户与主机名设置已更新。")
        return

    if run(["id", username], check=False).returncode == 0:
        raise RuntimeError(f"系统已存在用户 {username}，拒绝覆盖其密码。请在自定义中更换新用户名。")

    final_password = password or secrets.token_urlsafe(16)
    log(f"正在创建普通工作用户：{username}")
    run(["useradd", "-m", "-s", "/bin/bash", username])
    run(["chpasswd"], stdin=f"{username}:{final_password}\n")
    if grant_sudo:
        log(f"按配置授予 {username} sudo 权限…")
        run(["usermod", "-aG", "sudo", username])

    atomic_write(
        STATE / "account.json",
        json.dumps(
            {
                "username": username,
                "password": final_password,
                "hostname": hostname,
                "grantSudo": grant_sudo,
            },
            ensure_ascii=False,
        ),
        mode=0o600,
    )
    write_user_file(username, "workspace/.keep", "", mode=0o644)
    if package_installed("xfce4-session"):
        setup_xsession(username)
    sync_user_artifacts(username)
    log("步骤 1 完成：系统更新、主机名与工作用户已就绪。")


def optional_work_username():
    cfg = read_account_config()
    if not cfg:
        return ""
    username = cfg.get("username", "")
    if username and run(["id", username], check=False).returncode == 0:
        return username
    return ""


def write_magpie_desktop_shortcut(username, web_url):
    browser_bin = "google-chrome-stable" if Path("/usr/bin/google-chrome-stable").exists() else "xdg-open"
    write_user_file(
        username,
        "Desktop/Magpie-Web.desktop",
        f"[Desktop Entry]\nType=Application\nName=Magpie Web 控制台\nExec={browser_bin} {web_url}\nIcon=web-browser\nTerminal=false\n",
        mode=0o700,
    )


def sync_user_artifacts(username):
    loc_file = STATE / "localization.json"
    if loc_file.is_file():
        try:
            locale = json.loads(loc_file.read_text(encoding="utf-8")).get("locale", "")
            if locale:
                update_user_xsessionrc(username, locale)
        except (OSError, ValueError):
            pass
    if Path("/usr/bin/google-chrome-stable").exists():
        write_user_file(
            username,
            "Desktop/Chrome.desktop",
            "[Desktop Entry]\nType=Application\nName=Google Chrome\nExec=google-chrome-stable\nIcon=google-chrome\nTerminal=false\n",
            mode=0o755,
        )
    saved_magpie = read_magpie_config()
    if saved_magpie and saved_magpie.get("webKey"):
        web_port = int(saved_magpie.get("webPort") or MAGPIE_WEB_PORT)
        web_url = f"http://127.0.0.1:{web_port}/?k={saved_magpie['webKey']}"
        write_magpie_desktop_shortcut(username, web_url)


def setup_xsession(username):
    locale = "en_US.UTF-8"
    loc_file = STATE / "localization.json"
    if loc_file.is_file():
        locale = json.loads(loc_file.read_text(encoding="utf-8")).get("locale", locale)
    write_user_file(
        username,
        ".xsession",
        "#!/bin/sh\nunset DBUS_SESSION_BUS_ADDRESS SESSION_MANAGER\nexec startxfce4\n",
        mode=0o755,
    )
    update_user_xsessionrc(username, locale)


def validate_timezone_syntax(timezone):
    if (
        not timezone
        or ".." in timezone
        or not re.fullmatch(r"[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+){0,2}", timezone)
    ):
        raise RuntimeError(f"无效的 IANA 时区：{timezone}")


def setup_localization(options):
    username = optional_work_username()
    timezone = (options.get("timezone") or "").strip()
    locale = (options.get("locale") or "").strip()
    validate_timezone_syntax(timezone)
    pkgs = ["locales", "tzdata", *locale_packages(locale)]
    apt(pkgs)
    if not (Path("/usr/share/zoneinfo") / timezone).is_file():
        raise RuntimeError(f"系统中未找到 IANA 时区文件：{timezone}")
    supported = Path("/usr/share/i18n/SUPPORTED").read_text(encoding="utf-8")
    if f"{locale} UTF-8" not in supported:
        raise RuntimeError(f"Ubuntu 不支持 Locale：{locale}")
    log(f"设置系统时区：{timezone}")
    run(["timedatectl", "set-timezone", timezone])
    log(f"生成系统语言环境：{locale}")
    stream(["locale-gen", locale], env=package_environment())
    run(["update-locale", f"LANG={locale}"])
    atomic_write(
        STATE / "localization.json",
        json.dumps({"timezone": timezone, "locale": locale}, ensure_ascii=False),
        mode=0o600,
    )
    if username:
        update_user_xsessionrc(username, locale)
    else:
        log("提示：尚未创建工作用户，待完成步骤 1 后会自动同步桌面 Locale 环境。")
    log(f"步骤 2 完成：时区 {timezone}，Locale {locale}。")


def is_xrdp_loopback_only(ss_output):
    lines = [ln.strip() for ln in (ss_output or "").splitlines() if ln.strip()]
    if not lines:
        return False
    allowed = {"127.0.0.1:3389", "[::ffff:127.0.0.1]:3389", "[::1]:3389"}
    saw_ipv4_loopback = False
    for line in lines:
        fields = line.split()
        if len(fields) < 4:
            return False
        local_addr = fields[3]
        if local_addr not in allowed:
            return False
        if local_addr in {"127.0.0.1:3389", "[::ffff:127.0.0.1]:3389"}:
            saw_ipv4_loopback = True
    return saw_ipv4_loopback


def wait_xrdp_loopback_ready(timeout=12.0):
    deadline = time.monotonic() + timeout
    last_verify = ""
    while True:
        last_verify = run(["ss", "-Hltnp", "sport = :3389"], check=False, timeout=8).stdout.strip()
        if is_xrdp_loopback_only(last_verify):
            return last_verify
        if last_verify and ("0.0.0.0:3389" in last_verify or "*:3389" in last_verify or "[::]:3389" in last_verify):
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(0.5)
    state = run(["systemctl", "is-active", "xrdp"], check=False, timeout=5).stdout.strip()
    journal = run(
        ["journalctl", "-u", "xrdp", "-n", "12", "--no-pager", "-o", "cat"],
        check=False,
        timeout=8,
    ).stdout.strip()
    detail = f"xrdp 服务状态：{state or 'unknown'}；当前监听：{last_verify or '（空，未监听 3389）'}"
    if journal:
        detail += f"；日志：{journal[-400:]}"
    raise RuntimeError(f"xrdp 未按预期仅监听 127.0.0.1:3389（{detail}）")


def setup_desktop(options):
    cfg = require_account()
    current_locale = "en_US.UTF-8"
    loc_file = STATE / "localization.json"
    if loc_file.is_file():
        current_locale = json.loads(loc_file.read_text(encoding="utf-8")).get("locale", current_locale)

    font_pkgs = desktop_font_packages(current_locale)
    desktop_pkgs = [
        "xfce4-session",
        "xfwm4",
        "xfce4-panel",
        "xfdesktop4",
        "xfce4-settings",
        "xfce4-terminal",
        "thunar",
        "dbus-x11",
        "xrdp",
        "xorgxrdp",
        "xauth",
        "x11-utils",
        "x11-xserver-utils",
        "xinput",
        "xclip",
        "xsel",
        "fuse3",
        "xdg-user-dirs",
        *font_pkgs,
    ]
    apt(desktop_pkgs)

    xrdp_orig = XRDP_INI.read_text(encoding="utf-8")
    if not (STATE / "backup-xrdp.ini").exists():
        atomic_write(STATE / "backup-xrdp.ini", xrdp_orig, mode=0o600)
    xrdp_new = rewrite_xrdp_ini(xrdp_orig)
    if xrdp_new != xrdp_orig:
        atomic_write(XRDP_INI, xrdp_new, mode=0o644)

    sesman_orig = SESMAN_INI.read_text(encoding="utf-8")
    if not (STATE / "backup-sesman.ini").exists():
        atomic_write(STATE / "backup-sesman.ini", sesman_orig, mode=0o600)
    sesman_new = rewrite_sesman_ini(sesman_orig)
    if sesman_new != sesman_orig:
        atomic_write(SESMAN_INI, sesman_new, mode=0o644)

    setup_xsession(cfg["username"])
    write_user_file(
        cfg["username"],
        ".config/xfce4/xfconf/xfce-perchannel-xml/xfwm4.xml",
        '<?xml version="1.0"?><channel name="xfwm4" version="1.0"><property name="general" type="empty"><property name="use_compositing" type="bool" value="false"/></property></channel>\n',
        mode=0o644,
    )
    run(["usermod", "-aG", "ssl-cert", "xrdp"])
    run(["systemctl", "enable", "xrdp"])
    run(["systemctl", "restart", "xrdp-sesman"])
    run(["systemctl", "restart", "xrdp"])

    log("正在等待 xrdp 完成初始化并监听 127.0.0.1:3389…")
    wait_xrdp_loopback_ready(timeout=12.0)
    log("步骤 3 完成：XFCE 与 xrdp 已就绪，仅监听 127.0.0.1:3389，并已启用双向剪贴板通道。")


def setup_chrome(options):
    username = optional_work_username()
    machine = os.uname().machine
    if machine != "x86_64":
        log(f"跳过步骤 4：Google Chrome 官方未提供 Linux {machine} 安装包，本步骤仅支持 x86_64 Ubuntu。")
        return
    apt(["curl", "ca-certificates", "gnupg"])
    log("正在导入 Google Chrome 官方软件源密钥…")
    key_text = run(["curl", "-fsSL", "--retry", "3", "https://dl.google.com/linux/linux_signing_key.pub"]).stdout
    with tempfile.TemporaryDirectory(prefix="vps-desk-chrome-") as tmpdir:
        out_gpg = Path(tmpdir) / "google.gpg"
        run(["gpg", "--batch", "--yes", "--dearmor", "--output", str(out_gpg)], stdin=key_text)
        Path("/etc/apt/keyrings").mkdir(parents=True, exist_ok=True)
        keyring_path = Path("/etc/apt/keyrings/vps-desk-google.gpg")
        keyring_path.write_bytes(out_gpg.read_bytes())
        os.chmod(keyring_path, 0o644)
    atomic_write(
        "/etc/apt/sources.list.d/vps-desk-google.sources",
        "Types: deb\nURIs: https://dl.google.com/linux/chrome/deb/\nSuites: stable\nComponents: main\nArchitectures: amd64\nSigned-By: /etc/apt/keyrings/vps-desk-google.gpg\n",
        mode=0o644,
    )
    refresh_apt_index(force=True)
    apt(["google-chrome-stable"])
    if username:
        write_user_file(
            username,
            "Desktop/Chrome.desktop",
            "[Desktop Entry]\nType=Application\nName=Google Chrome\nExec=google-chrome-stable\nIcon=google-chrome\nTerminal=false\n",
            mode=0o755,
        )
    else:
        log("提示：尚未创建工作用户，待完成步骤 1 后会自动创建 Chrome 桌面快捷方式。")
    ver = run(["google-chrome-stable", "--version"], check=False).stdout.strip()
    log(f"步骤 4 完成：{ver}")


def read_claude_version(username):
    proc = run_as_user(username, ["claude", "--version"], timeout=12)
    if proc.returncode != 0:
        return ""
    text = proc.stdout.strip()
    return text if text else ""


def fetch_text(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "VPSDesk/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace").strip()


def fetch_json(url, timeout=30):
    return json.loads(fetch_text(url, timeout=timeout))


def install_claude_standalone(username, machine):
    assert pwd is not None
    base = "https://downloads.claude.ai/claude-code-releases"
    log("正在获取 Claude Code CLI 官方稳定版本与校验信息…")
    release = fetch_text(f"{base}/stable", timeout=30)
    if not re.fullmatch(r"\d+\.\d+\.\d+", release):
        raise RuntimeError(f"无法解析 Claude Code 官方版本号：{release}")
    manifest = fetch_json(f"{base}/{release}/manifest.json", timeout=30)
    platform_key, expected_sha256 = parse_claude_manifest_checksum(manifest, machine)

    entry = pwd.getpwnam(username)
    with tempfile.TemporaryDirectory(prefix="vps-desk-claude-") as tmpdir:
        downloaded = Path(tmpdir) / "claude"
        log(f"正在下载 Claude Code CLI {release} ({platform_key})…")
        run(
            [
                "curl",
                "-fsSL",
                "--proto",
                "=https",
                "--connect-timeout",
                "12",
                "--max-time",
                "600",
                "--retry",
                "2",
                "-o",
                str(downloaded),
                f"{base}/{release}/{platform_key}/claude",
            ],
            timeout=660,
        )
        digest = hashlib.sha256(downloaded.read_bytes()).hexdigest()
        if digest != expected_sha256:
            raise RuntimeError("Claude Code CLI 下载文件 SHA-256 校验失败，已中止安装。")

        bin_dir = Path(entry.pw_dir) / ".local" / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        os.chown(Path(entry.pw_dir) / ".local", entry.pw_uid, entry.pw_gid)
        os.chown(bin_dir, entry.pw_uid, entry.pw_gid)
        dest = bin_dir / "claude"
        tmp_dest = bin_dir / f".claude.{secrets.token_hex(4)}.new"
        shutil.copyfile(downloaded, tmp_dest)
        os.chown(tmp_dest, entry.pw_uid, entry.pw_gid)
        os.chmod(tmp_dest, 0o755)
        os.replace(tmp_dest, dest)


def setup_claude(options):
    cfg = require_account()
    username = cfg["username"]
    apt(["curl", "ca-certificates", "git"])
    existing_ver = read_claude_version(username)
    if existing_ver:
        log(f"工作用户已安装 Claude Code CLI ({existing_ver})，保留现有安装。")
        return
    machine = os.uname().machine
    try:
        install_claude_standalone(username, machine)
    except Exception as standalone_err:
        log(f"直连二进制校验安装未成功（{standalone_err}），尝试官方安装脚本回退…")
        proc = run_as_user(
            username,
            ["bash", "-lc", "curl -fsSL https://claude.ai/install.sh | bash"],
            timeout=600,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Claude Code CLI 安装失败：{(proc.stderr or proc.stdout)[-600:]}")

    path_line = 'export PATH="$HOME/.local/bin:$PATH"'
    append_unique_user_line(username, ".profile", path_line)
    append_unique_user_line(username, ".bashrc", path_line)
    ver = read_claude_version(username)
    if not ver:
        raise RuntimeError("Claude Code CLI 安装后验证失败，请检查 ~/.local/bin/claude。")
    log(f"步骤 5 完成：{ver}（请在需要时由本人完成账号授权）。")


def format_host_port(host, port):
    clean = (host or "").strip()
    if clean.startswith("[") and clean.endswith("]"):
        clean = clean[1:-1]
    if ":" in clean:
        return f"[{clean}]:{port}"
    return f"{clean}:{port}"


def normalize_allow_ips(entries):
    normalized = []
    seen = set()
    for raw in entries or []:
        item = str(raw).strip()
        if not item:
            continue
        try:
            if "/" in item:
                canonical = str(ipaddress.ip_network(item, strict=False))
            else:
                canonical = str(ipaddress.ip_address(item))
        except ValueError as exc:
            raise RuntimeError(f"白名单 IP/网段格式无效：{item}") from exc
        if canonical not in seen:
            seen.add(canonical)
            normalized.append(canonical)
    return normalized


def compute_magpie_allow_ips(mode, user_allowed_ips=None):
    if mode not in MAGPIE_MODES:
        raise RuntimeError(f"不支持的 Magpie 连接模式：{mode}")
    if mode == "tailscale":
        return normalize_allow_ips([*TAILSCALE_CIDRS, *MAGPIE_LOCAL_BRIDGE_CIDRS])
    if mode == "ssh_tunnel":
        return normalize_allow_ips(MAGPIE_LOCAL_BRIDGE_CIDRS)
    user_ips = normalize_allow_ips(user_allowed_ips or [])
    if not user_ips:
        return []
    return normalize_allow_ips([*user_ips, *MAGPIE_LOCAL_BRIDGE_CIDRS])


def build_magpie_docker_run_args(
    web_key,
    public_host,
    mode="tailscale",
    allowed_ips=None,
    tailscale_ip="",
):
    if mode not in MAGPIE_MODES:
        raise RuntimeError(f"不支持的 Magpie 连接模式：{mode}")
    gateway_publish = (
        f"127.0.0.1:{MAGPIE_GATEWAY_PORT}:{MAGPIE_GATEWAY_PORT}"
        if mode == "ssh_tunnel"
        else f"{MAGPIE_GATEWAY_PORT}:{MAGPIE_GATEWAY_PORT}"
    )
    args = [
        "docker",
        "run",
        "-d",
        "--name",
        MAGPIE_CONTAINER,
        "--restart",
        "unless-stopped",
        "-p",
        gateway_publish,
        "-p",
        f"127.0.0.1:{MAGPIE_WEB_PORT}:{MAGPIE_WEB_PORT}",
        "-e",
        f"MAGPIE_WEB_KEY={web_key}",
    ]
    if mode == "tailscale" and tailscale_ip:
        args.extend(["-e", f"MAGPIE_PUBLIC_URL=http://{format_host_port(tailscale_ip, MAGPIE_GATEWAY_PORT)}"])
    elif mode == "ssh_tunnel":
        args.extend(["-e", f"MAGPIE_PUBLIC_URL=http://127.0.0.1:{MAGPIE_LOCAL_TUNNEL_PORT}"])
    elif mode == "direct_ip" and public_host:
        args.extend(["-e", f"MAGPIE_PUBLIC_URL=http://{format_host_port(public_host, MAGPIE_GATEWAY_PORT)}"])

    allow_list = compute_magpie_allow_ips(mode, allowed_ips)
    if allow_list:
        args.extend(["-e", f"MAGPIE_ALLOW_IPS={','.join(allow_list)}"])

    args.extend(
        [
            "-v",
            f"{MAGPIE_VOLUME}:/config",
            MAGPIE_IMAGE,
            "web",
            "--addr",
            f"0.0.0.0:{MAGPIE_WEB_PORT}",
            "--no-open",
        ]
    )
    return args


def extract_magpie_gateway_key(output):
    match = re.search(r"(sk-magpie-[A-Za-z0-9_-]+)", output or "")
    return match.group(1) if match else ""


def read_tailscale_ipv4():
    if shutil.which("tailscale") is None:
        return ""
    proc = run(["tailscale", "ip", "-4"], check=False, timeout=6)
    if proc.returncode != 0:
        return ""
    for line in proc.stdout.splitlines():
        cand = line.strip()
        if not cand:
            continue
        try:
            return str(ipaddress.IPv4Address(cand))
        except ValueError:
            continue
    return ""


def ensure_tailscale_installed():
    if shutil.which("tailscale") is not None:
        run(["systemctl", "enable", "--now", "tailscaled"], check=False, timeout=20)
        return
    log("未检测到 Tailscale，正在安装官方 Tailscale 客户端…")
    apt(["curl", "ca-certificates"])
    stream(["bash", "-lc", "curl -fsSL https://tailscale.com/install.sh | sh"], timeout=600)
    run(["systemctl", "enable", "--now", "tailscaled"], check=False, timeout=20)
    if shutil.which("tailscale") is None:
        raise RuntimeError("Tailscale 安装失败，请检查 VPS 网络连接。")


def verify_magpie_gateway_http(gateway_key, port=MAGPIE_GATEWAY_PORT):
    url = f"http://127.0.0.1:{port}/v1/models"
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {gateway_key}",
            "User-Agent": "VPSDesk/0.1",
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=10) as resp:
            status = getattr(resp, "status", 200)
            return (200 <= status < 300), status, ""
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(300).decode("utf-8", errors="replace").strip()
        except Exception:
            pass
        return False, exc.code, body
    except Exception as exc:
        return False, 0, str(exc)


def read_magpie_config():
    path = STATE / "magpie.json"
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def magpie_container_running():
    if shutil.which("docker") is None:
        return False
    proc = run(
        ["docker", "inspect", "-f", "{{.State.Running}}", MAGPIE_CONTAINER],
        check=False,
        timeout=10,
    )
    return proc.returncode == 0 and proc.stdout.strip() == "true"


def install_magpie_claude_code():
    proc = run(
        ["docker", "exec", MAGPIE_CONTAINER, "magpie", "claude-code", "install", "--yes"],
        check=False,
        timeout=600,
    )
    if proc.returncode != 0:
        proc = run(
            ["docker", "exec", "-i", MAGPIE_CONTAINER, "magpie", "claude-code", "install"],
            stdin="y\n",
            check=False,
            timeout=600,
        )
    output = "\n".join(part.strip() for part in (proc.stdout, proc.stderr) if part and part.strip())
    for line in output.splitlines()[-12:]:
        log(line)
    if proc.returncode != 0:
        raise RuntimeError(f"Magpie 容器内安装 Claude Code CLI 失败：{output[-600:]}")


def is_ufw_active(strict=False):
    if shutil.which("ufw") is None:
        return False
    c_env = {**os.environ, "LC_ALL": "C", "LANG": "C"}
    proc = run(["ufw", "status"], check=False, timeout=8, env=c_env)
    if strict and (proc.returncode or not re.search(r"^Status: (?:active|inactive)$", proc.stdout, re.MULTILINE)):
        raise RuntimeError("无法确认 UFW 状态，请检查防火墙服务。")
    return "Status: active" in (proc.stdout or "")


def setup_magpie(options):
    username = optional_work_username()
    saved = read_magpie_config() or {}

    mode = (options.get("mode") or saved.get("mode") or "tailscale").strip()
    if mode not in MAGPIE_MODES:
        raise RuntimeError(f"不支持的 Magpie 连接模式：{mode}")

    raw_allowed = options.get("allowedIps")
    if raw_allowed is None:
        raw_allowed = saved.get("allowedIps") or []
    user_allowed_ips = normalize_allow_ips(raw_allowed) if mode == "direct_ip" else []

    public_host = (options.get("publicHost") or saved.get("publicHost") or "").strip()

    if mode == "tailscale":
        ensure_tailscale_installed()
    tailscale_ip = read_tailscale_ipv4() if mode == "tailscale" else ""

    if shutil.which("docker") is None:
        log("未检测到 Docker，正在安装 docker.io…")
        apt(["docker.io"])
    run(["systemctl", "enable", "--now", "docker"])

    docker_ready = False
    for _ in range(15):
        if run(["docker", "info"], check=False, timeout=8).returncode == 0:
            docker_ready = True
            break
        time.sleep(1)
    if not docker_ready:
        raise RuntimeError("Docker 守护进程未就绪，请检查 systemctl status docker。")

    web_key = saved.get("webKey") or secrets.token_hex(16)
    gateway_key = saved.get("gatewayKey") or ""

    log(f"正在拉取官方 Magpie Docker 镜像：{MAGPIE_IMAGE}…")
    stream(["docker", "pull", MAGPIE_IMAGE], timeout=900)

    log(f"正在启动 Magpie Docker 容器（模式：{mode}，保留数据卷 {MAGPIE_VOLUME}）…")
    run(["docker", "rm", "-f", MAGPIE_CONTAINER], check=False, timeout=30)
    run(
        build_magpie_docker_run_args(
            web_key=web_key,
            public_host=public_host,
            mode=mode,
            allowed_ips=user_allowed_ips,
            tailscale_ip=tailscale_ip,
        ),
        timeout=60,
    )

    log("正在等待 Magpie 网关健康检查通过…")
    healthy = False
    for _ in range(30):
        probe = run(["docker", "exec", MAGPIE_CONTAINER, "magpie", "healthcheck"], check=False, timeout=10)
        if probe.returncode == 0:
            healthy = True
            break
        time.sleep(2)
    if not healthy:
        logs = run(["docker", "logs", "--tail", "30", MAGPIE_CONTAINER], check=False, timeout=10).stdout
        raise RuntimeError(f"Magpie 容器启动超时或未通过健康检查：{logs[-600:]}")

    log("正在 Magpie Docker 容器内预装 Claude Code CLI（用于 Claude 订阅登录与请求转发）…")
    install_magpie_claude_code()

    if gateway_key:
        ok, status, _ = verify_magpie_gateway_http(gateway_key)
        if not ok and status == 401:
            log("检测到已保存的网关密钥在当前容器内已失效，将重新生成专属网关密钥…")
            gateway_key = ""

    if not gateway_key:
        log("正在为本机客户端生成专属 Magpie 网关密钥…")
        key_proc = run(
            ["docker", "exec", MAGPIE_CONTAINER, "magpie", "gateway-key", "add", "vps-desk-client"],
            check=True,
            timeout=20,
        )
        gateway_key = extract_magpie_gateway_key(key_proc.stdout + "\n" + key_proc.stderr)
        if not gateway_key:
            raise RuntimeError("未能从 magpie gateway-key add 输出中解析到有效的 sk-magpie 密钥。")

    log("正在实测宿主机 127.0.0.1:3425 网关端口映射与密钥鉴权…")
    verified = False
    last_status = 0
    last_detail = ""
    for _ in range(5):
        ok, status, detail = verify_magpie_gateway_http(gateway_key)
        if ok:
            verified = True
            break
        last_status, last_detail = status, detail
        time.sleep(1)
    if not verified:
        raise RuntimeError(
            f"Magpie 网关自检失败（HTTP {last_status}）：{last_detail or '无法通过 127.0.0.1:3425 访问网关'}"
        )

    if mode == "direct_ip" and is_ufw_active():
        log(f"检测到 VPS 已启用 UFW，正在追加放行 TCP {MAGPIE_GATEWAY_PORT}…")
        run(
            ["ufw", "allow", f"{MAGPIE_GATEWAY_PORT}/tcp", "comment", "VPS Desk Magpie"],
            check=False,
            timeout=15,
            env={**os.environ, "LC_ALL": "C", "LANG": "C"},
        )

    record = {
        "webKey": web_key,
        "webPort": MAGPIE_WEB_PORT,
        "gatewayPort": MAGPIE_GATEWAY_PORT,
        "gatewayKey": gateway_key,
        "publicHost": public_host,
        "mode": mode,
        "allowedIps": user_allowed_ips,
        "claudeCodeInstalled": True,
    }
    atomic_write(STATE / "magpie.json", json.dumps(record, ensure_ascii=False), mode=0o600)

    web_url = f"http://127.0.0.1:{MAGPIE_WEB_PORT}/?k={web_key}"
    if username:
        write_magpie_desktop_shortcut(username, web_url)
    else:
        log("提示：尚未创建工作用户，待完成步骤 1 后会自动创建 Magpie Web 桌面快捷方式。")
    info = read_magpie_info(public_host)
    log(
        f"步骤 6 完成：容器内 Claude Code CLI 已就绪，网关自检 HTTP 200 通过；"
        f"VPS 网页配置地址 {info['webUrl']}；远程网关地址 {info['gatewayUrl']}"
    )


def read_magpie_info(fallback_host=""):
    saved = read_magpie_config()
    if not saved:
        raise RuntimeError("请先完成步骤 6：安装 Magpie 环境。")
    web_port = int(saved.get("webPort") or MAGPIE_WEB_PORT)
    gw_port = int(saved.get("gatewayPort") or MAGPIE_GATEWAY_PORT)
    web_key = saved.get("webKey", "")
    mode = saved.get("mode") or "direct_ip"
    if mode not in MAGPIE_MODES:
        mode = "direct_ip"
    host = (fallback_host or saved.get("publicHost") or "").strip()
    tailscale_installed = shutil.which("tailscale") is not None
    tailscale_ip = read_tailscale_ipv4() if tailscale_installed else ""

    if mode == "tailscale":
        gateway_url = (
            f"http://{format_host_port(tailscale_ip, gw_port)}"
            if tailscale_ip
            else f"http://<VPS_Tailscale_IP>:{gw_port}"
        )
    elif mode == "ssh_tunnel":
        gateway_url = f"http://127.0.0.1:{MAGPIE_LOCAL_TUNNEL_PORT}"
    else:
        gateway_url = (
            f"http://{format_host_port(host, gw_port)}"
            if host
            else f"http://<VPS_IP>:{gw_port}"
        )

    return {
        "running": magpie_container_running(),
        "mode": mode,
        "allowedIps": list(saved.get("allowedIps") or []),
        "claudeCodeInstalled": bool(saved.get("claudeCodeInstalled", False)),
        "tailscaleInstalled": tailscale_installed,
        "tailscaleIp": tailscale_ip,
        "webUrl": f"http://127.0.0.1:{web_port}/?k={web_key}",
        "webPort": web_port,
        "gatewayUrl": gateway_url,
        "gatewayPort": gw_port,
        "gatewayKey": saved.get("gatewayKey", ""),
        "tunnelActive": False,
        "tunnelPort": MAGPIE_LOCAL_TUNNEL_PORT,
        "sshTunnelCommand": "",
    }


def validate_wg_port(port):
    try:
        val = int(port)
    except (TypeError, ValueError) as exc:
        raise RuntimeError(f"WireGuard 监听端口无效：{port}") from exc
    if not (1 <= val <= 65535):
        raise RuntimeError(f"WireGuard 监听端口必须在 1 到 65535 之间：{val}")
    return val


def detect_default_ipv4_interface(route_output=None):
    if route_output is None:
        proc = run(["ip", "-4", "route", "show", "default"], check=False, timeout=8)
        route_output = proc.stdout if proc.returncode == 0 else ""
    match = re.search(r"\bdev\s+([A-Za-z0-9_.:@-]{1,32})\b", route_output or "")
    if not match:
        raise RuntimeError("无法检测 VPS 默认 IPv4 出口网卡，请检查服务器网络路由。")
    return match.group(1)


def render_wg_server_conf(server_privkey, client_pubkey, preshared_key, listen_port, out_iface):
    port = validate_wg_port(listen_port)
    if not re.fullmatch(r"[A-Za-z0-9_.:@-]{1,32}", out_iface or ""):
        raise RuntimeError(f"非法出口网卡名称：{out_iface}")
    post_up = (
        "sysctl -w net.ipv4.ip_forward=1; "
        "iptables -C FORWARD -i %i -j ACCEPT 2>/dev/null || iptables -A FORWARD -i %i -j ACCEPT; "
        "iptables -C FORWARD -o %i -j ACCEPT 2>/dev/null || iptables -A FORWARD -o %i -j ACCEPT; "
        f"iptables -t nat -C POSTROUTING -s {WG_SUBNET} -o {out_iface} -j MASQUERADE 2>/dev/null || "
        f"iptables -t nat -A POSTROUTING -s {WG_SUBNET} -o {out_iface} -j MASQUERADE; "
        "iptables -t mangle -C FORWARD -i %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || "
        "iptables -t mangle -A FORWARD -i %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"
    )
    post_down = (
        "iptables -D FORWARD -i %i -j ACCEPT 2>/dev/null || true; "
        "iptables -D FORWARD -o %i -j ACCEPT 2>/dev/null || true; "
        f"iptables -t nat -D POSTROUTING -s {WG_SUBNET} -o {out_iface} -j MASQUERADE 2>/dev/null || true; "
        "iptables -t mangle -D FORWARD -i %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true"
    )
    return (
        "[Interface]\n"
        f"Address = {WG_SERVER_IP}\n"
        f"ListenPort = {port}\n"
        f"PrivateKey = {server_privkey}\n"
        "SaveConfig = false\n"
        f"PostUp = {post_up}\n"
        f"PostDown = {post_down}\n\n"
        "[Peer]\n"
        f"PublicKey = {client_pubkey}\n"
        f"PresharedKey = {preshared_key}\n"
        f"AllowedIPs = {WG_CLIENT_IP}\n"
    )


def render_wg_client_conf(client_privkey, server_pubkey, preshared_key, endpoint_host, listen_port, client_ip=WG_CLIENT_IP):
    port = validate_wg_port(listen_port)
    endpoint = format_host_port(endpoint_host, port)
    return (
        "[Interface]\n"
        f"PrivateKey = {client_privkey}\n"
        f"Address = {client_ip}\n"
        "DNS = 1.1.1.1, 8.8.8.8\n"
        "MTU = 1280\n\n"
        "[Peer]\n"
        f"PublicKey = {server_pubkey}\n"
        f"PresharedKey = {preshared_key}\n"
        f"Endpoint = {endpoint}\n"
        "AllowedIPs = 0.0.0.0/1, 128.0.0.0/1\n"
        "PersistentKeepalive = 25\n"
    )


def read_wireguard_config():
    path = STATE / "wireguard.json"
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def wireguard_interface_running(name=WG_INTERFACE):
    if shutil.which("wg") is None:
        return False
    proc = run(["wg", "show", name, "public-key"], check=False, timeout=8)
    return proc.returncode == 0 and proc.stdout.strip() not in ("", "(none)")


def choose_wg_network(routes):
    used = []
    for route in routes:
        dest = route.get("dst", "default")
        if dest not in ("default", "0.0.0.0/0"):
            used.append(ipaddress.ip_network(dest, strict=False))
    candidates = [WG_SUBNET] + [f"10.66.{i}.0/24" for i in range(1, 255)]
    candidates += [f"172.29.{i}.0/24" for i in range(1, 255)]
    for subnet in candidates:
        network = ipaddress.ip_network(subnet)
        if all(not network.overlaps(other) for other in used):
            return subnet
    raise RuntimeError("没有可用的 WireGuard IPv4 子网，请检查现有路由。")


def wg_interface(record):
    name = record.get("interface", WG_INTERFACE)
    if not re.fullmatch(r"wg0|vpsdesk[0-9]{0,3}", name):
        raise RuntimeError("WireGuard 接口名称无效。")
    return name


def wg_path(name):
    return WG_CONF_PATH.with_name(f"{name}.conf")


def select_wg_interface():
    names = set(run(["wg", "show", "interfaces"]).stdout.split())
    names.update(item["ifname"] for item in json.loads(run(["ip", "-j", "link", "show"]).stdout))
    for i in range(100):
        name = "vpsdesk" + (str(i) if i else "")
        path = wg_path(name)
        if name not in names and not path.exists() and not path.is_symlink():
            return name
    raise RuntimeError("没有可用的 WireGuard 接口名。")


def check_wg_owner(record):
    name = wg_interface(record)
    path = wg_path(name)
    if path.is_symlink() or not path.is_file():
        raise RuntimeError(f"无法核对 {path} 的归属，请检查配置。")
    content = path.read_text(encoding="utf-8")
    digest = record.get("configHash")
    if digest:
        owned = hashlib.sha256(content.encode()).hexdigest() == digest
    else:
        # Only migrate an exact match of the old single-peer configuration.
        owned = content == render_wg_server_conf(
            record["serverPrivateKey"], record["clientPublicKey"], record["presharedKey"],
            record["listenPort"], record["outboundInterface"],
        )
    if not owned:
        raise RuntimeError(f"{path} 已被其他程序或用户修改，请先核对，已保留现有配置。")
    if wireguard_interface_running(name):
        current = run(["wg", "show", name, "public-key"]).stdout.strip()
        peers = set(run(["wg", "show", name, "peers"]).stdout.split())
        expected = set(re.findall(r"^PublicKey = (.+)$", content, re.MULTILINE))
        if current != record["serverPublicKey"] or peers != expected:
            raise RuntimeError(f"{name} 运行中的密钥或设备与配置文件不一致。")
    return content


def wg_key_pair():
    private = run(["wg", "genkey"]).stdout.strip()
    public = run(["wg", "pubkey"], stdin=private + "\n").stdout.strip()
    return private, public


def wg_device_id(value):
    if not re.fullmatch(r"[a-f0-9]{32}", value or ""):
        raise RuntimeError("本机 WireGuard 设备标识无效。")
    return value


def wg_clients(record):
    if "clients" not in record:
        record["clients"] = {"legacy": {
            "public": record["clientPublicKey"], "private": record["clientPrivateKey"],
            "psk": record["presharedKey"], "address": WG_CLIENT_IP,
        }}
    return record["clients"]


def add_wg_client(record, device):
    clients = wg_clients(record)
    if device in clients:
        return clients[device]
    network = ipaddress.ip_network(record.get("subnet", WG_SUBNET))
    taken = {c["address"] for c in clients.values()}
    for index in range(2, network.num_addresses - 1):
        address = f"{network[index]}/32"
        if address not in taken:
            private, public = wg_key_pair()
            peer = {"public": public, "private": private, "address": address,
                    "psk": run(["wg", "genpsk"]).stdout.strip()}
            clients[device] = peer
            return peer
    raise RuntimeError("WireGuard 子网的客户端地址已用完。")


def peer_section(peer):
    return (f"\n[Peer]\nPublicKey = {peer['public']}\n"
            f"PresharedKey = {peer['psk']}\nAllowedIPs = {peer['address']}\n")


def wg_rules(record):
    iface = record["outboundInterface"]
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", iface):
        raise RuntimeError("出口网卡名称无效。")
    network = ipaddress.ip_network(record["subnet"])
    rules = [
        ("filter", "FORWARD", f"-i %i -o {iface} -s {network} -j ACCEPT"),
        ("filter", "FORWARD", f"-i {iface} -o %i -d {network} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"),
        ("nat", "POSTROUTING", f"-s {network} -o {iface} -j MASQUERADE"),
        ("mangle", "FORWARD", "-i %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"),
    ]
    return [(table, chain, f"-m comment --comment vps-desk-%i {rule}") for table, chain, rule in rules]


def cleanup_partial_wg_rules(record):
    # A failed PostUp may leave earlier rules installed without running PostDown.
    for table, chain, rule in wg_rules(record):
        spec = [chain, *rule.replace("%i", wg_interface(record)).split()]
        prefix = ["iptables", "-w", "5", "-t", table]
        if run([*prefix, "-C", *spec], check=False).returncode == 0:
            run([*prefix, "-D", *spec])


def managed_server_conf(record):
    network = ipaddress.ip_network(record["subnet"])
    lines = ["[Interface]", f"Address = {network[1]}/{network.prefixlen}",
             f"ListenPort = {record['listenPort']}", f"PrivateKey = {record['serverPrivateKey']}",
             "SaveConfig = false"]
    for table, chain, rule in wg_rules(record):
        prefix = f"iptables -w 5 -t {table}"
        spec = f"{chain} {rule}"
        lines.append(f"PostUp = {prefix} -C {spec} 2>/dev/null || {prefix} -A {spec}")
        lines.append(f"PostDown = {prefix} -D {spec} 2>/dev/null || true")
    return "\n".join(lines) + "\n" + "".join(peer_section(c) for c in wg_clients(record).values())


def save_wg_record(record, config):
    record["configHash"] = hashlib.sha256(config.encode()).hexdigest()
    atomic_write(STATE / "wireguard.json", json.dumps(record, ensure_ascii=False), mode=0o600)


def register_wg_peer(record, device):
    name = wg_interface(record)
    original = check_wg_owner(record)
    if device in wg_clients(record):
        return
    peer = add_wg_client(record, device)
    config = original + peer_section(peer)
    path = wg_path(name)
    # Add one peer without restarting other computers' sessions.
    atomic_write(path, config, mode=0o600)
    try:
        run(["wg", "set", name, "peer", peer["public"], "preshared-key", "/dev/stdin",
             "allowed-ips", peer["address"]], stdin=peer["psk"] + "\n", timeout=5)
        save_wg_record(record, config)
    except Exception:
        atomic_write(path, original, mode=0o600)
        run(["wg", "set", name, "peer", peer["public"], "remove"], timeout=5)
        raise


def wg_egress_interface(source=None, interface=None):
    args = ["ip", "-4", "route", "get", "1.1.1.1"]
    if source:
        args.extend(["from", source, "iif", interface])
    return detect_default_ipv4_interface(run(args, timeout=8).stdout)


def check_wg_service(record):
    name = wg_interface(record)
    if run(["wg", "show", name, "listen-port"]).stdout.strip() != str(record["listenPort"]):
        raise RuntimeError(f"{name} 的实际 UDP 端口和配置不一致。")
    if run(["wg", "show", name, "public-key"]).stdout.strip() != record["serverPublicKey"]:
        raise RuntimeError(f"{name} 的实际密钥和配置不一致。")
    if run(["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip() != "1":
        raise RuntimeError("VPS IPv4 转发未启用。")
    source = str(ipaddress.ip_network(record["subnet"])[2])
    if wg_egress_interface(source, name) != record["outboundInterface"]:
        raise RuntimeError("VPS 的转发路由与 NAT 网卡不一致，请检查策略路由。")
    for table, chain, rule in wg_rules(record):
        run(["iptables", "-w", "5", "-t", table, "-C", chain, *rule.replace("%i", name).split()])


def ufw_status():
    return run(["ufw", "status", "numbered"], env={**os.environ, "LC_ALL": "C"}, timeout=12).stdout


def remove_wg_ufw(tag):
    # A rule may exist for both address families. Delete from the bottom up.
    numbers = re.findall(r"^\[\s*(\d+)\].*# " + re.escape(tag) + r"\s*$", ufw_status(), re.MULTILINE)
    for number in sorted(map(int, numbers), reverse=True):
        run(["ufw", "--force", "delete", str(number)], timeout=15)


def restore_wg_file(path, previous):
    if previous is None:
        path.unlink(missing_ok=True)
    else:
        atomic_write(path, previous, mode=0o600)


def setup_wireguard(options):
    saved = read_wireguard_config()
    if not saved and (STATE / "wireguard.json").exists():
        raise RuntimeError("WireGuard 状态文件损坏，请先恢复配置。")
    record = saved or {}
    port = validate_wg_port(options.get("listenPort") or record.get("listenPort") or WG_DEFAULT_PORT)
    device = wg_device_id(options["deviceId"]) if options.get("deviceId") else "legacy"
    log("正在检查 WireGuard 服务端、出口路由和端口…")
    apt(["wireguard-tools", "iptables", "iproute2"])
    original = check_wg_owner(saved) if saved else None
    name = wg_interface(saved) if saved else select_wg_interface()
    path = wg_path(name)
    unit = f"wg-quick@{name}"
    active = run(["systemctl", "is-active", "--quiet", unit], check=False).returncode == 0
    enabled = run(["systemctl", "is-enabled", "--quiet", unit], check=False).returncode == 0
    if wireguard_interface_running(name) != active or (not saved and (active or enabled)):
        raise RuntimeError(f"检测到其他程序管理的接口或服务 {name}，已停止配置。")
    if not active or port != record.get("listenPort"):
        if run(["ss", "-H", "-lun", "sport", "=", f":{port}"]).stdout.strip():
            raise RuntimeError(f"UDP {port} 已被占用，请在热点设置中更换端口。")
    routes = json.loads(run(["ip", "-j", "-4", "route", "show", "table", "all"]).stdout)
    if not saved:
        private, public = wg_key_pair()
        record = {"serverPrivateKey": private, "serverPublicKey": public,
                  "clients": {}, "subnet": choose_wg_network(routes)}
    record.setdefault("subnet", WG_SUBNET)
    record.update(interface=name, listenPort=port, outboundInterface=wg_egress_interface(),
                  publicHost=(options.get("publicHost") or record.get("publicHost") or "").strip())
    if active:
        source = str(ipaddress.ip_network(record["subnet"])[2])
        record["outboundInterface"] = wg_egress_interface(source, name)
    add_wg_client(record, device)
    config = managed_server_conf(record)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    forwarding = WG_FORWARD_PATH.read_text() if WG_FORWARD_PATH.exists() else None
    previous = run(["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip()
    ufw = is_ufw_active(strict=True)
    added_tag = None
    started = False
    try:
        # Stop before replacing the file so wg-quick uses the original PostDown rules.
        if active:
            run(["systemctl", "stop", unit], timeout=30)
        atomic_write(WG_FORWARD_PATH, "net.ipv4.ip_forward=1\n", mode=0o600)
        run(["sysctl", "-w", "net.ipv4.ip_forward=1"], timeout=15)
        atomic_write(path, config, mode=0o600)
        started = True
        run(["systemctl", "start", unit], timeout=30)
        if ufw:
            before = ufw_status()
            allow = rf"^\[\s*\d+\]\s+{port}/udp\s+ALLOW(?: IN)?\s+Anywhere(?:\s|$)"
            if not re.search(allow, before, re.MULTILINE):
                added_tag = f"VPS Desk WireGuard {secrets.token_hex(6)}"
                run(["ufw", "allow", f"{port}/udp", "comment", added_tag],
                    timeout=15, env={**os.environ, "LC_ALL": "C"})
                if not re.search(allow, ufw_status(), re.MULTILINE):
                    raise RuntimeError(f"UFW 未确认放行 UDP {port}。")
        check_wg_service(record)
        if not enabled:
            run(["systemctl", "enable", unit], timeout=20)
        save_wg_record(record, config)
    except Exception as exc:
        failures = []

        def restore(label, fn, *args):
            try:
                fn(*args)
            except Exception:
                failures.append(label)

        if started:
            restore("停止新服务", run, ["systemctl", "stop", unit])
            restore("本次转发规则", cleanup_partial_wg_rules, record)
            if not enabled:
                restore("取消自启", run, ["systemctl", "disable", unit])
        if added_tag:
            restore("UFW", remove_wg_ufw, added_tag)
        restore("配置文件", restore_wg_file, path, original)
        restore("转发配置", restore_wg_file, WG_FORWARD_PATH, forwarding)
        restore("转发开关", run, ["sysctl", "-w", f"net.ipv4.ip_forward={previous}"])
        if active:
            restore("恢复原服务", run, ["systemctl", "start", unit])
        if failures:
            raise RuntimeError(f"{exc}，回滚未完成：{'、'.join(failures)}") from exc
        raise
    log(f"已核对 {name}、UDP {port} 和出口 NAT 网卡 {record['outboundInterface']}。请确认云安全组已放行该端口。")


def read_wireguard_info(fallback_host="", device_id="", register=False):
    if not STATE.is_dir():
        raise RuntimeError("请先完成步骤 7：配置 WireGuard 热点。")
    with open(STATE / "install.lock", "a") as lock:
        if fcntl:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise RuntimeError("服务端正在配置，请稍后重试。") from exc
        saved = read_wireguard_config()
        if not saved:
            raise RuntimeError("请先完成步骤 7：配置 WireGuard 热点。")
        device = wg_device_id(device_id) if device_id else "legacy"
        listen_port = validate_wg_port(saved["listenPort"])
        host = (fallback_host or saved.get("publicHost") or "").strip()
        if not host:
            raise RuntimeError("缺少 WireGuard 连接地址（VPS 入口 IP）。")
        running = wireguard_interface_running(wg_interface(saved))
        if register and running:
            register_wg_peer(saved, device)
        peer = wg_clients(saved).get(device)
        client_conf = ""
        if peer:
            client_conf = render_wg_client_conf(
                peer["private"], saved["serverPublicKey"], peer["psk"], host, listen_port, peer["address"]
            )
        return {
            "running": running,
            "listenPort": listen_port,
            "endpointHost": host,
            "endpoint": format_host_port(host, listen_port),
            "outboundInterface": saved.get("outboundInterface", ""),
            "serverPublicKey": saved["serverPublicKey"],
            "clientAddress": peer["address"] if peer else "",
            "clientConfig": client_conf,
        }


def stdlib_egress_probe(host="api.ipify.org"):
    infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
    if not infos:
        raise RuntimeError("无法解析出口检测服务的 IPv4 地址。")
    addr = infos[0][4][0]
    ctx = ssl.create_default_context()
    with socket.create_connection((addr, 443), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            tls.settimeout(10)
            tls.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: VPSDesk/0.1\r\nConnection: close\r\n\r\n".encode("ascii"))
            resp = http.client.HTTPResponse(tls)
            resp.begin()
            if resp.status != 200:
                raise RuntimeError(f"出口 IP 检测返回异常状态：{resp.status}")
            body = resp.read(64).decode("ascii", errors="replace").strip()
            return str(ipaddress.IPv4Address(body))


def egress_probe():
    for host in ("api.ipify.org", "checkip.amazonaws.com"):
        try:
            if shutil.which("curl") is None:
                return stdlib_egress_probe(host)
            proc = run(["curl", "-q", "--noproxy", "*", "-4", "-fsS", "--connect-timeout", "5",
                        "--max-time", "12", f"https://{host}/"], timeout=15)
            return str(ipaddress.IPv4Address(proc.stdout.strip()))
        except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired, http.client.HTTPException):
            continue
    raise RuntimeError("两个 IPv4 出口检测服务均不可用，请检查 VPS 的 DNS 和 HTTPS 连接。")


def read_os_info():
    info = {}
    os_release = Path("/etc/os-release")
    if os_release.is_file():
        for line in os_release.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                info[k.strip()] = v.strip().strip('"')
    return info


def read_memory_stats():
    total = avail = 0
    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        text = meminfo.read_text(encoding="utf-8")
        m_total = re.search(r"MemTotal:\s+(\d+)", text)
        m_avail = re.search(r"MemAvailable:\s+(\d+)", text)
        if m_total:
            total = int(m_total.group(1)) * 1024
        if m_avail:
            avail = int(m_avail.group(1)) * 1024
    used = max(0, total - avail) if total else 0
    return used, total


def read_cpu_percent():
    try:
        def snap():
            parts = Path("/proc/stat").read_text(encoding="utf-8").splitlines()[0].split()[1:]
            vals = [int(x) for x in parts[:8]]
            idle = vals[3] + vals[4]
            return idle, sum(vals)

        i1, t1 = snap()
        time.sleep(0.15)
        i2, t2 = snap()
        dt = t2 - t1
        return round(100.0 * (1.0 - (i2 - i1) / dt), 1) if dt > 0 else 0.0
    except Exception:
        return None


def read_assigned_ips():
    ips = []
    proc = run(["ip", "-j", "-4", "address", "show"], check=False, timeout=8)
    if proc.returncode != 0 or not proc.stdout.strip():
        return ips
    try:
        for iface in json.loads(proc.stdout):
            for addr in iface.get("addr_info", []):
                if addr.get("scope") == "global" and addr.get("local"):
                    cand = addr["local"]
                    try:
                        if ipaddress.IPv4Address(cand).is_global:
                            ips.append(cand)
                    except ValueError:
                        continue
    except ValueError:
        pass
    return ips


def active_jobs():
    found = []
    if not JOBS_DIR.is_dir():
        return found
    for job_dir in sorted(JOBS_DIR.iterdir()):
        meta_path = job_dir / "meta.json"
        result_path = job_dir / "result.json"
        if not meta_path.is_file() or result_path.is_file():
            continue
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            pid = meta.get("pid")
            alive = isinstance(pid, int) and Path(f"/proc/{pid}").exists()
            if alive:
                found.append({"jobId": job_dir.name, "operation": meta.get("operation", "")})
        except (OSError, ValueError):
            continue
    return found


def inspect():
    info = read_os_info()
    cfg = read_account_config() if is_root() else None
    username = cfg["username"] if cfg and run(["id", cfg["username"]], check=False).returncode == 0 else ""
    work_has_sudo = False
    if username:
        groups = run(["id", "-Gn", username], check=False).stdout.split()
        work_has_sudo = "sudo" in groups

    timezone = run(["timedatectl", "show", "-p", "Timezone", "--value"], check=False).stdout.strip()
    locale_text = Path("/etc/default/locale").read_text(encoding="utf-8") if Path("/etc/default/locale").is_file() else ""
    m_lang = re.search(r'(?m)^LANG="?([^\s"]+)', locale_text)
    system_locale = m_lang.group(1) if m_lang else ""

    localized = False
    loc_state = STATE / "localization.json"
    if loc_state.is_file():
        try:
            desired = json.loads(loc_state.read_text(encoding="utf-8"))
            localized = (
                timezone == desired.get("timezone")
                and bool(desired.get("locale"))
                and desired.get("locale") == system_locale
            )
        except (OSError, ValueError):
            localized = False

    xrdp_active = run(["systemctl", "is-active", "--quiet", "xrdp"], check=False).returncode == 0
    sesman_active = run(["systemctl", "is-active", "--quiet", "xrdp-sesman"], check=False).returncode == 0
    xrdp_loopback = XRDP_INI.is_file() and "port=tcp://127.0.0.1:3389" in XRDP_INI.read_text(encoding="utf-8")
    desktop_ready = (
        package_installed("xfce4-session")
        and package_installed("xorgxrdp")
        and xrdp_loopback
        and xrdp_active
        and sesman_active
    )

    chrome_ver = ""
    if Path("/usr/bin/google-chrome-stable").exists():
        chrome_ver = run(["google-chrome-stable", "--version"], check=False).stdout.strip()

    claude_ver = read_claude_version(username) if username else ""
    magpie_saved = read_magpie_config() if is_root() else None
    magpie_ready = magpie_container_running() and magpie_saved is not None
    magpie_mode = (magpie_saved or {}).get("mode", "") if magpie_ready else ""
    wg_saved = read_wireguard_config() if is_root() else None
    wg_ready = bool(wg_saved) and wireguard_interface_running(wg_interface(wg_saved))
    wg_port = int((wg_saved or {}).get("listenPort") or WG_DEFAULT_PORT) if wg_ready else WG_DEFAULT_PORT
    mem_used, mem_total = read_memory_stats()
    disk = shutil.disk_usage("/")

    statuses = {
        "account": bool(username) and bool(cfg and cfg.get("hostname") == os.uname().nodename),
        "localization": localized,
        "desktop": desktop_ready,
        "chrome": bool(chrome_ver),
        "claude": bool(claude_ver),
        "magpie": magpie_ready,
        "wireguard": wg_ready,
    }

    return {
        "osId": info.get("ID", ""),
        "osName": info.get("PRETTY_NAME", ""),
        "osVersion": info.get("VERSION_ID", ""),
        "architecture": os.uname().machine,
        "cpuCount": os.cpu_count() or 1,
        "cpuPercent": read_cpu_percent(),
        "memoryUsedBytes": mem_used,
        "memoryTotalBytes": mem_total,
        "diskUsedBytes": disk.used,
        "diskTotalBytes": disk.total,
        "hostname": os.uname().nodename,
        "workUsername": username,
        "workHasSudo": work_has_sudo,
        "assignedIps": read_assigned_ips(),
        "timezone": timezone,
        "systemLocale": system_locale,
        "chromeVersion": chrome_ver,
        "claudeVersion": claude_ver,
        "desktopReady": desktop_ready,
        "magpieReady": magpie_ready,
        "magpieMode": magpie_mode,
        "wireguardReady": wg_ready,
        "wireguardPort": wg_port,
        "rebootRequired": Path("/var/run/reboot-required").exists(),
        "statuses": statuses,
        "activeJobs": active_jobs() if is_root() else [],
    }


def run_operation(op, options):
    mapping = {
        "account": setup_account,
        "localization": setup_localization,
        "desktop": setup_desktop,
        "chrome": setup_chrome,
        "claude": setup_claude,
        "magpie": setup_magpie,
        "wireguard": setup_wireguard,
    }
    if op not in mapping:
        raise RuntimeError(f"未知操作：{op}")
    mapping[op](options or {})


def run_worker(job_id):
    global _LOG_FILE
    job_dir = JOBS_DIR / job_id
    req = json.loads((job_dir / "request.json").read_text(encoding="utf-8"))
    op = req["op"]
    options = req.get("options") or {}
    meta_path = job_dir / "meta.json"
    atomic_write(meta_path, json.dumps({"operation": op, "pid": os.getpid(), "startedAt": time.time()}), mode=0o600)

    STATE.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE, 0o700)
    with open(job_dir / "log.txt", "a", encoding="utf-8") as log_handle:
        _LOG_FILE = log_handle
        try:
            with open(STATE / "install.lock", "a") as lock_handle:
                if fcntl is not None:
                    try:
                        fcntl.flock(lock_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        raise RuntimeError("另一个部署任务正在运行，请等待其完成。")
                run_operation(op, options)
            atomic_write(job_dir / "result.json", json.dumps({"ok": True}), mode=0o600)
        except Exception as exc:
            log(f"错误：{exc}")
            atomic_write(job_dir / "result.json", json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), mode=0o600)
        finally:
            _LOG_FILE = None
            (job_dir / "request.json").unlink(missing_ok=True)


def start_job(op, options):
    if op not in LONG_OPERATIONS:
        raise RuntimeError(f"不支持后台执行的操作：{op}")
    STATE.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE, 0o700)
    JOBS_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(JOBS_DIR, 0o700)

    running = active_jobs()
    if running:
        raise RuntimeError("服务器上已有部署任务正在运行，请等待其完成。")

    job_id = secrets.token_hex(16)
    job_dir = JOBS_DIR / job_id
    job_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    agent_copy = job_dir / "agent.py"
    atomic_write(agent_copy, Path(__file__).read_text(encoding="utf-8"), mode=0o700)
    atomic_write(job_dir / "request.json", json.dumps({"op": op, "options": options}, ensure_ascii=False), mode=0o600)
    atomic_write(job_dir / "log.txt", "", mode=0o600)

    cmd = [sys.executable, "-u", str(agent_copy), "--worker", job_id]
    if shutil.which("systemd-run"):
        proc = run(
            ["systemd-run", "--quiet", f"--unit=vps-desk-job-{job_id}", "--collect", *cmd],
            check=False,
            timeout=15,
        )
        if proc.returncode == 0:
            return {"jobId": job_id, "operation": op}

    subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    return {"jobId": job_id, "operation": op}


def poll_job(job_id, offset):
    if not re.fullmatch(r"[a-f0-9]{32}", job_id or ""):
        raise RuntimeError("任务 ID 无效。")
    job_dir = JOBS_DIR / job_id
    if not job_dir.is_dir():
        raise RuntimeError("未找到对应的后台任务。")
    log_path = job_dir / "log.txt"
    lines = []
    next_offset = max(0, int(offset))
    if log_path.is_file():
        data = log_path.read_bytes()
        if next_offset < len(data):
            chunk = data[next_offset:]
            next_offset = len(data)
            lines = [ln for ln in chunk.decode("utf-8", errors="replace").splitlines() if ln]
    result_path = job_dir / "result.json"
    if result_path.is_file():
        outcome = json.loads(result_path.read_text(encoding="utf-8"))
        return {
            "lines": lines,
            "nextOffset": next_offset,
            "done": True,
            "ok": bool(outcome.get("ok")),
            "error": outcome.get("error"),
        }
    return {"lines": lines, "nextOffset": next_offset, "done": False, "ok": False, "error": None}


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == "--worker":
        run_worker(sys.argv[2])
        return
    if len(sys.argv) < 2:
        raise RuntimeError("缺少请求文件参数。")
    req_path = Path(sys.argv[1])
    request = json.loads(req_path.read_text(encoding="utf-8"))
    req_path.unlink(missing_ok=True)
    op = request.get("op", "")
    options = request.get("options") or {}

    if op == "inspect":
        result(inspect())
        return
    if op == "egress_probe":
        result({"ip": egress_probe()})
        return
    if not is_root():
        raise RuntimeError("此操作需要 root 或免密 sudo 权限。")
    if op == "account_info":
        cfg = require_account()
        result(
            {
                "username": cfg["username"],
                "password": cfg["password"],
                "hostname": cfg.get("hostname", ""),
            }
        )
        return
    if op == "magpie_info":
        result(read_magpie_info(options.get("publicHost", "")))
        return
    if op == "wireguard_info":
        result(read_wireguard_info(options.get("publicHost", ""), options.get("deviceId", ""), options.get("register", False)))
        return
    if op == "job_poll":
        result(poll_job(options.get("jobId", ""), options.get("offset", 0)))
        return
    if request.get("background") and op in LONG_OPERATIONS:
        result(start_job(op, options))
        return
    run_operation(op, options)
    result(inspect())


if __name__ == "__main__":
    try:
        main()
    except Exception as err:
        result({"__error__": str(err)})
        sys.exit(1)
