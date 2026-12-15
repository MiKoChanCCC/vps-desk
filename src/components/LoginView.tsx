import { useState } from "react";
import type { ConnectRequest, SavedProfileView } from "../types/api";

interface LoginViewProps {
  profiles: SavedProfileView[];
  connecting: boolean;
  error: string | null;
  onConnect: (req: ConnectRequest) => void;
  onDeleteProfile: (id: string) => void;
}

export function LoginView({
  profiles,
  connecting,
  error,
  onConnect,
  onDeleteProfile,
}: LoginViewProps) {
  const [host, setHost] = useState("");
  const [port, setPort] = useState("22");
  const [username, setUsername] = useState("root");
  const [password, setPassword] = useState("");
  const [rememberPassword, setRememberPassword] = useState(true);
  const [showPassword, setShowPassword] = useState(false);

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const parsedPort = Number(port) || 22;
    onConnect({
      host: host.trim(),
      port: parsedPort,
      username: username.trim(),
      password,
      useSavedPassword: false,
      rememberPassword,
      note: "",
    });
  }

  function connectSaved(p: SavedProfileView) {
    setHost(p.host);
    setPort(String(p.port));
    setUsername(p.username);
    if (p.hasSavedPassword) {
      onConnect({
        host: p.host,
        port: p.port,
        username: p.username,
        password: "",
        useSavedPassword: true,
        rememberPassword: true,
        note: p.note,
      });
    }
  }

  return (
    <div className="login-page">
      <div className="login-card">
        <div className="login-brand">
          <div className="brand-mark">VD</div>
          <div>
            <h1>VPS Desk</h1>
            <p>Ubuntu VPS 一键环境部署与安全远程桌面（Windows / macOS）</p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="login-form">
          <div className="field-row">
            <label className="field grow">
              <span>服务器 IP / 地址</span>
              <input
                type="text"
                value={host}
                onChange={(e) => setHost(e.target.value)}
                placeholder="例如 203.0.113.10"
                required
                disabled={connecting}
              />
            </label>
            <label className="field port-field">
              <span>SSH 端口</span>
              <input
                type="number"
                min={1}
                max={65535}
                value={port}
                onChange={(e) => setPort(e.target.value)}
                disabled={connecting}
              />
            </label>
          </div>

          <label className="field">
            <span>管理员用户名</span>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="root 或免密 sudo 用户"
              required
              disabled={connecting}
            />
          </label>

          <label className="field">
            <span>SSH 登录密码</span>
            <div className="password-input-wrap">
              <input
                type={showPassword ? "text" : "password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="输入服务器密码"
                required
                disabled={connecting}
              />
              <button
                type="button"
                className="ghost-btn"
                onClick={() => setShowPassword((v) => !v)}
              >
                {showPassword ? "隐藏" : "显示"}
              </button>
            </div>
          </label>

          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={rememberPassword}
              onChange={(e) => setRememberPassword(e.target.checked)}
              disabled={connecting}
            />
            <span>将密码安全保存到本机系统钥匙串（Windows 凭据管理器 / macOS Keychain）</span>
          </label>

          {error && <div className="alert error">{error}</div>}

          <button type="submit" className="primary-btn full" disabled={connecting}>
            {connecting ? "正在连接并检测服务器…" : "连接服务器"}
          </button>
        </form>

        {profiles.length > 0 && (
          <div className="saved-servers">
            <h2>已保存服务器</h2>
            <div className="saved-list">
              {profiles.map((p) => (
                <div key={p.id} className="saved-item">
                  <button
                    type="button"
                    className="saved-main"
                    disabled={connecting}
                    onClick={() => connectSaved(p)}
                  >
                    <strong>{p.note || p.host}</strong>
                    <small>
                      {p.username}@{p.host}:{p.port}
                      {p.hasSavedPassword ? " · 已保存密码" : " · 需输入密码"}
                    </small>
                  </button>
                  <button
                    type="button"
                    className="icon-btn danger"
                    title="移除记录"
                    disabled={connecting}
                    onClick={() => onDeleteProfile(p.id)}
                  >
                    删除
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
