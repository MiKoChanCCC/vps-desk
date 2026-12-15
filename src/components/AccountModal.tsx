import { useState } from "react";
import type { AccountConfig } from "../types/api";

interface AccountModalProps {
  initial: AccountConfig;
  onSave: (cfg: AccountConfig) => void;
  onClose: () => void;
}

export function AccountModal({ initial, onSave, onClose }: AccountModalProps) {
  const [username, setUsername] = useState(initial.username);
  const [hostname, setHostname] = useState(initial.hostname);
  const [password, setPassword] = useState(initial.password);
  const [grantSudo, setGrantSudo] = useState(initial.grantSudo);
  const [error, setError] = useState<string | null>(null);

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const u = username.trim();
    const h = hostname.trim();
    if (u === "root" || !/^[a-z][a-z0-9_-]{1,30}$/.test(u)) {
      setError("用户名须为 2–31 位小写字母、数字、下划线或短横线，且不能为 root。");
      return;
    }
    if (h && !/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(h)) {
      setError("机器名称须为 1–63 位字母、数字或短横线，首尾须为字母或数字。");
      return;
    }
    if (password && (password.length < 12 || password.length > 256)) {
      setError("自定义密码须为 12–256 位；留空则自动生成强随机密码。");
      return;
    }
    onSave({ username: u, hostname: h, password, grantSudo });
  }

  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <h3>自定义工作用户与机器名</h3>
        <form onSubmit={handleSubmit} className="modal-form">
          <label className="field">
            <span>普通工作用户名（非 root）</span>
            <input value={username} onChange={(e) => setUsername(e.target.value)} required />
          </label>
          <label className="field">
            <span>机器名 Hostname（留空自动生成 dev-xxxxxxxx）</span>
            <input
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              placeholder="留空自动生成"
            />
          </label>
          <label className="field">
            <span>工作用户密码（留空自动生成 20 位强随机密码）</span>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="至少 12 位，留空自动生成"
            />
          </label>
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={grantSudo}
              onChange={(e) => setGrantSudo(e.target.checked)}
            />
            <span>授予工作用户 sudo 权限（默认关闭以保持权限隔离）</span>
          </label>
          {error && <div className="alert error">{error}</div>}
          <div className="modal-actions">
            <button type="button" className="secondary-btn" onClick={onClose}>
              取消
            </button>
            <button type="submit" className="primary-btn">
              保存设置
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
