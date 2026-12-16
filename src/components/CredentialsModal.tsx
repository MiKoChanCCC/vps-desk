import { useState } from "react";
import type { RdpLaunchOutcome, WorkAccountInfo } from "../types/api";

interface CredentialsModalProps {
  account: WorkAccountInfo | null;
  rdpNotice: RdpLaunchOutcome | null;
  clipboardHint: string | null;
  onClose: () => void;
}

export function CredentialsModal({ account, rdpNotice, clipboardHint, onClose }: CredentialsModalProps) {
  const [copied, setCopied] = useState<string | null>(null);

  async function copyText(key: string, value: string) {
    await navigator.clipboard.writeText(value);
    setCopied(key);
    setTimeout(() => setCopied(null), 1500);
  }

  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <h3>{rdpNotice ? "远程桌面连接信息" : "工作账户凭据"}</h3>

        {rdpNotice?.status === "missingClient" && (
          <div className="alert warn">
            未检测到微软官方 <strong>Windows App</strong>（macOS 远程桌面客户端）。SSH 隧道已在{" "}
            <code>{rdpNotice.localAddress}</code> 就绪，请安装 Windows App 后连接：
            {rdpNotice.installUrl && (
              <div style={{ marginTop: 6 }}>
                <code>{rdpNotice.installUrl}</code>
              </div>
            )}
          </div>
        )}

        {rdpNotice?.status === "launched" && (
          <div className="alert info">
            已通过 SSH 隧道（<code>{rdpNotice.localAddress}</code>）唤起系统远程桌面客户端。
            {rdpNotice.passwordInjected
              ? "Windows 已自动填入临时凭据（关闭桌面窗口后自动清理）。"
              : "如客户端提示输入密码，可点击下方一键复制。"}
            {clipboardHint && <div>{clipboardHint}</div>}
          </div>
        )}

        {account && (
          <div className="cred-rows">
            <div className="cred-row">
              <span>工作用户名</span>
              <div className="cred-val">
                <code>{account.username}</code>
                <button
                  type="button"
                  className="ghost-btn small"
                  onClick={() => copyText("user", account.username)}
                >
                  {copied === "user" ? "已复制" : "复制"}
                </button>
              </div>
            </div>
            <div className="cred-row">
              <span>工作密码</span>
              <div className="cred-val">
                <code>{account.password}</code>
                <button
                  type="button"
                  className="ghost-btn small"
                  onClick={() => copyText("pass", account.password)}
                >
                  {copied === "pass" ? "已复制" : "复制"}
                </button>
              </div>
            </div>
          </div>
        )}

        <div className="modal-actions">
          <button type="button" className="primary-btn" onClick={onClose}>
            关闭
          </button>
        </div>
      </div>
    </div>
  );
}
