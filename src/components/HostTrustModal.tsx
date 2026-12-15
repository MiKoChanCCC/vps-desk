import type { HostKeyChallenge } from "../types/api";

interface HostTrustModalProps {
  challenge: HostKeyChallenge;
  onAccept: () => void;
  onCancel: () => void;
}

export function HostTrustModal({ challenge, onAccept, onCancel }: HostTrustModalProps) {
  const changed = Boolean(challenge.previousFingerprint);
  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <h3>{changed ? "警告：服务器 SSH 指纹已变化" : "首次连接：核对服务器指纹"}</h3>
        <p className="modal-desc">
          {changed
            ? "检测到该服务器的主机密钥与之前保存的记录不一致。如果你刚刚重装过系统，可以点击「重新信任并连接」；否则请立即取消并核实服务器安全。"
            : "首次连接这台 Ubuntu VPS，请核对下方主机指纹，确认无误后再建立加密连接。"}
        </p>
        <div className="fingerprint-box">
          <div>
            <span>服务器</span>
            <code>
              {challenge.host}:{challenge.port}
            </code>
          </div>
          {challenge.previousFingerprint && (
            <div>
              <span>原指纹</span>
              <code className="warn-text">{challenge.previousFingerprint}</code>
            </div>
          )}
          <div>
            <span>新指纹</span>
            <code>{challenge.fingerprint}</code>
          </div>
        </div>
        <div className="modal-actions">
          <button type="button" className="secondary-btn" onClick={onCancel}>
            取消
          </button>
          <button
            type="button"
            className={changed ? "danger-btn" : "primary-btn"}
            onClick={onAccept}
          >
            {changed ? "重新信任并连接" : "信任并连接"}
          </button>
        </div>
      </div>
    </div>
  );
}
