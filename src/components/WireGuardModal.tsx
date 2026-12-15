import { useState } from "react";
import type { HotspotStatus, WireGuardConfig, WireGuardInfo } from "../types/api";

interface WireGuardModalProps {
  initial: WireGuardConfig;
  vpsReady: boolean;
  vpsEgressIp: string;
  hotspotStatus: HotspotStatus | null;
  wgInfo: WireGuardInfo | null;
  busy: boolean;
  onSave: (cfg: WireGuardConfig) => void;
  onReapplyServer: (cfg: WireGuardConfig) => void;
  onClose: () => void;
}

export function WireGuardModal({
  initial,
  vpsReady,
  vpsEgressIp,
  hotspotStatus,
  wgInfo,
  busy,
  onSave,
  onReapplyServer,
  onClose,
}: WireGuardModalProps) {
  const [ssid, setSsid] = useState(initial.ssid || "VPS-Desk-Hotspot");
  const [passphrase, setPassphrase] = useState(initial.passphrase || "");
  const [listenPort, setListenPort] = useState(String(initial.listenPort || 51820));
  const [showPass, setShowPass] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState<string | null>(null);

  async function copy(key: string, val: string) {
    try {
      await navigator.clipboard.writeText(val);
      setCopied(key);
      setTimeout(() => setCopied(null), 1500);
    } catch {
      // ignore
    }
  }

  function buildValidated(): WireGuardConfig | null {
    setError(null);
    const port = Number(listenPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      setError("WireGuard UDP 端口须为 1–65535 之间的整数。");
      return null;
    }
    const cleanSsid = ssid.trim();
    if (!cleanSsid || cleanSsid.length > 32) {
      setError("热点 Wi-Fi 名称（SSID）须为 1–32 个字符。");
      return null;
    }
    if (passphrase.length < 8 || passphrase.length > 63) {
      setError("热点 Wi-Fi 密码须为 8–63 位可见 ASCII 字符（WPA2 要求）。");
      return null;
    }
    return {
      listenPort: port,
      ssid: cleanSsid,
      passphrase,
    };
  }

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const cfg = buildValidated();
    if (!cfg) return;
    onSave(cfg);
  }

  return (
    <div className="modal-backdrop">
      <form className="modal-card modal-wide" onSubmit={handleSubmit}>
        <div className="modal-title-row">
          <h3>WireGuard 热点设置与详情</h3>
          <div className="badge-group">
            <span className="badge warn">Beta</span>
            <span className={`badge ${vpsReady ? "ok" : "warn"}`}>
              VPS 服务端：{vpsReady ? "已就绪" : "未配置"}
            </span>
            {hotspotStatus && (
              <span className={`badge ${hotspotStatus.active ? "ok" : "info"}`}>
                本机热点：{hotspotStatus.active ? "运行中" : "未启动"}
              </span>
            )}
            {hotspotStatus && (
              <span className={`badge ${hotspotStatus.wireguardInstalled ? "ok" : "warn"}`}>
                本机 WireGuard：{hotspotStatus.wireguardInstalled ? "已安装" : "未安装"}
              </span>
            )}
          </div>
        </div>

        <p className="modal-desc">
          启动后，本机将建立到这台 VPS 的 WireGuard 隧道并开启 Wi-Fi 移动热点，通过系统共享转发（ICS / pf NAT）让连接该热点的手机/平板全部使用 VPS 出口 IP（<code>{vpsEgressIp || "探测中"}</code>）。
        </p>

        {hotspotStatus && !hotspotStatus.wireguardInstalled && (
          <div className="alert warn">
            未检测到本机 WireGuard 客户端：Windows 请先安装{" "}
            <code>winget install WireGuard.WireGuard</code>（或访问 wireguard.com/install），macOS 请运行{" "}
            <code>brew install wireguard-tools</code>。
          </div>
        )}

        {hotspotStatus?.platformNote && hotspotStatus.active && (
          <div className="alert info">{hotspotStatus.platformNote}</div>
        )}

        <div className="field-row" style={{ marginBottom: 12 }}>
          <label className="field grow">
            <span>热点 Wi-Fi 名称（SSID）</span>
            <input
              type="text"
              value={ssid}
              onChange={(e) => setSsid(e.target.value)}
              maxLength={32}
              placeholder="VPS-Desk-Hotspot"
              disabled={Boolean(hotspotStatus?.active)}
            />
          </label>

          <label className="field" style={{ width: 165 }}>
            <span>WireGuard UDP 端口</span>
            <input
              type="number"
              value={listenPort}
              onChange={(e) => setListenPort(e.target.value)}
              min={1}
              max={65535}
              disabled={Boolean(hotspotStatus?.active)}
            />
          </label>
        </div>

        <label className="field" style={{ marginBottom: 14 }}>
          <span>热点 Wi-Fi 密码（8–63 位 WPA2 密码）</span>
          <div className="password-input-wrap">
            <input
              type={showPass ? "text" : "password"}
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              maxLength={63}
              placeholder="至少 8 位字母/数字"
              disabled={Boolean(hotspotStatus?.active)}
            />
            <button
              type="button"
              className="ghost-btn small"
              onClick={() => setShowPass((v) => !v)}
            >
              {showPass ? "隐藏" : "显示"}
            </button>
            <button
              type="button"
              className="secondary-btn small"
              onClick={() => void copy("pass", passphrase)}
            >
              {copied === "pass" ? "已复制" : "复制"}
            </button>
          </div>
        </label>

        {wgInfo && (
          <div className="cred-rows">
            <div className="cred-row">
              <span>VPS WireGuard 接入点</span>
              <div className="cred-val">
                <code>{wgInfo.endpoint}</code>
              </div>
            </div>
            <div className="cred-row">
              <span>移动设备出口 IP</span>
              <div className="cred-val">
                <code>{vpsEgressIp || wgInfo.endpointHost}</code>
              </div>
            </div>
            <div className="cred-row">
              <span>WireGuard 客户端配置（.conf）</span>
              <div className="cred-val">
                <button
                  type="button"
                  className="ghost-btn small"
                  onClick={() => void copy("conf", wgInfo.clientConfig)}
                >
                  {copied === "conf" ? "已复制配置" : "复制 .conf"}
                </button>
              </div>
            </div>
          </div>
        )}

        <div className="step-guide" style={{ marginBottom: 12 }}>
          <div className="step-guide-title">使用说明（Beta）</div>
          <ol className="step-guide-list">
            <li>目前为 Beta 版本，此步骤用于在手机上订阅、过 KYC。</li>
            <li>
              下载并打开 Claude App 前需开启飞行模式、关闭定位、关闭手机流量，并确保{" "}
              <code>ip.net.coffee</code> 中的出入口 IP 都为你的 VPS 出口 IP 且无 DNS、WebRTC 泄露。
            </li>
            <li>iPhone 需要关闭 iCloud 专用代理（一般是关的）。</li>
            <li>建议把手机时区和语言在打开 Claude App 前和 KYC 前改成对应 IP 国家/地区（可选）。</li>
            <li>
              云厂商外部安全组（阿里云 / 腾讯云 / AWS 等网页控制台）因宿主机网络层限制需要自己手动配置放行{" "}
              <strong>UDP {listenPort || 51820}</strong>（本机 WireGuard 客户端与已启用的 VPS UFW 会在一键配置时自动处理）。
            </li>
          </ol>
        </div>

        <div className="alert info">
          点击「启动 / 关闭」时会请求一次本机管理员授权（UAC）以配置 WireGuard 网卡与热点共享，并自动检测 UDP 握手状态。
        </div>

        {error && <div className="alert error">{error}</div>}

        <div className="modal-actions modal-actions-split">
          <div className="modal-actions-left">
            {vpsReady && !hotspotStatus?.active && (
              <button
                type="button"
                className="secondary-btn"
                disabled={busy}
                onClick={() => {
                  const cfg = buildValidated();
                  if (cfg) onReapplyServer(cfg);
                }}
              >
                重新配置 VPS 服务端
              </button>
            )}
          </div>
          <div className="modal-actions-left">
            <button type="button" className="secondary-btn" onClick={onClose}>
              取消
            </button>
            {!hotspotStatus?.active && (
              <button type="submit" className="primary-btn">
                保存设置
              </button>
            )}
          </div>
        </div>
      </form>
    </div>
  );
}
