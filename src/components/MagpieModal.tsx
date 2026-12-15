import { useState } from "react";
import { magpieModeLabel } from "../lib/deployState";
import type { MagpieInfo } from "../types/api";

interface MagpieModalProps {
  info: MagpieInfo;
  tunnelBusy: boolean;
  refreshing: boolean;
  onStartTunnel: () => void;
  onStopTunnel: () => void;
  onRefresh: () => void;
  onChangeMode: () => void;
  onClose: () => void;
}

export function MagpieModal({
  info,
  tunnelBusy,
  refreshing,
  onStartTunnel,
  onStopTunnel,
  onRefresh,
  onChangeMode,
  onClose,
}: MagpieModalProps) {
  const [copied, setCopied] = useState<string | null>(null);

  async function copy(key: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(key);
      setTimeout(() => setCopied(null), 1500);
    } catch {
      // ignore clipboard errors
    }
  }

  const cliCmd = info.gatewayKey
    ? `magpie provider add remote-magpie ${info.gatewayKey} url=${info.gatewayUrl} id=vps`
    : `magpie provider add remote-magpie <网关密钥> url=${info.gatewayUrl} id=vps`;

  return (
    <div className="modal-backdrop">
      <div className="modal-card modal-wide">
        <div className="modal-title-row">
          <h3>Magpie 网关与网页配置地址</h3>
          <div className="badge-group">
            <span className={`badge ${info.running ? "ok" : "warn"}`}>
              {info.running ? "容器运行中" : "容器未运行"}
            </span>
            <span className="badge info">{magpieModeLabel(info.mode)}</span>
            <span className={`badge ${info.claudeCodeInstalled ? "ok" : "warn"}`}>
              容器 Claude Code CLI：{info.claudeCodeInstalled ? "已预装" : "未预装"}
            </span>
          </div>
        </div>

        <p className="modal-desc">
          <strong>第 1 步（在 VPS 远程桌面内操作）：</strong>
          在 VPS 远程桌面打开下方地址（或双击桌面「Magpie Web 控制台」），添加 Claude 供应商并登录账号。
        </p>

        <div className="cred-rows">
          <div className="cred-row">
            <span>VPS 网页端地址（端口 {info.webPort}）</span>
            <div className="cred-val">
              <code style={{ maxWidth: 270, overflow: "hidden", textOverflow: "ellipsis" }}>
                {info.webUrl}
              </code>
              <button
                type="button"
                className="ghost-btn small"
                onClick={() => void copy("web", info.webUrl)}
              >
                {copied === "web" ? "已复制" : "复制"}
              </button>
            </div>
          </div>
        </div>

        <div className="alert info">
          Claude 订阅登录提示：在浏览器完成授权后，页面会跳回 <code>localhost</code> 并显示「无法访问此网站」，这是容器环境下的正常现象——直接<strong>复制浏览器地址栏完整 URL</strong> 粘贴回 Magpie 登录弹窗的「回调 URL」输入框即可完成登录。
        </div>

        <p className="modal-desc">
          <strong>第 2 步（在你自己电脑的本机 Magpie 客户端操作）：</strong>
          打开本机 Magpie → <strong>供应商 → ＋ → Remote magpie</strong>，填入下方远程网关地址与网关密钥，即可通过这台 VPS 的网关使用 Claude。
        </p>

        {info.mode === "tailscale" && !info.tailscaleIp && (
          <div className="alert warn">
            VPS 上的 Tailscale 尚未完成登录，暂未分配 <code>100.x.x.x</code> 私有地址。请点击上方「打开本机 SSH 终端」执行：
            <code>sudo tailscale up</code>，用与你本机相同的 Tailscale 账号完成登录后，点击下方「刷新状态」即可自动获取专属地址。
          </div>
        )}

        {info.mode === "ssh_tunnel" && (
          <div className="cred-rows">
            <div className="cred-row">
              <span>
                本机 SSH 隧道状态：
                <strong>
                  {info.tunnelActive
                    ? `已开启（127.0.0.1:${info.tunnelPort} → VPS 127.0.0.1:${info.gatewayPort}）`
                    : "未开启"}
                </strong>
              </span>
              <div className="cred-val">
                {info.tunnelActive ? (
                  <button
                    type="button"
                    className="secondary-btn small"
                    disabled={tunnelBusy}
                    onClick={onStopTunnel}
                  >
                    {tunnelBusy ? "处理中…" : "关闭隧道"}
                  </button>
                ) : (
                  <button
                    type="button"
                    className="primary-btn small"
                    disabled={tunnelBusy || !info.running}
                    onClick={onStartTunnel}
                  >
                    {tunnelBusy ? "正在开启…" : "一键开启隧道"}
                  </button>
                )}
              </div>
            </div>
            {info.sshTunnelCommand && (
              <div className="cred-row">
                <span>独立终端隧道命令</span>
                <div className="cred-val">
                  <code style={{ maxWidth: 270, overflow: "hidden", textOverflow: "ellipsis" }}>
                    {info.sshTunnelCommand}
                  </code>
                  <button
                    type="button"
                    className="ghost-btn small"
                    onClick={() => void copy("ssh", info.sshTunnelCommand)}
                  >
                    {copied === "ssh" ? "已复制" : "复制"}
                  </button>
                </div>
              </div>
            )}
          </div>
        )}

        <div className="cred-rows">
          <div className="cred-row">
            <span>远程网关地址</span>
            <div className="cred-val">
              <code>{info.gatewayUrl}</code>
              <button
                type="button"
                className="ghost-btn small"
                onClick={() => void copy("gw", info.gatewayUrl)}
              >
                {copied === "gw" ? "已复制" : "复制"}
              </button>
            </div>
          </div>
          <div className="cred-row">
            <span>网关密钥</span>
            <div className="cred-val">
              <code style={{ maxWidth: 270, overflow: "hidden", textOverflow: "ellipsis" }}>
                {info.gatewayKey || "请在 VPS 网页端「网关 → 网关密钥」创建"}
              </code>
              {info.gatewayKey && (
                <button
                  type="button"
                  className="ghost-btn small"
                  onClick={() => void copy("key", info.gatewayKey)}
                >
                  {copied === "key" ? "已复制" : "复制"}
                </button>
              )}
            </div>
          </div>
          {info.mode === "direct_ip" && (
            <div className="cred-row">
              <span>IP 白名单（MAGPIE_ALLOW_IPS）</span>
              <div className="cred-val">
                <code>
                  {info.allowedIps.length > 0
                    ? info.allowedIps.join(", ")
                    : "对所有 IP 开放（仅凭网关密钥鉴权）"}
                </code>
              </div>
            </div>
          )}
          <div className="cred-row">
            <span>本机 CLI 快捷命令</span>
            <div className="cred-val">
              <button
                type="button"
                className="ghost-btn small"
                onClick={() => void copy("cli", cliCmd)}
              >
                {copied === "cli" ? "已复制命令" : "复制命令"}
              </button>
            </div>
          </div>
        </div>

        <div className={`alert ${info.mode === "direct_ip" && info.allowedIps.length === 0 ? "warn" : "info"}`}>
          {info.mode === "tailscale" && (
            <>
              安全说明：端口 <code>{info.webPort}</code> 仅绑定 VPS 回环；容器已配置 <code>MAGPIE_ALLOW_IPS</code> 仅放行 Tailscale 网段（<code>100.64.0.0/10</code>），公网无需开放 <code>{info.gatewayPort}</code> 端口，开关机后自动连通。
            </>
          )}
          {info.mode === "direct_ip" && info.allowedIps.length > 0 && (
            <>
              安全说明：端口 <code>{info.webPort}</code> 仅绑定 VPS 回环；VPS 系统内防火墙已自动放行 TCP <code>{info.gatewayPort}</code>，仅当使用阿里云 / 腾讯云 / AWS 等带外层安全组的云厂商时，才需在控制台放行（建议仅对上述白名单 IP 放行）。家庭宽带公网 IP 变动时，点击下方「切换连接方式」更新白名单并重新应用步骤 6 即可。
            </>
          )}
          {info.mode === "direct_ip" && info.allowedIps.length === 0 && (
            <>
              安全提醒：当前已对所有 IP 开放 TCP <code>{info.gatewayPort}</code> 端口（仅凭网关密钥鉴权，端口 <code>{info.webPort}</code> 仍仅绑定 VPS 回环）。<strong>请勿向任何人透露你的 VPS IP 地址和网关密钥</strong>；仅当使用阿里云 / 腾讯云 / AWS 等带外层安全组的云厂商时，才需在控制台放行 TCP <code>{info.gatewayPort}</code>。
            </>
          )}
          {info.mode === "ssh_tunnel" && (
            <>
              安全说明：端口 <code>{info.webPort}</code> 与 <code>{info.gatewayPort}</code> 均仅绑定 VPS 回环 <code>127.0.0.1</code>，无需修改云安全组。本地使用 <code>{info.tunnelPort}</code> 端口以避免与本机 Magpie 默认 <code>3425</code> 冲突；重启电脑或关闭本程序后需重新开启隧道。
            </>
          )}
        </div>

        <div className="modal-actions modal-actions-split">
          <div className="modal-actions-left">
            <button type="button" className="secondary-btn" onClick={onChangeMode}>
              切换连接方式
            </button>
            <button
              type="button"
              className="ghost-btn"
              disabled={refreshing}
              onClick={onRefresh}
            >
              {refreshing ? "刷新中…" : "刷新状态"}
            </button>
          </div>
          <button type="button" className="primary-btn" onClick={onClose}>
            关闭
          </button>
        </div>
      </div>
    </div>
  );
}
