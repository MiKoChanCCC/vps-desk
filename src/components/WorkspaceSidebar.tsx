import { useState } from "react";
import { isSplitIngressEgress } from "../lib/deployState";
import { api } from "../lib/tauri";
import type { IpIntelligence, ServerInfo } from "../types/api";

const VPS_LINK_URL = "https://www.rainyun.com/MTMxNTY4Mw==_";
const GITHUB_LINK_URL = "https://github.com/MiKoChanCCC/vps-desk";

interface WorkspaceSidebarProps {
  server: ServerInfo;
  ipIntel: IpIntelligence | null;
  ipIntelLoading: boolean;
  egressProbing: boolean;
  rdpLaunching: boolean;
  clipboardHint: string | null;
  onRefreshEgress: () => void;
  onOpenDesktop: () => void;
  onOpenRdpSettings: () => void;
  onOpenCredentials: () => void;
  onOpenTerminal: () => void;
  onSwitchServer: () => void;
}

export function WorkspaceSidebar({
  server,
  ipIntel,
  ipIntelLoading,
  egressProbing,
  rdpLaunching,
  clipboardHint,
  onRefreshEgress,
  onOpenDesktop,
  onOpenRdpSettings,
  onOpenCredentials,
  onOpenTerminal,
  onSwitchServer,
}: WorkspaceSidebarProps) {
  const [hideIps, setHideIps] = useState(false);
  const [showAssignedIps, setShowAssignedIps] = useState(false);

  const mask = (ip: string) => (hideIps ? "•••.•••.•••.•••" : ip || "未检测到");
  const split = isSplitIngressEgress(server.ingressIp, server.observedEgressIp);

  return (
    <header className="top-bar">
      <div className="top-bar-header">
        <div className="top-bar-identity">
          <div className="status-pill online">
            <span className="dot" /> 已连接
          </div>
          <h2 className="host-title" title={server.hostname}>
            {server.hostname || server.ingressIp}
          </h2>
          <span className="host-sub">
            {server.osName || `Ubuntu ${server.osVersion}`} · {server.architecture}
          </span>
        </div>
        <div className="top-bar-tools">
          <button
            type="button"
            className="ghost-btn small"
            onClick={() => void api.openExternalUrl(VPS_LINK_URL)}
            title={VPS_LINK_URL}
          >
            自用VPS推荐
          </button>
          <button
            type="button"
            className="ghost-btn small"
            onClick={() => void api.openExternalUrl(GITHUB_LINK_URL)}
            title={GITHUB_LINK_URL}
          >
            GitHub
          </button>
          <button type="button" className="ghost-btn small" onClick={onSwitchServer}>
            切换服务器
          </button>
        </div>
      </div>

      <div className="top-bar-cards">
        <section className="side-card top-ip-card">
          <div className="card-head">
            <h3>出入口 IP 与网络信息</h3>
            <div className="head-tools">
              {split && <span className="badge info">出入口分离</span>}
              <button
                type="button"
                className="link-btn"
                onClick={() => setHideIps((v) => !v)}
              >
                {hideIps ? "显示" : "隐藏"}
              </button>
            </div>
          </div>

          <div className="ip-inline-grid">
            <div className="ip-cell">
              <span className="kv-label">入口 IP</span>
              <code className="kv-val">{mask(server.ingressIp)}</code>
            </div>
            <div className="ip-cell">
              <span className="kv-label">出口 IP</span>
              <div className="egress-val-wrap">
                <code className="kv-val">
                  {egressProbing ? "检测中…" : mask(server.observedEgressIp)}
                </code>
                <button
                  type="button"
                  className="link-btn"
                  disabled={egressProbing}
                  onClick={onRefreshEgress}
                  title="重新从 VPS 探测真实对外出口 IPv4"
                >
                  刷新
                </button>
              </div>
            </div>
            <div className="ip-cell">
              <span className="kv-label">出口归属</span>
              <span className="kv-val">
                {ipIntelLoading ? "查询中…" : ipIntel?.location || "暂不可用"}
              </span>
            </div>
          </div>

          {server.assignedIps.length > 1 && (
            <div className="assigned-ips-block">
              <button
                type="button"
                className="link-btn"
                onClick={() => setShowAssignedIps((v) => !v)}
              >
                网卡已绑定 {server.assignedIps.length} 个公网 IPv4{" "}
                {showAssignedIps ? "▲" : "▼"}
              </button>
              {showAssignedIps && (
                <ul className="assigned-ip-list inline">
                  {server.assignedIps.map((ip) => (
                    <li key={ip}>
                      <code>{mask(ip)}</code>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </section>

        <section className="side-card top-actions-card">
          <div className="card-head">
            <h3>远程连接</h3>
          </div>
          <div className="top-action-row">
            <button
              type="button"
              className="primary-btn small"
              disabled={!server.desktopReady || rdpLaunching}
              onClick={onOpenDesktop}
            >
              {rdpLaunching ? "正在启动…" : "一键打开远程桌面"}
            </button>
            <button
              type="button"
              className="secondary-btn small"
              onClick={onOpenRdpSettings}
            >
              分辨率设置
            </button>
            <button
              type="button"
              className="secondary-btn small"
              disabled={!server.statuses?.account}
              onClick={onOpenCredentials}
            >
              工作账户
            </button>
            <button
              type="button"
              className="secondary-btn small"
              onClick={onOpenTerminal}
            >
              打开本机 SSH 终端
            </button>
          </div>
          {server.desktopReady && clipboardHint && (
            <div className="inline-hint" role="status">{clipboardHint}</div>
          )}
        </section>
      </div>
    </header>
  );
}
