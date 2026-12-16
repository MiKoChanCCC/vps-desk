import {
  buildRemainingQueue,
  canDeployStep,
  getNextRecommendedStep,
  isChromeSupported,
  magpieModeLabel,
  needsHotspotStop,
  STEP_CATALOG,
} from "../lib/deployState";
import type {
  AccountConfig,
  HotspotStatus,
  LocaleConfig,
  MagpieConfig,
  ServerInfo,
  StepId,
  WireGuardConfig,
} from "../types/api";

interface DeployPanelProps {
  server: ServerInfo;
  accountConfig: AccountConfig;
  localeConfig: LocaleConfig | null;
  magpieConfig: MagpieConfig;
  wireguardConfig: WireGuardConfig;
  hotspotStatus: HotspotStatus | null;
  hotspotBusy: boolean;
  ipIntelLoading: boolean;
  activeStep: StepId | null;
  stepLogs: Record<string, string[]>;
  busy: boolean;
  onDeployOne: (step: StepId) => void;
  onDeployRemaining: (queue: StepId[]) => void;
  onOpenAccountModal: () => void;
  onOpenMagpieConfigModal: () => void;
  onOpenMagpieModal: () => void;
  onOpenWireGuardModal: () => void;
  onStartHotspot: () => void;
  onStopHotspot: () => void;
}

export function DeployPanel({
  server,
  accountConfig,
  localeConfig,
  magpieConfig,
  wireguardConfig,
  hotspotStatus,
  hotspotBusy,
  ipIntelLoading,
  activeStep,
  stepLogs,
  busy,
  onDeployOne,
  onDeployRemaining,
  onOpenAccountModal,
  onOpenMagpieConfigModal,
  onOpenMagpieModal,
  onOpenWireGuardModal,
  onStartHotspot,
  onStopHotspot,
}: DeployPanelProps) {
  const statuses = server.statuses || {};
  const canStopHotspot = needsHotspotStop(hotspotStatus);
  const chromeSupported = isChromeSupported(server.architecture);
  const localeReady = Boolean(localeConfig?.timezone && localeConfig?.locale);
  const nextStep = getNextRecommendedStep(statuses, server.architecture);
  const remainingQueue = buildRemainingQueue(statuses, server.architecture);

  function renderSubtitle(id: StepId, fallback: string) {
    if (id === "account") {
      if (statuses.account) {
        return `工作用户：${server.workUsername} · 主机名：${server.hostname}${server.workHasSudo ? " · 已含 sudo" : ""}`;
      }
      return `待创建工作用户：${accountConfig.username}${accountConfig.hostname ? ` · 主机名：${accountConfig.hostname}` : " · 自动生成主机名"}${accountConfig.grantSudo ? " · 含 sudo" : ""}`;
    }
    if (id === "localization") {
      if (ipIntelLoading) {
        return "正在根据出口 IP 自动匹配时区与系统语言…";
      }
      if (localeConfig) {
        return `推荐配置：${localeConfig.timezone} · ${localeConfig.locale}`;
      }
      if (statuses.localization && server.timezone) {
        return `当前配置：${server.timezone} · ${server.systemLocale}`;
      }
      return "未能自动获取推荐时区，请点击上方「刷新」重试。";
    }
    if (id === "chrome") {
      if (!chromeSupported) {
        return `当前服务器架构为 ${server.architecture}，Google Chrome 官方未提供 Linux ARM64 安装包，流程将自动跳过。`;
      }
      if (server.chromeVersion) {
        return `已安装：${server.chromeVersion}`;
      }
    }
    if (id === "claude" && server.claudeVersion) {
      return `已安装：${server.claudeVersion}`;
    }
    if (id === "magpie") {
      const modeText = magpieModeLabel(
        server.magpieReady && server.magpieMode ? server.magpieMode : magpieConfig.mode
      );
      if (server.magpieReady) {
        return `运行中 · ${modeText} · 容器内已预装 Claude Code CLI · VPS 网页端 127.0.0.1:3430`;
      }
      const extra =
        magpieConfig.mode === "direct_ip"
          ? magpieConfig.allowedIps.length > 0
            ? `（白名单 ${magpieConfig.allowedIps.length} 个 IP）`
            : "（对所有 IP 开放）"
          : "";
      return `已选连接方案：${modeText}${extra} · 自动预装容器内 Claude Code CLI`;
    }
    if (id === "wireguard") {
      const port = server.wireguardPort || wireguardConfig.listenPort || 51820;
      const ssid = hotspotStatus?.ssid || wireguardConfig.ssid || "VPS-Desk-Hotspot";
      const egress = hotspotStatus?.vpsEgressIp || server.observedEgressIp || server.ingressIp;
      if (hotspotStatus?.active) {
        if (hotspotStatus.systemSharing) return hotspotStatus.platformNote;
        return `热点运行中 · Wi-Fi：${ssid} · 密码：${hotspotStatus.passphrase} · VPS 出口 IP：${egress} · ${hotspotStatus.platformNote}`;
      }
      if (canStopHotspot) return "热点未完整启动，请点击「关闭」清理隧道和网络设置。";
      if (hotspotStatus?.systemSharing) return `UDP ${port} · 请先在 macOS 设置中开启 Wi-Fi 互联网共享。`;
      if (server.wireguardReady) {
        return `VPS 服务端已就绪（UDP ${port}）· 热点：${ssid} · 点击「启动」在本机开启 VPS 出口热点`;
      }
      return `待部署 WireGuard 服务端（UDP ${port}）· 预设热点：${ssid}`;
    }
    return fallback;
  }

  return (
    <section className="main-panel">
      {server.rebootRequired && (
        <div className="alert warn">
          系统更新包含内核或基础库升级（检测到 <code>/var/run/reboot-required</code>），本程序不会自动重启，建议部署完成后择机重启服务器。
        </div>
      )}

      <div className="flow-timeline">
        {STEP_CATALOG.map((step, index) => {
          const done = Boolean(statuses[step.id]);
          const running = activeStep === step.id;
          const unsupported = step.id === "chrome" && !chromeSupported;
          const isCurrent = !done && !running && !unsupported && nextStep?.id === step.id;
          const isLast = index === STEP_CATALOG.length - 1;
          const allowed = canDeployStep(
            step.id,
            statuses,
            localeReady,
            server.architecture
          );
          const logs = stepLogs[step.id] || [];
          const lastLog = logs.length > 0 ? logs[logs.length - 1] : null;
          const nodeState = running
            ? "running"
            : done
              ? "done"
              : unsupported
                ? "unsupported"
                : isCurrent
                  ? "current"
                  : "upcoming";

          return (
            <div key={step.id} className={`flow-node ${nodeState}`}>
              <div className="flow-rail" aria-hidden="true">
                <div className="flow-dot">
                  {done ? "✓" : unsupported ? "—" : step.number}
                </div>
                {!isLast && (
                  <div className={`flow-connector ${done ? "done" : ""}`}>
                    <span className="flow-line" />
                    <span className="flow-arrow" />
                  </div>
                )}
              </div>

              <article className={`step-card ${nodeState}`}>
                <div className="step-top">
                  <div className="step-copy">
                    <div className="step-title-row">
                      <h3>{step.title}</h3>
                      {step.id === "wireguard" && (
                        <span className="badge warn">Beta</span>
                      )}
                      {step.id === "wireguard" && hotspotStatus?.active ? (
                        <span className="badge ok">热点运行中</span>
                      ) : (
                        done && <span className="badge ok">已完成</span>
                      )}
                      {running && <span className="badge info">配置中</span>}
                      {isCurrent && <span className="badge info">下一步</span>}
                      {step.id === "localization" && localeReady && !done && (
                        <span className="badge ok">已自动匹配</span>
                      )}
                      {unsupported && <span className="badge warn">ARM64 不支持</span>}
                    </div>
                    <p className="step-desc">{renderSubtitle(step.id, step.description)}</p>
                  </div>

                  <div className="step-actions">
                    {step.id === "account" && (
                      <button
                        type="button"
                        className="secondary-btn small"
                        disabled={busy}
                        onClick={onOpenAccountModal}
                      >
                        自定义
                      </button>
                    )}
                    {step.id === "magpie" && (
                      <button
                        type="button"
                        className="secondary-btn small"
                        disabled={busy}
                        onClick={onOpenMagpieConfigModal}
                      >
                        连接方式
                      </button>
                    )}
                    {step.id === "magpie" && done && (
                      <button
                        type="button"
                        className="secondary-btn small"
                        disabled={busy}
                        onClick={onOpenMagpieModal}
                      >
                        查看地址与密钥
                      </button>
                    )}
                    {step.id === "wireguard" && (
                      <button
                        type="button"
                        className="secondary-btn small"
                        disabled={busy || hotspotBusy}
                        onClick={onOpenWireGuardModal}
                      >
                        {hotspotStatus?.active ? "热点详情" : "热点设置"}
                      </button>
                    )}
                    {step.id === "wireguard" && (done || canStopHotspot) ? (
                      canStopHotspot ? (
                        <button
                          type="button"
                          className="danger-btn small"
                          disabled={busy || hotspotBusy}
                          onClick={onStopHotspot}
                        >
                          {hotspotBusy ? "关闭中…" : "关闭"}
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="primary-btn small"
                          disabled={busy || hotspotBusy}
                          onClick={onStartHotspot}
                        >
                          {hotspotBusy ? "启动中…" : "启动"}
                        </button>
                      )
                    ) : (
                      <button
                        type="button"
                        className={
                          done
                            ? "ghost-btn small"
                            : isCurrent
                              ? "primary-btn small"
                              : "secondary-btn small"
                        }
                        disabled={busy || !allowed}
                        onClick={() => onDeployOne(step.id)}
                      >
                        {unsupported
                          ? "已跳过"
                          : running
                            ? "配置中…"
                            : done
                              ? "重新应用"
                              : "一键配置"}
                      </button>
                    )}
                  </div>
                </div>

                {step.id === "wireguard" && (
                  <div className="step-guide">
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
                        云厂商外部安全组（阿里云 / 腾讯云 / AWS 等网页控制台）因宿主机网络层限制需要自己手动配置放行对应 UDP 端口（默认{" "}
                        <code>{server.wireguardPort || wireguardConfig.listenPort || 51820}</code>）。
                      </li>
                    </ol>
                  </div>
                )}

                {(running || lastLog) && (
                  <div className="step-log-box">
                    <div className="log-preview">{lastLog || "正在启动后台任务…"}</div>
                    {logs.length > 1 && (
                      <details>
                        <summary>查看最近 {logs.length} 条日志</summary>
                        <pre className="log-scroll">{logs.slice(-80).join("\n")}</pre>
                      </details>
                    )}
                  </div>
                )}
              </article>
            </div>
          );
        })}
      </div>

      <footer className="deploy-footer">
        <div className="footer-note">
          {nextStep
            ? `建议按流程节点依次配置，下一步：步骤 ${nextStep.number} · ${nextStep.title}（也支持直接点击任意节点跨步骤配置）。`
            : "所有流程节点已完成，可在上方一键打开远程桌面或查看 Magpie 网关地址。"}
        </div>
        {remainingQueue.length > 0 && (
          <button
            type="button"
            className="primary-btn"
            disabled={
              busy ||
              (remainingQueue.includes("localization") && !localeReady)
            }
            onClick={() => onDeployRemaining(remainingQueue)}
          >
            {busy ? "正在配置…" : `按顺序一键配置剩余 (${remainingQueue.length})`}
          </button>
        )}
      </footer>
    </section>
  );
}
