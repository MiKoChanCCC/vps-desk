// VPS Desk — Copyright (c) 2026 MiKoChanCCC (https://github.com/MiKoChanCCC)
// Repository: https://github.com/MiKoChanCCC/vps-desk

import { useCallback, useEffect, useState } from "react";
import { AccountModal } from "./components/AccountModal";
import { CredentialsModal } from "./components/CredentialsModal";
import { DeployPanel } from "./components/DeployPanel";
import { HostTrustModal } from "./components/HostTrustModal";
import { LoginView } from "./components/LoginView";
import { MagpieConfigModal } from "./components/MagpieConfigModal";
import { MagpieModal } from "./components/MagpieModal";
import { RdpSettingsModal } from "./components/RdpSettingsModal";
import { WireGuardModal } from "./components/WireGuardModal";
import { WorkspaceSidebar } from "./components/WorkspaceSidebar";
import {
  getSkippedPrerequisites,
  recommendedLocaleFromIntel,
  STEP_CATALOG,
} from "./lib/deployState";
import { rdpClipboardHint } from "./lib/rdpClipboard";
import { api } from "./lib/tauri";
import type {
  AccountConfig,
  ConnectRequest,
  HostKeyChallenge,
  HotspotStatus,
  IpIntelligence,
  MagpieConfig,
  MagpieInfo,
  RdpClipboardStatus,
  RdpLaunchOutcome,
  RdpPreferences,
  SavedProfileView,
  ServerInfo,
  StepId,
  WireGuardConfig,
  WireGuardInfo,
  WorkAccountInfo,
} from "./types/api";

export default function App() {
  const [profiles, setProfiles] = useState<SavedProfileView[]>([]);
  const [connecting, setConnecting] = useState(false);
  const [loginError, setLoginError] = useState<string | null>(null);
  const [pendingConnect, setPendingConnect] = useState<ConnectRequest | null>(null);
  const [trustChallenge, setTrustChallenge] = useState<HostKeyChallenge | null>(null);

  const [server, setServer] = useState<ServerInfo | null>(null);
  const [ipIntel, setIpIntel] = useState<IpIntelligence | null>(null);
  const [ipIntelLoading, setIpIntelLoading] = useState(false);
  const [egressProbing, setEgressProbing] = useState(false);

  const [accountConfig, setAccountConfig] = useState<AccountConfig>({
    username: "work",
    hostname: "",
    password: "",
    grantSudo: false,
  });
  const [magpieConfig, setMagpieConfig] = useState<MagpieConfig>({
    mode: "tailscale",
    allowedIps: [],
  });
  const [wireguardConfig, setWireguardConfig] = useState<WireGuardConfig>({
    listenPort: 51820,
    ssid: "VPS-Desk-Hotspot",
    passphrase: "",
  });
  const [hotspotStatus, setHotspotStatus] = useState<HotspotStatus | null>(null);
  const [hotspotBusy, setHotspotBusy] = useState(false);
  const [showWireGuardModal, setShowWireGuardModal] = useState(false);
  const [wgInfo, setWgInfo] = useState<WireGuardInfo | null>(null);
  const [detectedLocalIp, setDetectedLocalIp] = useState("");
  const [detectingLocalIp, setDetectingLocalIp] = useState(false);
  const [detectLocalIpError, setDetectLocalIpError] = useState<string | null>(null);

  const [activeStep, setActiveStep] = useState<StepId | null>(null);
  const [pendingSkipStep, setPendingSkipStep] = useState<StepId | null>(null);
  const [pendingReapplyStep, setPendingReapplyStep] = useState<StepId | null>(null);
  const [stepLogs, setStepLogs] = useState<Record<string, string[]>>({});
  const [toast, setToast] = useState<string | null>(null);

  const [showAccountModal, setShowAccountModal] = useState(false);
  const [showMagpieConfigModal, setShowMagpieConfigModal] = useState(false);
  const [showSwitchConfirm, setShowSwitchConfirm] = useState(false);
  const [showRdpSettings, setShowRdpSettings] = useState(false);
  const [rdpPrefs, setRdpPrefs] = useState<RdpPreferences>({
    width: 1280,
    height: 800,
    resizeMode: "original",
    fullscreen: false,
  });
  const [rdpLaunching, setRdpLaunching] = useState(false);
  const [clipboardStatus, setClipboardStatus] = useState<RdpClipboardStatus | null>(null);
  const clipboardHint = clipboardStatus && rdpClipboardHint(clipboardStatus, rdpPrefs.resizeMode);
  const [credModalAccount, setCredModalAccount] = useState<WorkAccountInfo | null>(null);
  const [rdpNotice, setRdpNotice] = useState<RdpLaunchOutcome | null>(null);
  const [showCredModal, setShowCredModal] = useState(false);
  const [magpieInfo, setMagpieInfo] = useState<MagpieInfo | null>(null);
  const [magpieTunnelBusy, setMagpieTunnelBusy] = useState(false);
  const [magpieRefreshing, setMagpieRefreshing] = useState(false);

  const localeConfig = recommendedLocaleFromIntel(ipIntel);

  useEffect(() => {
    void refreshProfiles();
    void api.getRdpPreferences().then(setRdpPrefs).catch(() => {});
    void api.getWireGuardConfig().then(setWireguardConfig).catch(() => {});
    void api.getHotspotStatus().then(setHotspotStatus).catch(() => {});
    let unlisten: (() => void) | null = null;
    void api
      .onDeployLog((ev) => {
        setStepLogs((prev) => ({
          ...prev,
          [ev.step]: [...(prev[ev.step] || []), ev.line],
        }));
      })
      .then((fn) => {
        unlisten = fn;
      });
    return () => {
      if (unlisten) unlisten();
    };
  }, []);

  useEffect(() => {
    if (!hotspotStatus?.active || hotspotBusy) return;
    let cancelled = false;
    let timer: number;
    async function refreshHotspot() {
      const current = await api.getHotspotStatus().catch(() => null);
      if (cancelled) return;
      if (current) setHotspotStatus(current);
      if (current && !current.active) {
        showNotice(current.cleanupPending ? "热点已中断，请点击关闭完成清理。" : "热点已停止，请检查网络和启动日志。");
        return;
      }
      timer = window.setTimeout(refreshHotspot, 6000);
    }
    timer = window.setTimeout(refreshHotspot, 6000);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [hotspotStatus?.active, hotspotBusy]);

  useEffect(() => {
    if (!server?.desktopReady) return;
    let latest = 0;
    async function refreshClipboardStatus() {
      const request = ++latest;
      const status = await api.getRdpClipboardStatus().catch(() => "unknown" as const);
      if (request === latest) setClipboardStatus(status);
    }
    void refreshClipboardStatus();
    window.addEventListener("focus", refreshClipboardStatus);
    return () => {
      latest++;
      window.removeEventListener("focus", refreshClipboardStatus);
    };
  }, [server?.desktopReady]);

  async function refreshProfiles() {
    try {
      setProfiles(await api.listProfiles());
    } catch {
      // Ignore if running outside Tauri during dev
    }
  }

  function showNotice(msg: string) {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 4500);
  }

  const handleDetectLocalIp = useCallback(async () => {
    setDetectingLocalIp(true);
    setDetectLocalIpError(null);
    try {
      const ip = await api.detectLocalPublicIp();
      setDetectedLocalIp(ip);
    } catch (err) {
      setDetectLocalIpError(String(err));
    } finally {
      setDetectingLocalIp(false);
    }
  }, []);

  async function fetchIpIntel(ip: string) {
    if (!ip) return;
    setIpIntelLoading(true);
    try {
      const intel = await api.lookupIpIntel(ip);
      setIpIntel(intel);
    } catch {
      setIpIntel(null);
    } finally {
      setIpIntelLoading(false);
    }
  }

  async function handleConnect(req: ConnectRequest) {
    setConnecting(true);
    setLoginError(null);
    setPendingConnect(req);
    try {
      const outcome = await api.connectServer(req);
      if (outcome.status === "needsTrust") {
        setTrustChallenge(outcome.challenge);
        setConnecting(false);
        return;
      }
      setServer(outcome.server);
      setStepLogs({});
      setPendingSkipStep(null);
      setIpIntel(null);
      setMagpieInfo(null);
      setWgInfo(null);
      void api.getHotspotStatus().then(setHotspotStatus).catch(() => {});
      if (outcome.server.wireguardPort) {
        setWireguardConfig((prev) => ({
          ...prev,
          listenPort: outcome.server.wireguardPort || prev.listenPort,
        }));
      }
      if (outcome.server.workUsername) {
        setAccountConfig({
          username: outcome.server.workUsername,
          hostname: outcome.server.hostname,
          password: "",
          grantSudo: outcome.server.workHasSudo,
        });
      }
      if (outcome.server.magpieReady) {
        void api
          .getMagpieInfo()
          .then((info) => {
            setMagpieConfig({
              mode: info.mode,
              allowedIps: info.allowedIps || [],
            });
          })
          .catch(() => {});
      } else {
        setMagpieConfig({ mode: "tailscale", allowedIps: [] });
      }
      void refreshProfiles();
      if (outcome.server.observedEgressIp) {
        void fetchIpIntel(outcome.server.observedEgressIp);
      }
      if (outcome.server.activeJobs.length > 0) {
        const job = outcome.server.activeJobs[0];
        const stepId = job.operation as StepId;
        setActiveStep(stepId);
        try {
          const fresh = await api.resumeJob(job.jobId, job.operation);
          setServer(fresh);
        } catch (err) {
          showNotice(`恢复后台任务失败：${String(err)}`);
        } finally {
          setActiveStep(null);
        }
      }
    } catch (err) {
      setLoginError(String(err));
    } finally {
      setConnecting(false);
    }
  }

  async function handleAcceptTrust() {
    if (!trustChallenge || !pendingConnect) return;
    try {
      await api.confirmHostKey(
        trustChallenge.host,
        trustChallenge.port,
        trustChallenge.fingerprint
      );
      const req = pendingConnect;
      setTrustChallenge(null);
      await handleConnect(req);
    } catch (err) {
      setTrustChallenge(null);
      setLoginError(String(err));
    }
  }

  async function performDisconnectAndSwitch() {
    setShowSwitchConfirm(false);
    setPendingSkipStep(null);
    setPendingReapplyStep(null);
    await api.disconnectServer().catch(() => {});
    setServer(null);
    setIpIntel(null);
    setMagpieInfo(null);
    setStepLogs({});
    void refreshProfiles();
  }

  async function handleSwitchServer() {
    if (activeStep) {
      showNotice("当前有部署任务正在执行，请稍候再切换服务器。");
      return;
    }
    const tunnelOpen = await api.hasActiveRdpTunnel().catch(() => false);
    if (tunnelOpen) {
      setShowSwitchConfirm(true);
      return;
    }
    await performDisconnectAndSwitch();
  }

  async function handleRefreshEgress() {
    setEgressProbing(true);
    try {
      const ip = await api.probeEgressIp();
      setServer((prev) => (prev ? { ...prev, observedEgressIp: ip } : prev));
      await fetchIpIntel(ip);
      showNotice(`已更新真实出口 IP：${ip}`);
    } catch (err) {
      showNotice(`探测出口 IP 失败：${String(err)}`);
    } finally {
      setEgressProbing(false);
    }
  }

  async function runSingleStep(
    step: StepId,
    wireguardOverride?: WireGuardConfig
  ): Promise<boolean> {
    setActiveStep(step);
    setStepLogs((prev) => ({ ...prev, [step]: ["正在下发远端后台任务…"] }));
    try {
      const fresh = await api.startDeployStep({
        step,
        account: step === "account" ? accountConfig : undefined,
        locale: step === "localization" ? localeConfig ?? undefined : undefined,
        magpie: step === "magpie" ? magpieConfig : undefined,
        wireguard:
          step === "wireguard" ? wireguardOverride ?? wireguardConfig : undefined,
      });
      setServer(fresh);
      if (step === "magpie" && fresh.magpieReady) {
        let info = await api.getMagpieInfo().catch(() => null);
        if (info && info.mode === "ssh_tunnel" && !info.tunnelActive) {
          info = await api.startMagpieTunnel().catch(() => info);
        }
        if (info) setMagpieInfo(info);
      }
      if (step === "wireguard" && fresh.wireguardReady) {
        void api.getHotspotStatus().then(setHotspotStatus).catch(() => {});
        showNotice("WireGuard 服务端配置完成，现在可点击「启动」在本机开启热点。");
      }
      return true;
    } catch (err) {
      showNotice(`部署失败：${String(err)}`);
      return false;
    } finally {
      setActiveStep(null);
    }
  }

  function handleRequestDeployStep(step: StepId) {
    if (!server) return;
    const statuses = server.statuses || {};
    if (statuses[step]) {
      setPendingReapplyStep(step);
      return;
    }
    const skipped = getSkippedPrerequisites(step, statuses, server.architecture);
    if (skipped.length > 0) {
      setPendingSkipStep(step);
      return;
    }
    void runSingleStep(step);
  }

  async function handleDeploySequential(queue: StepId[]) {
    for (const step of queue) {
      const ok = await runSingleStep(step);
      if (!ok) break;
    }
  }

  async function handleOpenDesktop() {
    setRdpLaunching(true);
    try {
      const outcome = await api.openRemoteDesktop();
      const account = await api.getWorkAccount().catch(() => null);
      setCredModalAccount(account);
      setRdpNotice(outcome);
      if (outcome.status === "missingClient" || !outcome.passwordInjected) {
        setShowCredModal(true);
      } else {
        showNotice(`远程桌面已启动（隧道 ${outcome.localAddress}）`);
      }
    } catch (err) {
      showNotice(String(err));
    } finally {
      setRdpLaunching(false);
    }
  }

  async function handleOpenCredentials() {
    try {
      const account = await api.getWorkAccount();
      setCredModalAccount(account);
      setRdpNotice(null);
      setShowCredModal(true);
    } catch (err) {
      showNotice(String(err));
    }
  }

  async function handleOpenMagpieModal() {
    try {
      const info = await api.getMagpieInfo();
      setMagpieInfo(info);
      setMagpieConfig({ mode: info.mode, allowedIps: info.allowedIps || [] });
    } catch (err) {
      showNotice(String(err));
    }
  }

  async function handleRefreshMagpieInfo() {
    setMagpieRefreshing(true);
    try {
      const info = await api.getMagpieInfo();
      setMagpieInfo(info);
      setMagpieConfig({ mode: info.mode, allowedIps: info.allowedIps || [] });
    } catch (err) {
      showNotice(String(err));
    } finally {
      setMagpieRefreshing(false);
    }
  }

  async function handleStartMagpieTunnel() {
    setMagpieTunnelBusy(true);
    try {
      const info = await api.startMagpieTunnel();
      setMagpieInfo(info);
      showNotice(`本机 Magpie SSH 隧道已开启（127.0.0.1:${info.tunnelPort}）`);
    } catch (err) {
      showNotice(String(err));
    } finally {
      setMagpieTunnelBusy(false);
    }
  }

  async function handleStopMagpieTunnel() {
    setMagpieTunnelBusy(true);
    try {
      const info = await api.stopMagpieTunnel();
      setMagpieInfo(info);
      showNotice("已关闭本机 Magpie SSH 隧道。");
    } catch (err) {
      showNotice(String(err));
    } finally {
      setMagpieTunnelBusy(false);
    }
  }

  async function handleOpenWireGuardModal() {
    void api.getHotspotStatus().then(setHotspotStatus).catch(() => {});
    if (server?.wireguardReady) {
      const info = await api.getWireGuardInfo().catch(() => null);
      setWgInfo(info);
    } else {
      setWgInfo(null);
    }
    setShowWireGuardModal(true);
  }

  async function handleSaveWireGuardConfig(cfg: WireGuardConfig) {
    try {
      const saved = await api.saveWireGuardConfig(cfg);
      setWireguardConfig(saved);
      setShowWireGuardModal(false);
      showNotice("WireGuard 热点设置已保存。");
    } catch (err) {
      showNotice(String(err));
    }
  }

  async function handleStartHotspot() {
    setHotspotBusy(true);
    try {
      const status = await api.startWireGuardHotspot(wireguardConfig);
      setHotspotStatus(status);
      showNotice(status.platformNote || "热点已启动。");
    } catch (err) {
      showNotice(String(err));
      await api.getHotspotStatus().then(setHotspotStatus).catch(() => {});
    } finally {
      setHotspotBusy(false);
    }
  }

  async function handleStopHotspot() {
    setHotspotBusy(true);
    try {
      const status = await api.stopWireGuardHotspot();
      setHotspotStatus(status);
      showNotice(status.platformNote || "已关闭本机 WireGuard 热点。");
    } catch (err) {
      showNotice(String(err));
      await api.getHotspotStatus().then(setHotspotStatus).catch(() => {});
    } finally {
      setHotspotBusy(false);
    }
  }

  async function handleOpenTerminal() {
    try {
      await api.openSshTerminal();
    } catch (err) {
      showNotice(String(err));
    }
  }

  async function handleSaveRdpPrefs(prefs: RdpPreferences) {
    try {
      await api.saveRdpPreferences(prefs);
      setRdpPrefs(prefs);
      setShowRdpSettings(false);
      showNotice("远程桌面显示设置已保存。");
    } catch (err) {
      showNotice(String(err));
    }
  }

  if (!server) {
    return (
      <>
        <LoginView
          profiles={profiles}
          connecting={connecting}
          error={loginError}
          onConnect={(req) => void handleConnect(req)}
          onDeleteProfile={(id) => void api.deleteProfile(id).then(refreshProfiles)}
        />
        {trustChallenge && (
          <HostTrustModal
            challenge={trustChallenge}
            onAccept={() => void handleAcceptTrust()}
            onCancel={() => setTrustChallenge(null)}
          />
        )}
      </>
    );
  }

  return (
    <div className="workspace-layout">
      <WorkspaceSidebar
        server={server}
        ipIntel={ipIntel}
        ipIntelLoading={ipIntelLoading}
        egressProbing={egressProbing}
        rdpLaunching={rdpLaunching}
        clipboardHint={clipboardHint}
        onRefreshEgress={() => void handleRefreshEgress()}
        onOpenDesktop={() => void handleOpenDesktop()}
        onOpenRdpSettings={() => setShowRdpSettings(true)}
        onOpenCredentials={() => void handleOpenCredentials()}
        onOpenTerminal={() => void handleOpenTerminal()}
        onSwitchServer={() => void handleSwitchServer()}
      />

      <DeployPanel
        server={server}
        accountConfig={accountConfig}
        localeConfig={localeConfig}
        magpieConfig={magpieConfig}
        wireguardConfig={wireguardConfig}
        hotspotStatus={hotspotStatus}
        hotspotBusy={hotspotBusy}
        ipIntelLoading={ipIntelLoading}
        activeStep={activeStep}
        stepLogs={stepLogs}
        busy={activeStep !== null}
        onDeployOne={handleRequestDeployStep}
        onDeployRemaining={(q) => void handleDeploySequential(q)}
        onOpenAccountModal={() => setShowAccountModal(true)}
        onOpenMagpieConfigModal={() => setShowMagpieConfigModal(true)}
        onOpenMagpieModal={() => void handleOpenMagpieModal()}
        onOpenWireGuardModal={() => void handleOpenWireGuardModal()}
        onStartHotspot={() => void handleStartHotspot()}
        onStopHotspot={() => void handleStopHotspot()}
      />

      {toast && <div className="toast-banner">{toast}</div>}

      {showAccountModal && (
        <AccountModal
          initial={accountConfig}
          onSave={(cfg) => {
            setAccountConfig(cfg);
            setShowAccountModal(false);
          }}
          onClose={() => setShowAccountModal(false)}
        />
      )}

      {pendingSkipStep && (() => {
        const targetMeta = STEP_CATALOG.find((s) => s.id === pendingSkipStep);
        const skippedSteps = getSkippedPrerequisites(
          pendingSkipStep,
          server.statuses || {},
          server.architecture
        );
        const skippedAccount = skippedSteps.some((s) => s.id === "account");
        const needsWorkUser =
          pendingSkipStep === "desktop" || pendingSkipStep === "claude";
        return (
          <div className="modal-backdrop">
            <div className="modal-card">
              <h3>检测到跨步骤配置</h3>
              <div className="alert warn">
                <strong>强烈建议按流程节点顺序依次配置。</strong>
                当前步骤（步骤 {targetMeta?.number}：{targetMeta?.title}）之前还有以下前置节点尚未完成：
              </div>
              <ul className="skip-step-list">
                {skippedSteps.map((s) => (
                  <li key={s.id}>
                    步骤 {s.number}：{s.title}
                  </li>
                ))}
              </ul>
              {skippedAccount && needsWorkUser && (
                <div className="alert error">
                  注意：「{targetMeta?.title}」依赖步骤 1 创建的非 root 工作用户，跳过步骤 1 执行预计会失败，请优先完成步骤 1。
                </div>
              )}
              {skippedAccount && !needsWorkUser && (
                <div className="alert info">
                  提示：跳过步骤 1 时仍可完成本节点的系统/Docker 配置，但工作用户的桌面快捷方式与会话配置需待后续补做步骤 1 后自动补齐。
                </div>
              )}
              <div className="modal-actions">
                <button
                  type="button"
                  className="primary-btn"
                  onClick={() => setPendingSkipStep(null)}
                >
                  取消，返回按顺序配置
                </button>
                <button
                  type="button"
                  className="secondary-btn"
                  onClick={() => {
                    const stepToRun = pendingSkipStep;
                    setPendingSkipStep(null);
                    void runSingleStep(stepToRun);
                  }}
                >
                  仍要跨步骤执行
                </button>
              </div>
            </div>
          </div>
        );
      })()}

      {pendingReapplyStep && (() => {
        const targetMeta = STEP_CATALOG.find((s) => s.id === pendingReapplyStep);
        return (
          <div className="modal-backdrop">
            <div className="modal-card">
              <h3>确认重新应用？</h3>
              <div className="alert warn">
                步骤 {targetMeta?.number}（{targetMeta?.title}）已完成，通常无需重复执行。
              </div>
              <p className="modal-desc">
                仅当你修改了相关配置（如自定义参数、Magpie 连接方案）或需要排查修复异常时，才建议重新应用该步骤。
              </p>
              <div className="modal-actions">
                <button
                  type="button"
                  className="primary-btn"
                  onClick={() => setPendingReapplyStep(null)}
                >
                  取消
                </button>
                <button
                  type="button"
                  className="secondary-btn"
                  onClick={() => {
                    const stepToRun = pendingReapplyStep;
                    setPendingReapplyStep(null);
                    void runSingleStep(stepToRun);
                  }}
                >
                  仍要重新应用
                </button>
              </div>
            </div>
          </div>
        );
      })()}

      {showSwitchConfirm && (
        <div className="modal-backdrop">
          <div className="modal-card">
            <h3>确认切换服务器？</h3>
            <p className="modal-desc">
              当前服务器存在活跃的远程桌面或 Magpie SSH 隧道，切换服务器会立即关闭隧道并断开对应连接。
            </p>
            <div className="modal-actions">
              <button
                type="button"
                className="secondary-btn"
                onClick={() => setShowSwitchConfirm(false)}
              >
                取消
              </button>
              <button
                type="button"
                className="danger-btn"
                onClick={() => void performDisconnectAndSwitch()}
              >
                断开并切换
              </button>
            </div>
          </div>
        </div>
      )}

      {showRdpSettings && (
        <RdpSettingsModal
          initial={rdpPrefs}
          clipboardStatus={clipboardStatus}
          onSave={(prefs) => void handleSaveRdpPrefs(prefs)}
          onClose={() => setShowRdpSettings(false)}
        />
      )}

      {showCredModal && (
        <CredentialsModal
          account={credModalAccount}
          rdpNotice={rdpNotice}
          clipboardHint={clipboardHint}
          onClose={() => setShowCredModal(false)}
        />
      )}

      {showMagpieConfigModal && (
        <MagpieConfigModal
          initial={magpieConfig}
          detectedLocalIp={detectedLocalIp}
          detectingLocalIp={detectingLocalIp}
          detectError={detectLocalIpError}
          onDetectLocalIp={() => void handleDetectLocalIp()}
          onSave={(cfg) => {
            setMagpieConfig(cfg);
            setShowMagpieConfigModal(false);
            if (server.magpieReady) {
              showNotice("已更新连接方案，请点击步骤 6「重新应用」使新方案生效（保留原有数据与账号）。");
            }
          }}
          onClose={() => setShowMagpieConfigModal(false)}
        />
      )}

      {magpieInfo && (
        <MagpieModal
          info={magpieInfo}
          tunnelBusy={magpieTunnelBusy}
          refreshing={magpieRefreshing}
          onStartTunnel={() => void handleStartMagpieTunnel()}
          onStopTunnel={() => void handleStopMagpieTunnel()}
          onRefresh={() => void handleRefreshMagpieInfo()}
          onChangeMode={() => {
            setMagpieInfo(null);
            setShowMagpieConfigModal(true);
          }}
          onClose={() => setMagpieInfo(null)}
        />
      )}

      {showWireGuardModal && (
        <WireGuardModal
          initial={wireguardConfig}
          vpsReady={server.wireguardReady}
          vpsEgressIp={server.observedEgressIp || server.ingressIp}
          hotspotStatus={hotspotStatus}
          wgInfo={wgInfo}
          busy={activeStep !== null || hotspotBusy}
          onSave={(cfg) => void handleSaveWireGuardConfig(cfg)}
          onReapplyServer={(cfg) => {
            void api
              .saveWireGuardConfig(cfg)
              .then((saved) => {
                setWireguardConfig(saved);
                setShowWireGuardModal(false);
                void runSingleStep("wireguard", saved);
              })
              .catch((err) => showNotice(String(err)));
          }}
          onClose={() => setShowWireGuardModal(false)}
        />
      )}
    </div>
  );
}
