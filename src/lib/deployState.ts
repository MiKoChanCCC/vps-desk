import type { HotspotStatus, IpIntelligence, LocaleConfig, StepId } from "../types/api";

export const STEP_ORDER: StepId[] = [
  "account",
  "localization",
  "desktop",
  "chrome",
  "claude",
  "magpie",
  "wireguard",
];

export interface StepMeta {
  id: StepId;
  number: number;
  title: string;
  description: string;
}

export const STEP_CATALOG: StepMeta[] = [
  {
    id: "account",
    number: 1,
    title: "设置工作用户",
    description: "自动更新系统软件包，创建普通工作用户并设置机器名。",
  },
  {
    id: "localization",
    number: 2,
    title: "本土化环境配置（IP 自动匹配）",
    description: "按真实出口 IP 自动匹配并配置对应的时区与系统语言。",
  },
  {
    id: "desktop",
    number: 3,
    title: "安装虚拟桌面",
    description: "仅监听 127.0.0.1:3389，通过 SSH 隧道安全接入，支持断线保活。",
  },
  {
    id: "chrome",
    number: 4,
    title: "安装 Google Chrome",
    description: "通过 Google 官方源安装浏览器，保留沙箱，不启用 --no-sandbox。",
  },
  {
    id: "claude",
    number: 5,
    title: "安装 Claude Code CLI",
    description: "为工作用户安装官方 Claude Code CLI（~/.local/bin/claude）及 Git。",
  },
  {
    id: "magpie",
    number: 6,
    title: "安装 Magpie 环境",
    description: "Docker 部署 Magpie 并预装容器内 Claude Code CLI，支持 Tailscale / 公网白名单 / SSH 隧道三种本机连通方案。",
  },
  {
    id: "wireguard",
    number: 7,
    title: "配置 WireGuard 热点",
    description: "在 VPS 部署 WireGuard 服务端，配置完成后可一键在本机开启由 VPS 出口转发的 Wi-Fi 热点。",
  },
];

export function magpieModeLabel(mode: string | undefined): string {
  switch (mode) {
    case "tailscale":
      return "Tailscale 私有组网";
    case "direct_ip":
      return "公网 IP 直连（白名单）";
    case "ssh_tunnel":
      return "本地 SSH 隧道";
    default:
      return "Tailscale 私有组网";
  }
}

export function isValidIpOrCidr(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return false;
  const parts = trimmed.split("/");
  if (parts.length > 2) return false;
  const ip = parts[0];
  const prefixStr = parts[1];

  const ipv4Re = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
  const v4Match = ipv4Re.exec(ip);
  if (v4Match) {
    const octets = v4Match.slice(1).map(Number);
    if (octets.some((n) => n < 0 || n > 255)) return false;
    if (prefixStr !== undefined) {
      if (!/^\d{1,2}$/.test(prefixStr)) return false;
      const p = Number(prefixStr);
      return p >= 0 && p <= 32;
    }
    return true;
  }

  // Basic IPv6 syntax check (backend performs strict std::net::IpAddr parsing)
  if (ip.includes(":") && /^[0-9a-fA-F:]+$/.test(ip)) {
    if (prefixStr !== undefined) {
      if (!/^\d{1,3}$/.test(prefixStr)) return false;
      const p = Number(prefixStr);
      return p >= 0 && p <= 128;
    }
    return true;
  }

  return false;
}

export interface LocalePreset {
  key: string;
  label: string;
  timezone: string;
  locale: string;
  language: string;
}

export const LOCALE_PRESETS: LocalePreset[] = [
  { key: "us_la", label: "美国 · 洛杉矶", timezone: "America/Los_Angeles", locale: "en_US.UTF-8", language: "英语（美国）" },
  { key: "us_ny", label: "美国 · 纽约", timezone: "America/New_York", locale: "en_US.UTF-8", language: "英语（美国）" },
  { key: "jp", label: "日本 · 东京", timezone: "Asia/Tokyo", locale: "ja_JP.UTF-8", language: "日语" },
  { key: "sg", label: "新加坡", timezone: "Asia/Singapore", locale: "en_SG.UTF-8", language: "英语（新加坡）" },
  { key: "gb", label: "英国 · 伦敦", timezone: "Europe/London", locale: "en_GB.UTF-8", language: "英语（英国）" },
  { key: "de", label: "德国 · 法兰克福", timezone: "Europe/Berlin", locale: "de_DE.UTF-8", language: "德语" },
  { key: "kr", label: "韩国 · 首尔", timezone: "Asia/Seoul", locale: "ko_KR.UTF-8", language: "韩语" },
];

export function isChromeSupported(architecture: string): boolean {
  return !architecture || architecture === "x86_64";
}

export function recommendedLocaleFromIntel(
  intel: IpIntelligence | null
): LocaleConfig | null {
  if (!intel?.recommendation) {
    return null;
  }
  return {
    timezone: intel.recommendation.timezone,
    locale: intel.recommendation.locale,
  };
}

export function canDeployStep(
  step: StepId,
  _statuses: Record<string, boolean>,
  localeReady: boolean,
  architecture = "x86_64"
): boolean {
  if (step === "localization") {
    return localeReady;
  }
  if (step === "chrome" && !isChromeSupported(architecture)) {
    return false;
  }
  return true;
}

export function getSkippedPrerequisites(
  step: StepId,
  statuses: Record<string, boolean>,
  architecture = "x86_64"
): StepMeta[] {
  const idx = STEP_CATALOG.findIndex((s) => s.id === step);
  if (idx <= 0) return [];
  return STEP_CATALOG.slice(0, idx).filter(
    (prev) =>
      !statuses[prev.id] &&
      !(prev.id === "chrome" && !isChromeSupported(architecture))
  );
}

export function getNextRecommendedStep(
  statuses: Record<string, boolean>,
  architecture = "x86_64"
): StepMeta | null {
  return (
    STEP_CATALOG.find(
      (s) =>
        !statuses[s.id] &&
        !(s.id === "chrome" && !isChromeSupported(architecture))
    ) ?? null
  );
}

export function buildRemainingQueue(
  statuses: Record<string, boolean>,
  architecture = "x86_64"
): StepId[] {
  return STEP_ORDER.filter(
    (id) =>
      !statuses[id] &&
      !(id === "chrome" && !isChromeSupported(architecture))
  );
}

export function isSplitIngressEgress(ingressIp: string, egressIp: string): boolean {
  const a = ingressIp.trim();
  const b = egressIp.trim();
  return Boolean(a && b && a !== b);
}

export function formatGiB(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0.0";
  return (bytes / 1024 ** 3).toFixed(1);
}

export function needsHotspotStop(
  status: Pick<HotspotStatus, "active" | "tunnelRunning" | "cleanupPending"> | null,
): boolean {
  return Boolean(status && (status.active || status.tunnelRunning || status.cleanupPending));
}

export function validateHotspotWifi(ssid: string, passphrase: string): string | null {
  const name = ssid.trim();
  if (!name || new TextEncoder().encode(name).length > 32 || /\p{Cc}/u.test(name)) {
    return "热点 Wi-Fi 名称（SSID）须为 1–32 个有效 UTF-8 字节。";
  }
  if (!/^[ -~]{8,63}$/.test(passphrase)) {
    return "热点 Wi-Fi 密码须为 8–63 位可见 ASCII 字符（WPA2 要求）。";
  }
  return null;
}
