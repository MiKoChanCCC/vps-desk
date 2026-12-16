import { describe, expect, it } from "vitest";
import {
  buildRemainingQueue,
  canDeployStep,
  getNextRecommendedStep,
  getSkippedPrerequisites,
  isChromeSupported,
  isSplitIngressEgress,
  isValidIpOrCidr,
  magpieModeLabel,
  needsHotspotStop,
  validateHotspotWifi,
  recommendedLocaleFromIntel,
  STEP_CATALOG,
} from "../deployState";

describe("deployState", () => {
  it("allows cross-step deployment while gating localization on localeReady and chrome on x86_64", () => {
    const empty = {
      account: false,
      localization: false,
      desktop: false,
      chrome: false,
      claude: false,
      magpie: false,
    };
    expect(canDeployStep("account", empty, false)).toBe(true);
    expect(canDeployStep("localization", empty, false)).toBe(false);
    expect(canDeployStep("localization", empty, true)).toBe(true);
    expect(canDeployStep("desktop", empty, false)).toBe(true);
    expect(canDeployStep("chrome", empty, false, "x86_64")).toBe(true);
    expect(canDeployStep("chrome", empty, false, "aarch64")).toBe(false);
    expect(canDeployStep("claude", empty, false)).toBe(true);
    expect(canDeployStep("magpie", empty, false)).toBe(true);
    expect(canDeployStep("wireguard", empty, false)).toBe(true);
  });

  it("detects skipped prerequisite steps in flow order and ignores unsupported ARM64 chrome", () => {
    const statuses = {
      account: true,
      localization: false,
      desktop: false,
      chrome: false,
      claude: false,
      magpie: false,
    };
    expect(getSkippedPrerequisites("account", statuses).map((s) => s.id)).toEqual([]);
    expect(getSkippedPrerequisites("localization", statuses).map((s) => s.id)).toEqual([]);
    expect(getSkippedPrerequisites("desktop", statuses).map((s) => s.id)).toEqual(["localization"]);
    expect(getSkippedPrerequisites("magpie", statuses, "x86_64").map((s) => s.id)).toEqual([
      "localization",
      "desktop",
      "chrome",
      "claude",
    ]);
    expect(getSkippedPrerequisites("magpie", statuses, "aarch64").map((s) => s.id)).toEqual([
      "localization",
      "desktop",
      "claude",
    ]);
    expect(getNextRecommendedStep(statuses)?.id).toBe("localization");
  });

  it("uses exact step titles and extracts recommendation directly from IP intel", () => {
    expect(STEP_CATALOG[0].title).toBe("设置工作用户");
    expect(STEP_CATALOG[1].title).toBe("本土化环境配置（IP 自动匹配）");
    expect(STEP_CATALOG[4].title).toBe("安装 Claude Code CLI");
    expect(STEP_CATALOG[5].title).toBe("安装 Magpie 环境");
    expect(STEP_CATALOG[6].title).toBe("配置 WireGuard 热点");
    expect(recommendedLocaleFromIntel(null)).toBeNull();
    expect(
      recommendedLocaleFromIntel({
        ip: "1.1.1.1",
        location: "日本",
        countryCode: "JP",
        city: "东京",
        trustScore: null,
        isSubnetScore: false,
        geoSource: "ipwho.is",
        hasConflict: false,
        conflictDetail: null,
        recommendation: {
          countryCode: "JP",
          regionLabel: "日本",
          timezone: "Asia/Tokyo",
          locale: "ja_JP.UTF-8",
          languageLabel: "日语",
          autoMatched: true,
        },
      })
    ).toEqual({ timezone: "Asia/Tokyo", locale: "ja_JP.UTF-8" });
  });

  it("builds remaining sequential queue in strict flow order skipping completed and unsupported steps", () => {
    const statuses = {
      account: true,
      localization: false,
      desktop: true,
      chrome: false,
      claude: false,
      magpie: false,
      wireguard: false,
    };
    expect(buildRemainingQueue(statuses, "x86_64")).toEqual([
      "localization",
      "chrome",
      "claude",
      "magpie",
      "wireguard",
    ]);
    expect(buildRemainingQueue(statuses, "aarch64")).toEqual([
      "localization",
      "claude",
      "magpie",
      "wireguard",
    ]);
    expect(isChromeSupported("x86_64")).toBe(true);
    expect(isChromeSupported("aarch64")).toBe(false);
  });

  it("detects split ingress and egress IPs cleanly", () => {
    expect(isSplitIngressEgress("1.2.3.4", "5.6.7.8")).toBe(true);
    expect(isSplitIngressEgress("1.2.3.4", "1.2.3.4")).toBe(false);
    expect(isSplitIngressEgress("1.2.3.4", "")).toBe(false);
  });

  it("validates custom Magpie whitelist IPs/CIDRs and formats mode labels", () => {
    expect(isValidIpOrCidr("203.0.113.5")).toBe(true);
    expect(isValidIpOrCidr("198.51.100.0/24")).toBe(true);
    expect(isValidIpOrCidr("2001:db8::/32")).toBe(true);
    expect(isValidIpOrCidr("999.1.1.1")).toBe(false);
    expect(isValidIpOrCidr("203.0.113.5/33")).toBe(false);
    expect(isValidIpOrCidr("not-an-ip")).toBe(false);
    expect(magpieModeLabel("tailscale")).toBe("Tailscale 私有组网");
    expect(magpieModeLabel("direct_ip")).toBe("公网 IP 直连（白名单）");
    expect(magpieModeLabel("ssh_tunnel")).toBe("本地 SSH 隧道");
  });
});

describe("WireGuard hotspot cleanup", () => {
  it("uses the UTF-8 byte limit for Wi-Fi names and checks WPA2 characters", () => {
    expect(validateHotspotWifi("网".repeat(10) + "AB", "valid pass")).toBeNull();
    expect(validateHotspotWifi("网".repeat(11), "valid pass")).toBeTruthy();
    expect(validateHotspotWifi("WiFi", "invalid密码")).toBeTruthy();
  });

  it("keeps the stop action available for partially active sessions", () => {
    const idle = { active: false, tunnelRunning: false, cleanupPending: false };
    expect(needsHotspotStop(null)).toBe(false);
    expect(needsHotspotStop(idle)).toBe(false);
    expect(needsHotspotStop({ ...idle, active: true })).toBe(true);
    expect(needsHotspotStop({ ...idle, tunnelRunning: true })).toBe(true);
    expect(needsHotspotStop({ ...idle, cleanupPending: true })).toBe(true);
  });
});
