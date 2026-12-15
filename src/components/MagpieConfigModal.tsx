import { useEffect, useRef, useState } from "react";
import { isValidIpOrCidr } from "../lib/deployState";
import type { MagpieConfig, MagpieConnectionMode } from "../types/api";

interface MagpieConfigModalProps {
  initial: MagpieConfig;
  detectedLocalIp: string;
  detectingLocalIp: boolean;
  detectError: string | null;
  onDetectLocalIp: () => void;
  onSave: (cfg: MagpieConfig) => void;
  onClose: () => void;
}

export function MagpieConfigModal({
  initial,
  detectedLocalIp,
  detectingLocalIp,
  detectError,
  onDetectLocalIp,
  onSave,
  onClose,
}: MagpieConfigModalProps) {
  const [mode, setMode] = useState<MagpieConnectionMode>(initial.mode);
  const [allowAllIps, setAllowAllIps] = useState<boolean>(
    () => initial.mode === "direct_ip" && initial.allowedIps.length === 0
  );
  const [includeLocalIp, setIncludeLocalIp] = useState<boolean>(() => {
    if (!detectedLocalIp) return true;
    return initial.allowedIps.length === 0 || initial.allowedIps.includes(detectedLocalIp);
  });
  const [customIps, setCustomIps] = useState<string[]>(() =>
    initial.allowedIps.filter((ip) => ip !== detectedLocalIp)
  );
  const [customInput, setCustomInput] = useState("");
  const [inputError, setInputError] = useState<string | null>(null);
  const autoDetectTriggered = useRef(false);

  useEffect(() => {
    if (
      mode === "direct_ip" &&
      !detectedLocalIp &&
      !detectingLocalIp &&
      !detectError &&
      !autoDetectTriggered.current
    ) {
      autoDetectTriggered.current = true;
      onDetectLocalIp();
    }
  }, [mode, detectedLocalIp, detectingLocalIp, detectError, onDetectLocalIp]);

  useEffect(() => {
    if (detectedLocalIp) {
      setCustomIps((prev) => prev.filter((ip) => ip !== detectedLocalIp));
    }
  }, [detectedLocalIp]);

  function addCustomIp() {
    setInputError(null);
    const parts = customInput
      .split(/[\s,，;；]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (parts.length === 0) {
      setInputError("请输入要放行的 IPv4 / IPv6 地址或 CIDR 网段。");
      return;
    }
    const next = [...customIps];
    for (const part of parts) {
      if (!isValidIpOrCidr(part)) {
        setInputError(`格式无效：${part}（示例：203.0.113.5 或 198.51.100.0/24）`);
        return;
      }
      if (part === detectedLocalIp) {
        setIncludeLocalIp(true);
        continue;
      }
      if (!next.includes(part)) {
        next.push(part);
      }
    }
    setCustomIps(next);
    setCustomInput("");
  }

  function removeCustomIp(ip: string) {
    setCustomIps((prev) => prev.filter((item) => item !== ip));
  }

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (mode !== "direct_ip") {
      onSave({ mode, allowedIps: [] });
      return;
    }
    if (allowAllIps) {
      onSave({ mode: "direct_ip", allowedIps: [] });
      return;
    }
    const merged: string[] = [];
    if (includeLocalIp && detectedLocalIp) {
      merged.push(detectedLocalIp);
    }
    for (const ip of customIps) {
      if (!merged.includes(ip)) {
        merged.push(ip);
      }
    }
    if (merged.length === 0) {
      setInputError("请至少勾选本机公网 IP、添加自定义 IP，或开启「对所有 IP 开放」。");
      return;
    }
    onSave({ mode: "direct_ip", allowedIps: merged });
  }

  const effectiveDirectCount =
    (includeLocalIp && detectedLocalIp ? 1 : 0) + customIps.length;

  return (
    <div className="modal-backdrop">
      <form className="modal-card modal-wide" onSubmit={handleSubmit}>
        <h3>选择 Magpie 本机连通方案</h3>
        <p className="modal-desc">
          决定你电脑上的本机 Magpie 客户端如何连接这台 VPS 上的 Docker Magpie 网关（步骤 6 会同步在容器内预装 Claude Code CLI 并实测连通）。
        </p>

        <div className="mode-list">
          <label className={`mode-card ${mode === "tailscale" ? "selected" : ""}`}>
            <div className="mode-card-head">
              <input
                type="radio"
                name="magpie-mode"
                checked={mode === "tailscale"}
                onChange={() => setMode("tailscale")}
              />
              <strong>方案 1：Tailscale 私有组网</strong>
              <span className="badge ok">推荐</span>
            </div>
            <p className="mode-card-desc">
              <strong>开关机无需重连 · 全程加密 · 公网无需开放 3425 端口。</strong>
              部署时自动在 VPS 安装 Tailscale，并通过 <code>MAGPIE_ALLOW_IPS</code> 仅放行 Tailscale 私有网段（<code>100.64.0.0/10</code>）。部署后在 VPS 执行一次 <code>sudo tailscale up</code> 登录同账号，本机 Magpie 填 VPS 的 <code>100.x.x.x:3425</code> 即可永久直连。
            </p>
          </label>

          <label className={`mode-card ${mode === "direct_ip" ? "selected" : ""}`}>
            <div className="mode-card-head">
              <input
                type="radio"
                name="magpie-mode"
                checked={mode === "direct_ip"}
                onChange={() => setMode("direct_ip")}
              />
              <strong>方案 2：公网 IP 直连（白名单放行）</strong>
            </div>
            <p className="mode-card-desc">
              <strong>开关机无需重连 · 零额外软件。</strong>
              容器通过 <code>MAGPIE_ALLOW_IPS</code> 仅放行下方指定的来源 IP（其他 IP 直接返回 403）。VPS 系统内防火墙会自动放行；仅当使用阿里云 / 腾讯云 / AWS 等带外层安全组的云厂商时，才需在控制台放行 TCP <code>3425</code>。
            </p>

            {mode === "direct_ip" && (
              <div className="whitelist-box" onClick={(e) => e.stopPropagation()}>
                <div className="whitelist-row">
                  <label className="checkbox-label" style={{ margin: 0 }}>
                    <input
                      type="checkbox"
                      checked={allowAllIps}
                      onChange={(e) => {
                        setAllowAllIps(e.target.checked);
                        if (inputError) setInputError(null);
                      }}
                    />
                    <span>
                      <strong>对所有 IP 开放</strong>
                      （本机频繁切换 VPN / 宽带 IP 的用户可开启）
                    </span>
                  </label>
                </div>

                {allowAllIps ? (
                  <div className="alert warn" style={{ margin: 0 }}>
                    安全提醒：开启后将不限制来源 IP（仅凭网关密钥鉴权）。<strong>如果这样配置，请勿向任何人透露自己的 VPS IP 地址</strong>（以及网关密钥）。
                  </div>
                ) : (
                  <>
                    <div className="whitelist-row">
                      <label className="checkbox-label" style={{ margin: 0 }}>
                        <input
                          type="checkbox"
                          checked={includeLocalIp}
                          disabled={!detectedLocalIp}
                          onChange={(e) => {
                            setIncludeLocalIp(e.target.checked);
                            if (inputError) setInputError(null);
                          }}
                        />
                        <span>
                          自动放行当前本机公网 IP：
                          <strong>
                            {detectingLocalIp
                              ? "探测中…"
                              : detectedLocalIp || "未能自动探测"}
                          </strong>
                        </span>
                      </label>
                      <button
                        type="button"
                        className="link-btn"
                        disabled={detectingLocalIp}
                        onClick={onDetectLocalIp}
                      >
                        {detectingLocalIp ? "探测中…" : "重新探测"}
                      </button>
                    </div>

                    <div className="inline-hint">
                      注意：此处检测到的可能是 VPN 的出口 IP，它会因关闭/开启 VPN 或切换 VPN 节点而失效。
                    </div>

                    {detectError && (
                      <div className="inline-hint warn-text">{detectError}</div>
                    )}

                    <div className="whitelist-add">
                      <input
                        type="text"
                        value={customInput}
                        onChange={(e) => {
                          setCustomInput(e.target.value);
                          if (inputError) setInputError(null);
                        }}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") {
                            e.preventDefault();
                            addCustomIp();
                          }
                        }}
                        placeholder="自定义添加 IP 或 CIDR 网段（如 203.0.113.5、198.51.100.0/24）"
                      />
                      <button
                        type="button"
                        className="secondary-btn small"
                        onClick={addCustomIp}
                      >
                        添加 IP
                      </button>
                    </div>

                    {inputError && (
                      <div className="inline-hint warn-text">{inputError}</div>
                    )}

                    {customIps.length > 0 && (
                      <div className="ip-chip-list">
                        {customIps.map((ip) => (
                          <span key={ip} className="ip-chip">
                            <code>{ip}</code>
                            <button
                              type="button"
                              aria-label={`移除 ${ip}`}
                              onClick={() => removeCustomIp(ip)}
                            >
                              ×
                            </button>
                          </span>
                        ))}
                      </div>
                    )}

                    <div className="inline-hint">
                      {effectiveDirectCount > 0
                        ? `当前白名单共 ${effectiveDirectCount} 项（已自动包含 VPS 本机回环与 Docker 网桥，确保 3430 网页端可用）。`
                        : "请勾选本机公网 IP、添加自定义 IP，或勾选上方「对所有 IP 开放」。"}
                    </div>
                  </>
                )}
              </div>
            )}
          </label>

          <label className={`mode-card ${mode === "ssh_tunnel" ? "selected" : ""}`}>
            <div className="mode-card-head">
              <input
                type="radio"
                name="magpie-mode"
                checked={mode === "ssh_tunnel"}
                onChange={() => setMode("ssh_tunnel")}
              />
              <strong>方案 3：本地 SSH 隧道（免开公网端口）</strong>
            </div>
            <p className="mode-card-desc">
              <strong>最省心免改防火墙 · SSH 加密 · 公网完全不可见。</strong>
              网关仅绑定 VPS 回环 <code>127.0.0.1:3425</code>。部署后在本程序点击「一键开启隧道」映射到本地 <code>127.0.0.1:13425</code>（避开本机 Magpie 默认 3425 端口）。注意：电脑重启或关闭本程序后需重新开启隧道。
            </p>
          </label>
        </div>

        <div className="modal-actions">
          <button type="button" className="secondary-btn" onClick={onClose}>
            取消
          </button>
          <button type="submit" className="primary-btn">
            保存方案
          </button>
        </div>
      </form>
    </div>
  );
}
