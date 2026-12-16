import type { RdpClipboardStatus, RdpResizeMode } from "../types/api";

export function rdpClipboardHint(status: RdpClipboardStatus, mode: RdpResizeMode): string | null {
  if (status === "macOs") {
    return "如需双向复制，请在 Windows App 的资源共享提示中允许使用剪贴板。";
  }
  if (status === "windowsPolicyOff") {
    return "Windows 客户端已禁用剪贴板重定向。请检查本机限制或联系管理员。";
  }
  if (mode !== "original") {
    return "此模式通过 .rdp 文件连接。如需双向复制，请在远程桌面连接提示中勾选“剪贴板”。";
  }
  if (status === "windowsDefaultOff") {
    return "远程桌面默认关闭了剪贴板。请在“远程桌面连接”的“本地资源”中勾选“剪贴板”，保存后重连。";
  }
  if (status === "unknown") {
    return "无法读取剪贴板偏好。如需双向复制，请检查远程桌面客户端的剪贴板设置。";
  }
  return null;
}
