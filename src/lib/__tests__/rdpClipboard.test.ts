import { describe, expect, it } from "vitest";
import { rdpClipboardHint } from "../rdpClipboard";

describe("RDP clipboard guidance", () => {
  it("only flags disabled defaults for direct connections", () => {
    expect(rdpClipboardHint("windows", "original")).toBeNull();
    expect(rdpClipboardHint("windowsDefaultOff", "original")).toContain("本地资源");
    expect(rdpClipboardHint("unknown", "original")).toContain("无法读取");
  });

  it("shows the file prompt for both Windows resize modes", () => {
    for (const mode of ["scale", "dynamic"] as const) {
      expect(rdpClipboardHint("windows", mode)).toContain(".rdp");
      expect(rdpClipboardHint("windowsDefaultOff", mode)).toContain(".rdp");
    }
  });

  it("covers every Mac mode and gives client restrictions priority on Windows", () => {
    for (const mode of ["original", "scale", "dynamic"] as const) {
      expect(rdpClipboardHint("macOs", mode)).toContain("Windows App");
      expect(rdpClipboardHint("windowsPolicyOff", mode)).toContain("已禁用");
    }
  });
});
