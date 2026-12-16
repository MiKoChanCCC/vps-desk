import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  ConnectOutcome,
  ConnectRequest,
  DeployLogEvent,
  DeployStepRequest,
  HotspotStatus,
  IpIntelligence,
  MagpieInfo,
  RdpClipboardStatus,
  RdpLaunchOutcome,
  RdpPreferences,
  SavedProfileView,
  ServerInfo,
  WireGuardConfig,
  WireGuardInfo,
  WorkAccountInfo,
} from "../types/api";

export const api = {
  listProfiles: () => invoke<SavedProfileView[]>("list_profiles"),
  deleteProfile: (id: string) => invoke<void>("delete_profile", { id }),
  confirmHostKey: (host: string, port: number, fingerprint: string) =>
    invoke<void>("confirm_host_key", { host, port, fingerprint }),
  hasActiveRdpTunnel: () => invoke<boolean>("has_active_rdp_tunnel"),
  connectServer: (req: ConnectRequest) =>
    invoke<ConnectOutcome>("connect_server", { req }),
  disconnectServer: () => invoke<void>("disconnect_server"),
  inspectServer: () => invoke<ServerInfo>("inspect_server"),
  probeEgressIp: () => invoke<string>("probe_egress_ip"),
  lookupIpIntel: (ip: string) => invoke<IpIntelligence>("lookup_ip_intel", { ip }),
  detectLocalPublicIp: () => invoke<string>("detect_local_public_ip"),
  startDeployStep: (req: DeployStepRequest) =>
    invoke<ServerInfo>("start_deploy_step", { req }),
  resumeJob: (jobId: string, step: string) =>
    invoke<ServerInfo>("resume_job", { jobId, step }),
  getWorkAccount: () => invoke<WorkAccountInfo>("get_work_account"),
  getMagpieInfo: () => invoke<MagpieInfo>("get_magpie_info"),
  startMagpieTunnel: () => invoke<MagpieInfo>("start_magpie_tunnel"),
  stopMagpieTunnel: () => invoke<MagpieInfo>("stop_magpie_tunnel"),
  getRdpClipboardStatus: () => invoke<RdpClipboardStatus>("get_rdp_clipboard_status"),
  getRdpPreferences: () => invoke<RdpPreferences>("get_rdp_preferences"),
  saveRdpPreferences: (prefs: RdpPreferences) =>
    invoke<void>("save_rdp_preferences", { prefs }),
  getWireGuardConfig: () => invoke<WireGuardConfig>("get_wireguard_config"),
  saveWireGuardConfig: (cfg: WireGuardConfig) =>
    invoke<WireGuardConfig>("save_wireguard_config", { cfg }),
  getWireGuardInfo: () => invoke<WireGuardInfo>("get_wireguard_info"),
  getHotspotStatus: () => invoke<HotspotStatus>("get_hotspot_status"),
  startWireGuardHotspot: (cfg?: WireGuardConfig) =>
    invoke<HotspotStatus>("start_wireguard_hotspot", { cfg }),
  stopWireGuardHotspot: () => invoke<HotspotStatus>("stop_wireguard_hotspot"),
  openRemoteDesktop: () => invoke<RdpLaunchOutcome>("open_remote_desktop"),
  openSshTerminal: () => invoke<void>("open_ssh_terminal"),
  openExternalUrl: (url: string) => invoke<void>("open_external_url", { url }),
  onDeployLog: (cb: (event: DeployLogEvent) => void): Promise<UnlistenFn> =>
    listen<DeployLogEvent>("deploy-log", (e) => cb(e.payload)),
};
