export type StepId =
  | "account"
  | "localization"
  | "desktop"
  | "chrome"
  | "claude"
  | "magpie"
  | "wireguard";

export interface SavedProfileView {
  id: string;
  host: string;
  port: number;
  username: string;
  note: string;
  hasSavedPassword: boolean;
}

export interface ConnectRequest {
  host: string;
  port: number;
  username: string;
  password: string;
  useSavedPassword: boolean;
  rememberPassword: boolean;
  note: string;
}

export interface HostKeyChallenge {
  host: string;
  port: number;
  fingerprint: string;
  previousFingerprint: string | null;
}

export interface RemoteJob {
  jobId: string;
  operation: string;
}

export interface ServerInfo {
  ingressIp: string;
  observedEgressIp: string;
  assignedIps: string[];
  osId: string;
  osName: string;
  osVersion: string;
  architecture: string;
  cpuCount: number;
  cpuPercent: number | null;
  memoryUsedBytes: number;
  memoryTotalBytes: number;
  diskUsedBytes: number;
  diskTotalBytes: number;
  hostname: string;
  workUsername: string;
  workHasSudo: boolean;
  timezone: string;
  systemLocale: string;
  chromeVersion: string;
  claudeVersion: string;
  desktopReady: boolean;
  magpieReady: boolean;
  magpieMode?: MagpieConnectionMode | "";
  wireguardReady: boolean;
  wireguardPort?: number;
  rebootRequired: boolean;
  statuses: Record<string, boolean>;
  activeJobs: RemoteJob[];
}

export type ConnectOutcome =
  | { status: "connected"; profileId: string; server: ServerInfo }
  | { status: "needsTrust"; challenge: HostKeyChallenge };

export interface LocaleRecommendation {
  countryCode: string;
  regionLabel: string;
  timezone: string;
  locale: string;
  languageLabel: string;
  autoMatched: boolean;
}

export interface IpIntelligence {
  ip: string;
  location: string;
  countryCode: string;
  city: string;
  trustScore: number | null;
  isSubnetScore: boolean;
  geoSource: string;
  hasConflict: boolean;
  conflictDetail: string | null;
  recommendation: LocaleRecommendation | null;
}

export interface AccountConfig {
  username: string;
  hostname: string;
  password: string;
  grantSudo: boolean;
}

export interface LocaleConfig {
  timezone: string;
  locale: string;
}

export type MagpieConnectionMode = "tailscale" | "direct_ip" | "ssh_tunnel";

export interface MagpieConfig {
  mode: MagpieConnectionMode;
  allowedIps: string[];
}

export interface WireGuardConfig {
  listenPort: number;
  ssid: string;
  passphrase: string;
}

export interface WireGuardInfo {
  running: boolean;
  listenPort: number;
  endpointHost: string;
  endpoint: string;
  outboundInterface: string;
  serverPublicKey: string;
  clientAddress: string;
  clientConfig: string;
}

export interface HotspotStatus {
  active: boolean;
  systemSharing: boolean;
  wireguardInstalled: boolean;
  tunnelRunning: boolean;
  hotspotRunning: boolean;
  cleanupPending: boolean;
  ssid: string;
  passphrase: string;
  vpsEndpoint: string;
  vpsEgressIp: string;
  platformNote: string;
}

export interface DeployStepRequest {
  step: StepId;
  account?: AccountConfig;
  locale?: LocaleConfig;
  magpie?: MagpieConfig;
  wireguard?: WireGuardConfig;
}

export interface DeployLogEvent {
  step: string;
  line: string;
}

export interface WorkAccountInfo {
  username: string;
  password: string;
  hostname: string;
}

export interface MagpieInfo {
  running: boolean;
  mode: MagpieConnectionMode;
  allowedIps: string[];
  claudeCodeInstalled: boolean;
  tailscaleInstalled: boolean;
  tailscaleIp: string;
  webUrl: string;
  webPort: number;
  gatewayUrl: string;
  gatewayPort: number;
  gatewayKey: string;
  tunnelActive: boolean;
  tunnelPort: number;
  sshTunnelCommand: string;
}

export type RdpClipboardStatus =
  | "windows"
  | "windowsDefaultOff"
  | "windowsPolicyOff"
  | "macOs"
  | "unknown";

export type RdpResizeMode = "original" | "scale" | "dynamic";

export interface RdpPreferences {
  width: number;
  height: number;
  resizeMode: RdpResizeMode;
  fullscreen: boolean;
}

export type RdpLaunchOutcome =
  | { status: "launched"; localAddress: string; username: string; passwordInjected: boolean }
  | { status: "missingClient"; installUrl: string; localAddress: string; username: string };
