import { invoke } from '@tauri-apps/api/core'

export async function ping(value: string): Promise<string | null> {
  return await invoke<{ value?: string }>('plugin:vpnservice|ping', {
    payload: {
      value,
    },
  }).then((r) => (r.value ? r.value : null));
}

export interface InvokeResponse {
  errorMsg?: string;
  granted?: boolean;
}

export interface VpnApp {
  packageName: string;
  label: string;
  uid: number;
}

export interface VpnAppPolicyRequest {
  excludeOwnApplication?: boolean;
  disallowedApplications?: string[];
  allowedApplications?: string[];
}

export interface VpnAppPolicy {
  kind: 'allow' | 'deny';
  packages: string[];
  uids: number[];
  unavailablePackages: string[];
}

export interface StartVpnRequest extends VpnAppPolicyRequest {
  interfaceId?: string;
  ipv4Addr?: string;
  ipv4Addrs?: string[];
  routes?: string[];
  dns?: string;
  mtu?: number;
}

export interface VpnStatusResponse {
  running: boolean;
  attached?: boolean;
  interfaceId?: string;
  ipv4Addr?: string;
  ipv4Addrs?: string[];
  routes?: string[];
  dns?: string;
  appPolicy?: VpnAppPolicy;
  errorMsg?: string;
}

export interface VpnServiceStartEvent {
  fd: number;
  interfaceId: string;
  appPolicy: VpnAppPolicy;
}

export interface VpnServiceStopEvent {
  interfaceId: string;
}

export interface VpnServiceErrorEvent extends VpnServiceStopEvent {
  errorMsg: string;
}

export type VpnTileAction = 'start' | 'stop';

export interface VpnTileActionResponse {
  action?: VpnTileAction;
}

export async function prepare_vpn(): Promise<InvokeResponse | null> {
  return await invoke<InvokeResponse>('plugin:vpnservice|prepare_vpn', {})
}

export async function start_vpn(request: StartVpnRequest): Promise<InvokeResponse | null> {
  return await invoke<InvokeResponse>('plugin:vpnservice|start_vpn', {
    ...request,
  })
}

export async function stop_vpn(interfaceId?: string): Promise<InvokeResponse | null> {
  return await invoke<InvokeResponse>('plugin:vpnservice|stop_vpn', interfaceId ? { interfaceId } : {})
}

export async function confirm_vpn_attachment(interfaceId: string): Promise<InvokeResponse | null> {
  return await invoke<InvokeResponse>('plugin:vpnservice|confirm_vpn_attachment', { interfaceId })
}

export async function get_vpn_status(): Promise<VpnStatusResponse | null> {
  return await invoke<VpnStatusResponse>('plugin:vpnservice|get_vpn_status', {})
}

export async function list_vpn_apps(): Promise<VpnApp[]> {
  const result = await invoke<{ apps: VpnApp[] }>('plugin:vpnservice|list_vpn_apps', {})
  return result.apps
}

export async function resolve_vpn_app_policy(request: VpnAppPolicyRequest): Promise<VpnAppPolicy> {
  return await invoke<VpnAppPolicy>('plugin:vpnservice|resolve_vpn_app_policy', { ...request })
}

export async function consume_vpn_tile_action(): Promise<VpnTileActionResponse> {
  return await invoke<VpnTileActionResponse>('plugin:vpnservice|consume_vpn_tile_action', {})
}
