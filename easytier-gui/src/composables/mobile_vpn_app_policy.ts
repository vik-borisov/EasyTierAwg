import type { VpnAppPolicy, VpnAppPolicyRequest } from 'tauri-plugin-vpnservice-api'
import type { AndroidVpnAppSettings } from './android_management'

export function vpnAppPolicyRequest(settings: AndroidVpnAppSettings): VpnAppPolicyRequest {
  if (settings.mode === 'include')
    return { allowedApplications: settings.packages }
  if (settings.mode === 'exclude')
    return { excludeOwnApplication: true, disallowedApplications: settings.packages }
  return { excludeOwnApplication: true }
}

export function sameVpnAppPolicy(current: VpnAppPolicy | undefined, requested: VpnAppPolicy) {
  if (!current || current.kind !== requested.kind)
    return false
  // Android applies UIDs. Its builder and the package-change receiver also
  // retain names, including selected packages that are currently missing.
  return sameSet(current.uids, requested.uids)
    && sameSet(current.packages, requested.packages)
    && sameSet(current.unavailablePackages, requested.unavailablePackages)
}

function sameSet<T>(first: T[], second: T[]) {
  const left = new Set(first)
  const right = new Set(second)
  return left.size === right.size && [...left].every(item => right.has(item))
}

const errorLabels = new Map([
  ['vpn_no_allowed_apps', 'empty_include'],
  ['vpn_permission_denied', 'permission_denied'],
  ['vpn_permission_revoked', 'permission_denied'],
  ['vpn_tun_not_attached', 'tun_not_attached'],
  ['vpn_own_app_exclusion_failed', 'own_exclusion_failed'],
  ['vpn_app_policy_changed', 'policy_changed'],
  ['vpn_start_timeout', 'start_timeout'],
  ['vpn_stop_timeout', 'stop_timeout'],
])

export function vpnAppErrorMessage(error: unknown, translate: (key: string) => string) {
  const message = error instanceof Error ? error.message : String(error)
  const label = errorLabels.get(message)
  return label ? translate(`android_vpn_apps.${label}`) : message
}
