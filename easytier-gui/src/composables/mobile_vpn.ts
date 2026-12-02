import type { MobileTunConfig } from './backend'
import { addPluginListener } from '@tauri-apps/api/core'
import { Utils } from 'easytier-frontend-lib'
import {
  confirm_vpn_attachment,
  consume_vpn_tile_action,
  get_vpn_status,
  prepare_vpn,
  resolve_vpn_app_policy,
  start_vpn,
  stop_vpn,
  type VpnAppPolicy,
  type VpnAppPolicyRequest,
  type VpnServiceStartEvent,
  type VpnServiceStopEvent,
  type VpnTileAction,
} from 'tauri-plugin-vpnservice-api'
import { v4 as uuidv4 } from 'uuid'
import { getAndroidVpnAppSettings, saveAndroidVpnAppSettings, type AndroidVpnAppSettings } from './android_management'
import { collectNetworkInfo, getConfig, getMobileTunConfig, listNetworkInstanceIds, setTunFd } from './backend'
import { sameVpnAppPolicy, vpnAppPolicyRequest } from './mobile_vpn_app_policy'

interface vpnStatus {
  running: boolean
  interfaceId?: string
  appPolicy?: VpnAppPolicy
  ipv4Addrs: string[]
  routes: string[]
  dns: string | null | undefined
}

interface VpnStartAttempt {
  interfaceId: string
  instanceIds: string[]
  routeAllIpv4: boolean
  attachment?: Promise<MobileTunConfig>
  error?: Error
}

let vpnReconcileTimer: ReturnType<typeof setTimeout> | null = null
const VPN_RECONCILE_INTERVAL_MS = 2000
const VPN_RECONCILE_MAX_ATTEMPTS = 60

let vpnNativeStatusRevision = 0
let vpnReconcileGeneration = 0
let vpnReconcileAttempts = 0
let vpnReconcileQueue: Promise<void> = Promise.resolve()
let vpnPermissionRequest: Promise<boolean> | null = null
let vpnListenersReady: Promise<void> | undefined
let vpnTileActionHandler: ((action: VpnTileAction) => Promise<void>) | undefined
let vpnTileActionQueue: Promise<void> = Promise.resolve()
let vpnAttachedInstanceIds: string[] = []
let vpnAttachedIpv4DefaultInstanceId: string | null = null
let vpnStarting: VpnStartAttempt | undefined
let vpnStopping: { interfaceId?: string, done: boolean } | undefined
let vpnNativeCleanup: Promise<void> = Promise.resolve()
let vpnErrorHandler: ((error: string) => void) | undefined
let vpnMemberErrors = ''
let lastVpnError = ''

export function setMobileVpnErrorHandler(handler?: (error: string) => void) {
  vpnErrorHandler = handler
}

function reportVpnError(error: unknown) {
  const message = error instanceof Error ? error.message : String(error)
  if (message !== lastVpnError)
    vpnErrorHandler?.(message)
  lastVpnError = message
}

function checkMobileTunConfig(config: MobileTunConfig, routeAllIpv4: boolean) {
  const errors = config.rejected.map(({ instance_id, error }) => `${instance_id}: ${error}`).sort().join('\n')
  if (routeAllIpv4 && !config.routes.includes('0.0.0.0/0') && (config.addresses.length || errors))
    throw new Error(errors || 'Full IPv4 routing requires a default VPN route')
  if (!routeAllIpv4 && config.routes.includes('0.0.0.0/0'))
    throw new Error('Overlay-only routing requires a VPN without an IPv4 default route')
  if (errors && errors !== vpnMemberErrors)
    vpnErrorHandler?.(errors)
  vpnMemberErrors = errors
}

const curVpnStatus: vpnStatus = {
  running: false,
  ipv4Addrs: [],
  routes: [],
  dns: undefined,
}

export function setMobileVpnTileActionHandler(
  handler?: (action: VpnTileAction) => Promise<void>,
) {
  vpnTileActionHandler = handler
}

export async function consumePendingMobileVpnTileAction() {
  const handler = vpnTileActionHandler
  if (!handler) {
    return false
  }

  const action = (await consume_vpn_tile_action())?.action
  if (action !== 'start' && action !== 'stop') {
    return false
  }

  const run = vpnTileActionQueue
    .catch(error => console.error('previous VPN tile action failed', error))
    .then(() => handler(action))
  vpnTileActionQueue = run.catch(error => console.error('VPN tile action failed', error))
  await run
  return true
}

async function requestVpnPermissionOnce() {
  console.log('prepare vpn')
  const prepare_ret = await prepare_vpn()
  console.log('prepare vpn', JSON.stringify((prepare_ret)))
  if (prepare_ret?.errorMsg?.length) {
    throw new Error(prepare_ret.errorMsg)
  }

  const granted = prepare_ret?.granted ?? true
  if (!granted) {
    console.info('vpn permission request was denied or dismissed')
  }

  return granted
}

async function requestVpnPermission() {
  if (vpnPermissionRequest) {
    console.log('reuse pending vpn permission request')
    return await vpnPermissionRequest
  }

  const request = requestVpnPermissionOnce()
  vpnPermissionRequest = request
  try {
    return await request
  }
  finally {
    if (vpnPermissionRequest === request) {
      vpnPermissionRequest = null
    }
  }
}

function clearVpnReconcileTimer() {
  if (vpnReconcileTimer) {
    clearTimeout(vpnReconcileTimer)
    vpnReconcileTimer = null
  }
}

function beginVpnReconcile() {
  clearVpnReconcileTimer()
  vpnReconcileAttempts = 0
  vpnReconcileGeneration += 1
  return vpnReconcileGeneration
}

function isCurrentVpnReconcile(generation: number) {
  return vpnReconcileGeneration === generation
}

function scheduleVpnReconcile(generation: number, reason: string) {
  if (!isCurrentVpnReconcile(generation))
    return

  if (vpnReconcileAttempts >= VPN_RECONCILE_MAX_ATTEMPTS) {
    console.error(
      'vpn service reconcile stopped after maximum attempts',
      VPN_RECONCILE_MAX_ATTEMPTS,
      reason,
    )
    return
  }

  clearVpnReconcileTimer()
  vpnReconcileAttempts += 1
  console.log(
    'vpn service is not ready, retrying',
    JSON.stringify({
      attempt: vpnReconcileAttempts,
      maxAttempts: VPN_RECONCILE_MAX_ATTEMPTS,
      delayMs: VPN_RECONCILE_INTERVAL_MS,
      reason,
    }),
  )
  vpnReconcileTimer = setTimeout(() => {
    vpnReconcileTimer = null
    void enqueueVpnReconcile(generation)
  }, VPN_RECONCILE_INTERVAL_MS)
}

function resetVpnConfigStatus() {
  vpnAttachedInstanceIds = []
  vpnAttachedIpv4DefaultInstanceId = null
  curVpnStatus.interfaceId = undefined
  curVpnStatus.appPolicy = undefined
  curVpnStatus.ipv4Addrs = []
  curVpnStatus.routes = []
  curVpnStatus.dns = undefined
}

function syncVpnStatusFromNative(status: Awaited<ReturnType<typeof get_vpn_status>>) {
  if (status?.interfaceId !== curVpnStatus.interfaceId)
    resetVpnConfigStatus()
  curVpnStatus.running = status?.running ?? false
  if (!curVpnStatus.running) {
    resetVpnConfigStatus()
    curVpnStatus.interfaceId = status?.interfaceId
    return
  }

  curVpnStatus.interfaceId = status?.interfaceId
  curVpnStatus.appPolicy = status?.appPolicy
  curVpnStatus.ipv4Addrs = [...(status?.ipv4Addrs ?? [])]
  curVpnStatus.routes = [...(status?.routes ?? [])]
  curVpnStatus.dns = status?.dns ?? undefined
}

async function waitForVpnTransition(complete: () => boolean, timeoutMessage: string) {
  const deadline = Date.now() + 5000
  while (!complete()) {
    if (Date.now() >= deadline)
      throw new Error(timeoutMessage)
    await new Promise(resolve => setTimeout(resolve, 50))
  }
}

async function refreshVpnStatus() {
  const revision = vpnNativeStatusRevision
  const status = await get_vpn_status()
  if (revision === vpnNativeStatusRevision)
    syncVpnStatusFromNative(status)
  return status
}

async function doStopVpn(interfaceId = curVpnStatus.interfaceId) {
  if (!curVpnStatus.running && !interfaceId)
    return

  const stopping = { interfaceId, done: false }
  vpnStopping = stopping
  try {
    await vpnNativeCleanup
    // Finish detaching this generation from the active profiles before
    // requesting a normal service stop. A failed detach can then be retried.
    await setTunFd(0, undefined, interfaceId)
    vpnAttachedInstanceIds = []
    vpnAttachedIpv4DefaultInstanceId = null
    if (!stopping.done) {
      const response = await stop_vpn(interfaceId)
      if (response?.errorMsg)
        throw new Error(response.errorMsg)
      // A completed stop can precede the command if the service was revoked
      // or failed on the Android side while the command was being prepared.
      if (!stopping.done && !curVpnStatus.running) {
        const status = await refreshVpnStatus()
        stopping.done ||= !status?.running && !status?.interfaceId
      }
      try {
        await waitForVpnTransition(() => stopping.done, 'vpn_stop_timeout')
      }
      catch (error) {
        const status = await refreshVpnStatus()
        if (status?.running || status?.interfaceId)
          throw error
      }
    }
  }
  finally {
    vpnStopping = undefined
  }
}

async function doStartVpn(
  config: MobileTunConfig,
  appPolicyRequest: VpnAppPolicyRequest,
  appPolicy: VpnAppPolicy,
  routeAllIpv4: boolean,
) {
  await vpnNativeCleanup
  if (curVpnStatus.running || curVpnStatus.interfaceId)
    throw new Error('vpn_previous_interface_active')

  const { addresses: ipv4Addrs, routes } = config
  const dns = config.dns ?? undefined
  const attempt: VpnStartAttempt = { interfaceId: uuidv4(), instanceIds: config.instance_ids, routeAllIpv4 }
  vpnStarting = attempt
  const request = {
    ipv4Addrs,
    routes,
    dns,
    ...appPolicyRequest,
    interfaceId: attempt.interfaceId,
    mtu: 1300,
  }
  let dispatched = false
  try {
    let response = await start_vpn(request)
    if (response?.errorMsg === 'need_prepare') {
      if (!await requestVpnPermission())
        throw new Error('vpn_permission_denied')
      response = await start_vpn(request)
    }
    if (response?.errorMsg)
      throw new Error(response.errorMsg)
    dispatched = true
    await waitForVpnTransition(() => !!(attempt.attachment || attempt.error), 'vpn_start_timeout')
    if (attempt.error)
      throw attempt.error
    const actual = await attempt.attachment!
    checkMobileTunConfig(actual, routeAllIpv4)
    if (!curVpnStatus.running || curVpnStatus.interfaceId !== attempt.interfaceId || !actual.instance_ids.length)
      throw new Error('vpn_tun_not_attached')
    const confirmation = await confirm_vpn_attachment(attempt.interfaceId)
    if (confirmation?.errorMsg)
      throw new Error(confirmation.errorMsg)
    if (!curVpnStatus.running || curVpnStatus.interfaceId !== attempt.interfaceId)
      throw new Error('vpn_tun_not_attached')

    curVpnStatus.ipv4Addrs = [...ipv4Addrs]
    curVpnStatus.routes = routes
    curVpnStatus.dns = dns
    curVpnStatus.appPolicy ??= appPolicy
    vpnAttachedInstanceIds = [...actual.instance_ids].sort()
    vpnAttachedIpv4DefaultInstanceId = actual.ipv4_default_instance_id ?? null
    if (JSON.stringify(actual.addresses) !== JSON.stringify(ipv4Addrs)
      || JSON.stringify(actual.routes) !== JSON.stringify(routes)
      || vpnAttachedIpv4DefaultInstanceId !== (config.ipv4_default_instance_id ?? null)
      || (actual.dns ?? undefined) !== dns) {
      scheduleVpnReconcile(vpnReconcileGeneration, 'attachment_configuration_changed')
    }
  }
  catch (error) {
    if (attempt.attachment || dispatched) {
      await doStopVpn(attempt.interfaceId).catch(stopError => console.error('stop failed VPN start', stopError))
    }
    throw error
  }
  finally {
    vpnStarting = undefined
  }
}

async function onVpnServiceStart(payload: VpnServiceStartEvent) {
  const attempt = vpnStarting
  if (!attempt || attempt.interfaceId !== payload.interfaceId || attempt.error || attempt.attachment || vpnStopping)
    return
  vpnNativeStatusRevision += 1
  curVpnStatus.running = true
  curVpnStatus.interfaceId = payload.interfaceId
  curVpnStatus.appPolicy = payload.appPolicy
  if (payload.fd > 0) {
    attempt.attachment = setTunFd(payload.fd, attempt.instanceIds, payload.interfaceId, attempt.routeAllIpv4)
    await attempt.attachment.catch(() => {})
  }
  else {
    attempt.error = new Error('vpn_tun_not_attached')
  }
}

async function onVpnServiceStop(payload: VpnServiceStopEvent) {
  const expected = vpnStopping && payload.interfaceId === vpnStopping.interfaceId
  const relevant = expected || payload.interfaceId === curVpnStatus.interfaceId || payload.interfaceId === vpnStarting?.interfaceId
  if (!payload.interfaceId || !relevant)
    return
  if (vpnStarting?.interfaceId === payload.interfaceId)
    vpnStarting.error ??= new Error('vpn_tun_not_attached')
  const hadTun = curVpnStatus.running
  vpnNativeStatusRevision += 1
  curVpnStatus.running = false
  resetVpnConfigStatus()
  if (expected && vpnStopping) {
    vpnStopping.done = true
  }
  else if (hadTun) {
    const attachment = vpnStarting?.attachment
    vpnNativeCleanup = (async () => {
      await attachment?.catch(() => {})
      await setTunFd(0, undefined, payload.interfaceId)
    })().catch(reportVpnError)
    await vpnNativeCleanup
  }
}

function onVpnServiceError(payload: { interfaceId: string, errorMsg: string }) {
  if (vpnStarting?.interfaceId === payload.interfaceId)
    vpnStarting.error = new Error(payload.errorMsg)
  else if (curVpnStatus.interfaceId === payload.interfaceId)
    reportVpnError(payload.errorMsg)
}

async function registerVpnServiceListener() {
  const listeners = await Promise.allSettled([
    addPluginListener('vpnservice', 'vpn_service_start', onVpnServiceStart),
    addPluginListener('vpnservice', 'vpn_service_stop', onVpnServiceStop),
    addPluginListener('vpnservice', 'vpn_service_error', onVpnServiceError),
    addPluginListener('vpnservice', 'vpn_app_packages_changed', (payload: VpnServiceStopEvent) => {
      if (payload.interfaceId === curVpnStatus.interfaceId)
        void syncMobileVpnService()
    }),
    addPluginListener('vpnservice', 'vpn_tile_action', () => {
      void consumePendingMobileVpnTileAction().catch((error) => {
        console.error('consume VPN tile action failed', error)
      })
    }),
  ])
  const failed = listeners.find(result => result.status === 'rejected')
  if (failed?.status === 'rejected') {
    await Promise.allSettled(listeners.flatMap(result => result.status === 'fulfilled' ? [result.value.unregister()] : []))
    throw failed.reason
  }
}

async function reconcileNetworkInstance(generation: number) {
  if (!isCurrentVpnReconcile(generation))
    return

  clearVpnReconcileTimer()

  let instances: Awaited<ReturnType<typeof findRunningTunInstances>>
  try {
    instances = await findRunningTunInstances()
  }
  catch (error) {
    console.warn('vpn service instance query failed', error)
    scheduleVpnReconcile(generation, 'instance_list_unavailable')
    return
  }

  if (!isCurrentVpnReconcile(generation))
    return

  if (!instances.length) {
    if (curVpnStatus.running || curVpnStatus.interfaceId)
      await doStopVpn()
    return false
  }

  const settings = getAndroidVpnAppSettings()
  const routeAllIpv4 = settings.mode !== 'standard'
  const policyRequest = vpnAppPolicyRequest(settings)
  let policy: VpnAppPolicy
  try {
    policy = await resolve_vpn_app_policy(policyRequest)
  }
  catch (error) {
    // Check the committed allow-list even while a profile awaits DHCP or
    // network info. A draft is validated separately before saving.
    const message = error instanceof Error ? error.message : String(error)
    if (message === 'vpn_no_allowed_apps' && isCurrentVpnReconcile(generation) && (curVpnStatus.running || curVpnStatus.interfaceId))
      await doStopVpn()
    throw error
  }
  if (!isCurrentVpnReconcile(generation))
    return

  let retryReason: string | undefined
  let networkInfoUnavailable = false

  for (const { instanceId: memberId, config } of instances) {
    let curNetworkInfo
    try {
      curNetworkInfo = (await collectNetworkInfo(memberId)).info.map[memberId]
    }
    catch (error) {
      console.warn('vpn service network info query failed', memberId, error)
      retryReason ??= 'network_info_query_failed'
      networkInfoUnavailable = true
      continue
    }

    if (!isCurrentVpnReconcile(generation))
      return

    if (!curNetworkInfo) {
      console.warn('vpn service network info unavailable', memberId)
      retryReason ??= 'network_info_unavailable'
      networkInfoUnavailable = true
      continue
    }

    if (curNetworkInfo.error_msg?.length) {
      console.warn('vpn service network failed', memberId, curNetworkInfo.error_msg)
      retryReason ??= 'network_failed'
      continue
    }

    const virtualIpv4 = curNetworkInfo.my_node_info?.virtual_ipv4
    const virtualIpv6 = curNetworkInfo.my_node_info?.virtual_ipv6
    const dhcp = config.dhcp || config.dhcpv6
    if (!virtualIpv4?.address?.addr && !virtualIpv6?.address) {
      if (!dhcp && !config.virtual_ipv4 && curNetworkInfo.my_node_info)
        continue
      retryReason ??= dhcp ? 'dhcp_address_unavailable' : 'static_address_unavailable'
      if (!dhcp)
        networkInfoUnavailable = true
      continue
    }

  }

  if (!isCurrentVpnReconcile(generation))
    return

  if (networkInfoUnavailable && curVpnStatus.running) {
    scheduleVpnReconcile(generation, retryReason || 'network_info_unavailable')
    return
  }

  const preferredIds = [...instances].sort((a, b) =>
    Number(vpnAttachedInstanceIds.includes(b.instanceId)) - Number(vpnAttachedInstanceIds.includes(a.instanceId))
    || a.instanceId.localeCompare(b.instanceId)).map(({ instanceId }) => instanceId)
  let config: MobileTunConfig
  try {
    config = await getMobileTunConfig(preferredIds, routeAllIpv4)
  }
  catch (error) {
    console.error('mobile TUN configuration query failed', error)
    scheduleVpnReconcile(generation, 'tun_configuration_unavailable')
    return
  }
  if (!isCurrentVpnReconcile(generation))
    return
  if (retryReason)
    scheduleVpnReconcile(generation, retryReason)
  checkMobileTunConfig(config, routeAllIpv4)
  if (!config.addresses.length) {
    if (curVpnStatus.running || curVpnStatus.interfaceId)
      await doStopVpn()
    return
  }

  if (!retryReason)
    vpnReconcileAttempts = 0
  const sortedConfig = {
    ...config,
    addresses: [...config.addresses].sort(),
    routes: [...config.routes].sort(),
    instance_ids: [...config.instance_ids].sort(),
  }

  // OS routes can stay identical while the dispatcher needs different members or a new default owner.
  const membersChanged = JSON.stringify(sortedConfig.instance_ids) !== JSON.stringify(vpnAttachedInstanceIds)
    || (config.ipv4_default_instance_id ?? null) !== vpnAttachedIpv4DefaultInstanceId
  const configChanged
    = JSON.stringify(sortedConfig.addresses) !== JSON.stringify(curVpnStatus.ipv4Addrs)
      || JSON.stringify(sortedConfig.routes) !== JSON.stringify(curVpnStatus.routes)
      || (config.dns ?? undefined) !== curVpnStatus.dns
      || !matchesAppliedSettings(settings, policy)

  if (!curVpnStatus.running || configChanged || membersChanged) {
    if (curVpnStatus.running && !await requestVpnPermission())
      throw new Error('vpn_permission_denied')

    if (!isCurrentVpnReconcile(generation))
      return

    if (curVpnStatus.running || curVpnStatus.interfaceId)
      await doStopVpn()

    if (!isCurrentVpnReconcile(generation))
      return

    await doStartVpn(sortedConfig, policyRequest, policy, routeAllIpv4)
  }
  lastVpnError = ''
  return true
}

function enqueueVpnTask<T>(task: () => Promise<T>) {
  const run = vpnReconcileQueue
    .then(task)
  vpnReconcileQueue = run.then(() => {}, () => {})
  return run
}

function enqueueVpnReconcile(generation: number) {
  return enqueueVpnTask(() => reconcileNetworkInstance(generation)).catch(reportVpnError)
}

export async function onNetworkInstanceChange(instanceId: string) {
  // A restarted instance keeps its ID but loses the previous runtime's TUN attachment.
  vpnAttachedInstanceIds = vpnAttachedInstanceIds.filter(id => id !== instanceId)
  await onNetworkInstancesChange()
}

export async function onNetworkInstancesChange() {
  await enqueueVpnReconcile(beginVpnReconcile())
}

export async function onNetworkInstanceUpdate(instanceId: string) {
  if (!instanceId)
    return
  await onNetworkInstancesChange()
}

async function isNoTunEnabled(instanceId: string | undefined) {
  if (!instanceId) {
    return false
  }
  return (await getConfig(instanceId)).no_tun ?? false
}

async function findRunningTunInstances() {
  const instanceIds = await listNetworkInstanceIds()
  const runningIds = (instanceIds.running_inst_ids ?? []).map(Utils.UuidToStr)
  const runningTunInstances = []

  for (const instanceId of runningIds) {
    const config = await getConfig(instanceId)
    if (config.no_tun)
      continue
    runningTunInstances.push({ instanceId, config })
  }

  return runningTunInstances
}

export async function initMobileVpnService() {
  vpnListenersReady ??= registerVpnServiceListener().catch((error) => {
    vpnListenersReady = undefined
    throw error
  })
  await vpnListenersReady
}

export async function prepareVpnService(instanceId: string) {
  if (await isNoTunEnabled(instanceId)) {
    return
  }

  await requestVpnPermission()
}

function matchesAppliedSettings(settings: AndroidVpnAppSettings, policy: VpnAppPolicy) {
  return curVpnStatus.routes.includes('0.0.0.0/0') === (settings.mode !== 'standard')
    && sameVpnAppPolicy(curVpnStatus.appPolicy, policy)
}

export async function syncMobileVpnService(expected?: 'running' | 'stopped') {
  const generation = beginVpnReconcile()
  const run = enqueueVpnTask(async () => {
    // Sample native state even when another reconcile supersedes this one.
    await refreshVpnStatus()
    await reconcileNetworkInstance(generation)
    if (expected === 'running') {
      if (!curVpnStatus.running || !vpnAttachedInstanceIds.length)
        throw new Error('vpn_tun_not_attached')
      const settings = getAndroidVpnAppSettings()
      const requested = await resolve_vpn_app_policy(vpnAppPolicyRequest(settings))
      if (!curVpnStatus.running || !matchesAppliedSettings(settings, requested))
        throw new Error('vpn_app_policy_changed')
    }
    if (expected === 'stopped' && (curVpnStatus.running || curVpnStatus.interfaceId))
      throw new Error('vpn_previous_interface_active')
  })
  return expected ? run : run.catch(reportVpnError)
}

export async function applyMobileVpnAppSettings(settings: AndroidVpnAppSettings) {
  return enqueueVpnTask(async () => {
    const policy = await resolve_vpn_app_policy(vpnAppPolicyRequest(settings))
    await refreshVpnStatus()
    if (curVpnStatus.running && !matchesAppliedSettings(settings, policy) && !await requestVpnPermission())
      throw new Error('vpn_permission_denied')

    await saveAndroidVpnAppSettings(settings)
    try {
      // Android can stop the interface while EasyTier profiles remain running.
      const hasRunningTunInstances = await reconcileNetworkInstance(beginVpnReconcile())
      if (hasRunningTunInstances === false)
        return { status: 'saved' as const, unavailablePackages: policy.unavailablePackages }
      const applied = curVpnStatus.running && !!vpnAttachedInstanceIds.length && matchesAppliedSettings(settings, policy)
      return { status: applied ? 'applied' as const : 'pending' as const, unavailablePackages: policy.unavailablePackages }
    }
    catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      return { status: 'failed' as const, error: message, unavailablePackages: policy.unavailablePackages }
    }
  })
}
