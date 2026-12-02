import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { IPv4CidrRange, IPv6CidrRange } from 'ip-num/IPRange'
import type { InvokeResponse, StartVpnRequest, VpnAppPolicy, VpnAppPolicyRequest, VpnStatusResponse } from 'tauri-plugin-vpnservice-api'
import type { AndroidVpnAppSettings } from './android_management'
import type { MobileTunConfig } from './backend'

const mocks = vi.hoisted(() => {
  const listeners = new Map<string, (payload: unknown) => void | Promise<void>>()
  const configs = new Map<string, Record<string, unknown>>()
  const networkInfo = new Map<string, unknown>()
  const native = { status: { running: false } as VpnStatusResponse }
  const vpnSettings: { committed: AndroidVpnAppSettings } = { committed: { mode: 'standard', packages: [] } }

  return {
    listeners,
    configs,
    networkInfo,
    native,
    vpnSettings,
    installedPackages: new Map<string, number>(),
    addPluginListener: vi.fn(async (_plugin: string, event: string, listener: (payload: unknown) => void | Promise<void>) => {
      listeners.set(event, listener)
    }),
    collectNetworkInfo: vi.fn(async (instanceId: string) => ({
      info: { map: { [instanceId]: networkInfo.get(instanceId) } },
    })),
    confirmVpnAttachment: vi.fn<(interfaceId: string) => Promise<InvokeResponse>>(),
    consumeVpnTileAction: vi.fn(async () => ({})),
    getConfig: vi.fn(async (instanceId: string) => configs.get(instanceId)),
    getVpnStatus: vi.fn<() => Promise<VpnStatusResponse>>(async () => native.status),
    listNetworkInstanceIds: vi.fn<() => Promise<{ running_inst_ids: unknown[] }>>(async () => ({ running_inst_ids: [] })),
    prepareVpn: vi.fn(async () => ({ granted: true })),
    getMobileTunConfig: vi.fn<typeof import('./backend').getMobileTunConfig>(),
    setTunFd: vi.fn<typeof import('./backend').setTunFd>(),
    resolveVpnAppPolicy: vi.fn<(request: VpnAppPolicyRequest) => Promise<VpnAppPolicy>>(),
    saveAndroidVpnAppSettings: vi.fn<(settings: AndroidVpnAppSettings) => Promise<void>>(),
    startVpn: vi.fn<(request: StartVpnRequest) => Promise<InvokeResponse>>(),
    stopVpn: vi.fn<(interfaceId?: string) => Promise<InvokeResponse>>(),
  }
})

vi.mock('@tauri-apps/api/core', () => ({
  addPluginListener: mocks.addPluginListener,
}))

vi.mock('easytier-frontend-lib', () => ({
  Utils: {
    UuidToStr: (value: unknown) => String(value),
    ipv4ToString: (address: { addr: string }) => address.addr,
  },
}))

vi.mock('tauri-plugin-vpnservice-api', () => ({
  confirm_vpn_attachment: mocks.confirmVpnAttachment,
  consume_vpn_tile_action: mocks.consumeVpnTileAction,
  get_vpn_status: mocks.getVpnStatus,
  prepare_vpn: mocks.prepareVpn,
  resolve_vpn_app_policy: mocks.resolveVpnAppPolicy,
  start_vpn: mocks.startVpn,
  stop_vpn: mocks.stopVpn,
}))

vi.mock('./android_management', () => ({
  getAndroidVpnAppSettings: () => mocks.vpnSettings.committed,
  saveAndroidVpnAppSettings: mocks.saveAndroidVpnAppSettings,
}))

vi.mock('./backend', () => ({
  collectNetworkInfo: mocks.collectNetworkInfo,
  getConfig: mocks.getConfig,
  getMobileTunConfig: mocks.getMobileTunConfig,
  listNetworkInstanceIds: mocks.listNetworkInstanceIds,
  setTunFd: mocks.setTunFd,
}))

const ownPackage = 'org.easytier.preview'
const ownUid = 1000

function resolveAppPolicy(request: VpnAppPolicyRequest): VpnAppPolicy {
  const allowed = request.allowedApplications !== undefined
  if (allowed && (request.excludeOwnApplication || request.disallowedApplications !== undefined))
    throw new Error('mixed VPN app lists')
  const requested = request.allowedApplications ?? [
    ...(request.disallowedApplications ?? []),
    ...(request.excludeOwnApplication ? [ownPackage] : []),
  ]
  const packages = [...new Set(requested)].filter(name => {
    const uid = mocks.installedPackages.get(name)
    return uid !== undefined && (!allowed || uid !== ownUid)
  }).sort()
  if (allowed && !packages.length)
    throw new Error('vpn_no_allowed_apps')
  return {
    kind: allowed ? 'allow' : 'deny',
    packages,
    uids: [...new Set(packages.map(name => mocks.installedPackages.get(name)!))],
    unavailablePackages: requested.filter(name => !packages.includes(name)),
  }
}

async function publishNativeStop(interfaceId = mocks.native.status.interfaceId) {
  mocks.native.status = { running: false }
  await mocks.listeners.get('vpn_service_stop')?.({ interfaceId })
}

function makeMobileTunConfig(instanceIds: string[], routeAllIpv4 = false): MobileTunConfig {
  const addresses: string[] = []
  const routes = new Set<string>()
  let dns: string | undefined
  let defaultOwner: string | undefined
  for (const id of instanceIds) {
    const config = mocks.configs.get(id)!
    const info = mocks.networkInfo.get(id) as any
    const ipv4 = info?.my_node_info?.virtual_ipv4
    const ipv6 = info?.my_node_info?.virtual_ipv6
    if ((!ipv4?.address?.addr && !ipv6?.address?.addr) || info.error_msg)
      continue
    if (ipv4?.address?.addr) {
      const address = `${ipv4.address.addr}/${ipv4.network_length || 24}`
      addresses.push(address)
      const range = IPv4CidrRange.fromCidr(address)
      routes.add(`${range.getFirst()}/${range.getPrefix()}`)
      if (routeAllIpv4) {
        routes.add('0.0.0.0/0')
        if (!defaultOwner || config.auto_exit_node_group)
          defaultOwner = id
      }
    }
    if (ipv6?.address?.addr) {
      const address = `${ipv6.address.addr}/${ipv6.network_length || 64}`
      addresses.push(address)
      const range = IPv6CidrRange.fromCidr(address)
      routes.add(`${range.getFirst()}/${range.getPrefix()}`)
    }
    const configuredRoutes = config.enable_manual_routes
      ? config.routes as string[]
      : (info.routes ?? []).flatMap((route: any) => route.proxy_cidrs ?? [])
    configuredRoutes.forEach((route: string) => routes.add(route.includes('/') ? route : `${route}/32`))
    if (config.enable_magic_dns && ipv4?.address?.addr) {
      routes.add('100.100.100.101/32')
      dns = '100.100.100.101'
    }
  }
  return {
    instance_ids: [...instanceIds].sort(), ipv4_default_instance_id: defaultOwner,
    addresses: addresses.sort(), routes: [...routes].sort(), dns, rejected: [],
  }
}

function setConfig(instanceId: string, noTun = false, devName?: string) {
  mocks.configs.set(instanceId, {
    no_tun: noTun,
    dev_name: devName,
    dhcp: false,
    enable_magic_dns: false,
    routes: [],
  })
  mocks.listNetworkInstanceIds.mockResolvedValue({ running_inst_ids: [...mocks.configs.keys()] })
}

function setReady(instanceId: string, ipv4: string) {
  mocks.networkInfo.set(instanceId, {
    my_node_info: {
      virtual_ipv4: {
        address: { addr: ipv4 },
        network_length: 24,
      },
    },
    routes: [],
  })
}

function setReadyIpv6(instanceId: string, ipv6: string) {
  const info = mocks.networkInfo.get(instanceId) as any ?? { my_node_info: {}, routes: [] }
  info.my_node_info.virtual_ipv6 = { address: { addr: ipv6 }, network_length: 64 }
  mocks.networkInfo.set(instanceId, info)
}

function deferred<T>() {
  let resolve!: (value: T) => void
  const promise = new Promise<T>((done) => { resolve = done })
  return { promise, resolve }
}

async function loadVpnModule() {
  const mobileVpn = await import('./mobile_vpn')
  await mobileVpn.initMobileVpnService()
  return mobileVpn
}

beforeEach(() => {
  vi.useFakeTimers()
  vi.clearAllTimers()
  vi.resetModules()
  mocks.listeners.clear()
  mocks.configs.clear()
  mocks.networkInfo.clear()
  mocks.native.status = { running: false }
  mocks.vpnSettings.committed = { mode: 'standard', packages: [] }
  mocks.installedPackages.clear()
  mocks.installedPackages.set(ownPackage, ownUid)
  mocks.addPluginListener.mockClear()
  mocks.collectNetworkInfo.mockClear()
  mocks.confirmVpnAttachment.mockReset()
  mocks.confirmVpnAttachment.mockImplementation(async (interfaceId) => {
    if (interfaceId !== mocks.native.status.interfaceId)
      return { errorMsg: 'vpn_interface_changed' }
    mocks.native.status = { ...mocks.native.status, attached: true }
    return {}
  })
  mocks.consumeVpnTileAction.mockReset()
  mocks.consumeVpnTileAction.mockResolvedValue({})
  mocks.getConfig.mockClear()
  mocks.getVpnStatus.mockReset()
  mocks.getVpnStatus.mockImplementation(async () => mocks.native.status)
  mocks.listNetworkInstanceIds.mockReset()
  mocks.listNetworkInstanceIds.mockResolvedValue({ running_inst_ids: [] })
  mocks.prepareVpn.mockReset()
  mocks.prepareVpn.mockResolvedValue({ granted: true })
  mocks.setTunFd.mockClear()
  mocks.setTunFd.mockImplementation(async (fd, instanceIds, _interfaceId, routeAllIpv4) => fd > 0
    ? makeMobileTunConfig(instanceIds ?? [...mocks.configs.keys()], routeAllIpv4)
    : { instance_ids: [], addresses: [], routes: [], rejected: [] })
  mocks.getMobileTunConfig.mockReset()
  mocks.getMobileTunConfig.mockImplementation(async (instanceIds, routeAllIpv4) => makeMobileTunConfig(instanceIds, routeAllIpv4))
  mocks.resolveVpnAppPolicy.mockReset()
  mocks.resolveVpnAppPolicy.mockImplementation(async request => resolveAppPolicy(request))
  mocks.saveAndroidVpnAppSettings.mockReset()
  mocks.saveAndroidVpnAppSettings.mockImplementation(async (settings) => {
    mocks.vpnSettings.committed = settings
  })
  mocks.startVpn.mockReset()
  mocks.startVpn.mockImplementation(async (request) => {
    const appPolicy = resolveAppPolicy(request)
    const { interfaceId, ipv4Addrs, routes, dns } = request
    mocks.native.status = { running: true, attached: false, interfaceId, appPolicy, ipv4Addrs, routes, dns }
    void mocks.listeners.get('vpn_service_start')?.({ fd: 1, interfaceId, appPolicy })
    return {}
  })
  mocks.stopVpn.mockReset()
  mocks.stopVpn.mockImplementation(async (interfaceId) => {
    await publishNativeStop(interfaceId)
    return {}
  })
})

afterEach(() => {
  vi.useRealTimers()
})

describe('mobile VPN reconciliation', () => {
  it('starts an IPv6-only VPN after DHCPv6 becomes ready', async () => {
    setConfig('A')
    mocks.configs.get('A')!.dhcpv6 = true
    mocks.configs.get('A')!.enable_magic_dns = true
    mocks.networkInfo.set('A', { my_node_info: {}, routes: [] })
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')
    expect(mocks.startVpn).not.toHaveBeenCalled()

    setReadyIpv6('A', 'fd12::7')
    await vi.advanceTimersByTimeAsync(2000)
    expect(mocks.startVpn).toHaveBeenCalledOnce()
    expect(mocks.startVpn).toHaveBeenCalledWith(expect.objectContaining({
      ipv4Addrs: ['fd12::7/64'],
      routes: ['fd12:0:0:0:0:0:0:0/64'],
      excludeOwnApplication: true,
      dns: undefined,
    }))
    expect(mocks.setTunFd).toHaveBeenCalledWith(1, ['A'], mocks.native.status.interfaceId, false)
  })

  it('preserves IPv4 when the DHCPv6 address changes or is withdrawn', async () => {
    setConfig('A')
    mocks.configs.get('A')!.dhcpv6 = true
    setReady('A', '10.0.0.1')
    setReadyIpv6('A', 'fd12::7')
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')

    setReadyIpv6('A', 'fd13::8')
    await vpn.onNetworkInstanceUpdate('A')
    expect(mocks.stopVpn).toHaveBeenCalledOnce()
    expect(mocks.startVpn).toHaveBeenLastCalledWith(expect.objectContaining({
      ipv4Addrs: ['10.0.0.1/24', 'fd13::8/64'],
      routes: ['10.0.0.0/24', 'fd13:0:0:0:0:0:0:0/64'],
    }))

    setReady('A', '10.0.0.1')
    await vpn.onNetworkInstanceUpdate('A')
    expect(mocks.startVpn).toHaveBeenLastCalledWith(expect.objectContaining({
      ipv4Addrs: ['10.0.0.1/24'],
      routes: ['10.0.0.0/24'],
    }))
  })

  it('keeps IPv6 active after IPv4 is withdrawn and stops after both are lost', async () => {
    setConfig('A')
    mocks.configs.get('A')!.dhcp = true
    mocks.configs.get('A')!.dhcpv6 = true
    setReady('A', '10.0.0.1')
    setReadyIpv6('A', 'fd12::7')
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')

    mocks.networkInfo.set('A', { my_node_info: {}, routes: [] })
    setReadyIpv6('A', 'fd12::7')
    await vpn.onNetworkInstanceUpdate('A')
    expect(mocks.startVpn).toHaveBeenLastCalledWith(expect.objectContaining({
      ipv4Addrs: ['fd12::7/64'],
    }))
    expect(mocks.setTunFd).toHaveBeenLastCalledWith(1, ['A'], expect.any(String), false)

    mocks.networkInfo.set('A', { my_node_info: {}, routes: [] })
    await vpn.onNetworkInstanceUpdate('A')
    expect(mocks.setTunFd).toHaveBeenLastCalledWith(0, undefined, expect.any(String))
  })

  it('adds a DHCPv6 member to the shared VPN without blocking a ready IPv4 member', async () => {
    setConfig('A')
    setConfig('B')
    setReady('A', '10.0.0.1')
    mocks.configs.get('B')!.dhcpv6 = true
    mocks.networkInfo.set('B', { my_node_info: {}, routes: [] })
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')
    expect(mocks.startVpn).toHaveBeenCalledWith(expect.objectContaining({
      ipv4Addrs: ['10.0.0.1/24'],
    }))

    setReadyIpv6('B', 'fd12::7')
    await vpn.onNetworkInstanceUpdate('B')
    expect(mocks.startVpn).toHaveBeenLastCalledWith(expect.objectContaining({
      ipv4Addrs: ['10.0.0.1/24', 'fd12::7/64'],
    }))
    expect(mocks.setTunFd).toHaveBeenLastCalledWith(1, ['A', 'B'], expect.any(String), false)
  })

  it('preserves healthy members and reports a rejected bootstrap member', async () => {
    setConfig('A')
    setReady('A', '10.126.126.1')
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')
    const errorHandler = vi.fn()
    vpn.setMobileVpnErrorHandler(errorHandler)
    mocks.startVpn.mockClear()
    mocks.setTunFd.mockClear()
    setConfig('B')
    setReady('B', '10.126.126.2')
    mocks.getMobileTunConfig.mockResolvedValue({ ...makeMobileTunConfig(['A']), rejected: [{ instance_id: 'B', error: 'overlapping subnet' }] })
    await vpn.onNetworkInstanceChange('B')
    await vpn.onNetworkInstanceUpdate('B')
    expect(mocks.stopVpn).not.toHaveBeenCalled()
    expect(mocks.startVpn).not.toHaveBeenCalled()
    expect(mocks.setTunFd).not.toHaveBeenCalled()
    expect(errorHandler).toHaveBeenCalledOnce()
    expect(errorHandler).toHaveBeenCalledWith('B: overlapping subnet')
  })

  it('does not invalidate healthy attachments on a collection notification', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')
    mocks.setTunFd.mockClear()
    await vpn.onNetworkInstancesChange()
    expect(mocks.stopVpn).not.toHaveBeenCalled()
    expect(mocks.startVpn).toHaveBeenCalledOnce()
    expect(mocks.setTunFd).not.toHaveBeenCalled()
  })

  it('corrects OS configuration when attachment admits fewer members', async () => {
    setConfig('A')
    setConfig('B')
    setReady('A', '10.0.0.1')
    setReady('B', '10.0.1.1')
    const actual = { ...makeMobileTunConfig(['A']), rejected: [{ instance_id: 'B', error: 'claim changed during attachment' }] }
    mocks.setTunFd.mockResolvedValue(actual)
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')
    expect(mocks.stopVpn).not.toHaveBeenCalled()
    mocks.getMobileTunConfig.mockResolvedValue(actual)
    await vi.advanceTimersByTimeAsync(2000)
    expect(mocks.stopVpn).toHaveBeenCalledOnce()
    expect(mocks.startVpn).toHaveBeenLastCalledWith(expect.objectContaining({ ipv4Addrs: ['10.0.0.1/24'], routes: ['10.0.0.0/24'] }))
  })

  it('waits for native attachment completion before completing startup', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    let resolve!: (value: ReturnType<typeof makeMobileTunConfig>) => void
    mocks.setTunFd.mockImplementationOnce(() => new Promise(r => { resolve = r }))
    const vpn = await loadVpnModule()
    let completed = false
    const start = vpn.onNetworkInstanceChange('A').then(() => { completed = true })
    await vi.waitFor(() => expect(mocks.setTunFd).toHaveBeenCalledWith(1, ['A'], expect.any(String), false))
    expect(completed).toBe(false)
    expect(mocks.confirmVpnAttachment).not.toHaveBeenCalled()
    resolve(makeMobileTunConfig(['A']))
    await start
    expect(completed).toBe(true)
    expect(mocks.confirmVpnAttachment).toHaveBeenCalledWith(mocks.native.status.interfaceId)
    expect(mocks.native.status.attached).toBe(true)
  })

  it('stops the VPN and reports a physical TUN attachment failure', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    mocks.setTunFd.mockRejectedValueOnce(new Error('physical TUN failed'))
    const vpn = await loadVpnModule()
    const errorHandler = vi.fn()
    vpn.setMobileVpnErrorHandler(errorHandler)
    await vpn.onNetworkInstanceChange('A')
    expect(mocks.stopVpn).toHaveBeenCalledOnce()
    expect(errorHandler).toHaveBeenCalledWith('physical TUN failed')
  })

  it('stops and detaches an interface whose native attachment confirmation fails', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    mocks.confirmVpnAttachment.mockResolvedValueOnce({ errorMsg: 'vpn_confirmation_failed' })
    const vpn = await loadVpnModule()

    await expect(vpn.syncMobileVpnService('running')).rejects.toThrow('vpn_confirmation_failed')
    const { interfaceId } = mocks.startVpn.mock.calls[0][0]
    expect(mocks.confirmVpnAttachment).toHaveBeenCalledWith(interfaceId)
    expect(mocks.setTunFd).toHaveBeenLastCalledWith(0, undefined, expect.any(String))
    expect(mocks.stopVpn).toHaveBeenCalledWith(interfaceId)
    expect(mocks.native.status.running).toBe(false)
  })

  it('keeps attached shared members during a temporary status gap', async () => {
    setConfig('A', false, 'shared0')
    setConfig('B', false, 'shared0')
    setReady('A', '10.0.0.1')
    setReady('B', '10.0.1.1')
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')
    mocks.startVpn.mockClear()

    mocks.networkInfo.delete('B')
    await vpn.onNetworkInstanceUpdate('B')
    expect(mocks.stopVpn).not.toHaveBeenCalled()
    expect(mocks.startVpn).not.toHaveBeenCalled()

    setReady('B', '10.0.1.2')
    await vpn.onNetworkInstanceUpdate('B')
    expect(mocks.stopVpn).toHaveBeenCalledTimes(1)
    expect(mocks.startVpn).toHaveBeenLastCalledWith(expect.objectContaining({
      ipv4Addrs: ['10.0.0.1/24', '10.0.1.2/24'],
    }))
  })

  it('keeps a ready member active while a new shared member awaits an IP', async () => {
    setConfig('A', false, 'shared0')
    setReady('A', '10.0.0.1')
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')

    setConfig('B', false, 'shared0')
    await vpn.onNetworkInstanceChange('B')
    expect(mocks.stopVpn).not.toHaveBeenCalled()
    expect(mocks.startVpn).toHaveBeenCalledTimes(1)

    setReady('B', '10.0.1.1')
    await vpn.onNetworkInstanceUpdate('B')
    expect(mocks.stopVpn).toHaveBeenCalledTimes(1)
    expect(mocks.startVpn).toHaveBeenLastCalledWith(expect.objectContaining({
      ipv4Addrs: ['10.0.0.1/24', '10.0.1.1/24'],
    }))
  })

  it('uses one VPN for different dev_name values and keeps the remaining member', async () => {
    setConfig('A', false, 'shared0')
    setConfig('B', false, 'other0')
    setConfig('C', true)
    setReady('A', '10.0.0.1')
    setReady('B', '10.0.1.1')
    const vpn = await loadVpnModule()

    await vpn.onNetworkInstanceChange('A')
    expect(mocks.startVpn).toHaveBeenCalledWith(expect.objectContaining({
      ipv4Addrs: ['10.0.0.1/24', '10.0.1.1/24'],
    }))
    expect(mocks.setTunFd).toHaveBeenCalledWith(1, ['A', 'B'], expect.any(String), false)

    mocks.startVpn.mockClear()
    mocks.stopVpn.mockClear()
    mocks.listNetworkInstanceIds.mockResolvedValue({ running_inst_ids: ['C', 'B'] })
    await vpn.onNetworkInstanceChange('A')

    expect(mocks.stopVpn).toHaveBeenCalledTimes(1)
    expect(mocks.startVpn).toHaveBeenCalledWith(expect.objectContaining({
      ipv4Addrs: ['10.0.1.1/24'],
    }))
    expect(mocks.setTunFd).toHaveBeenLastCalledWith(1, ['B'], expect.any(String), false)
  })

  it.each(['A', 'B'])('reattaches a replacement member %s with the same VPN configuration', async (replacementId) => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')
    mocks.setTunFd.mockClear()

    mocks.listNetworkInstanceIds.mockResolvedValue({ running_inst_ids: [] })
    const stopA = vpn.onNetworkInstanceChange('A')
    setConfig(replacementId)
    setReady(replacementId, '10.0.0.1')
    mocks.listNetworkInstanceIds.mockResolvedValue({ running_inst_ids: [replacementId] })
    const startReplacement = vpn.onNetworkInstanceChange(replacementId)
    await Promise.all([stopA, startReplacement])

    expect(mocks.setTunFd).toHaveBeenLastCalledWith(1, [replacementId], expect.any(String), false)
    expect(mocks.startVpn).toHaveBeenCalledTimes(2)
    expect(mocks.stopVpn).toHaveBeenCalledTimes(1)

    mocks.setTunFd.mockClear()
    await vpn.onNetworkInstanceUpdate(replacementId)
    expect(mocks.setTunFd).not.toHaveBeenCalled()
  })

  it('does not reattach unchanged members when their order changes', async () => {
    setConfig('A')
    setConfig('B')
    setReady('A', '10.0.0.1')
    setReady('B', '10.0.1.1')
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')
    mocks.setTunFd.mockClear()

    mocks.listNetworkInstanceIds.mockResolvedValue({ running_inst_ids: ['B', 'A'] })
    await vpn.onNetworkInstanceUpdate('A')

    expect(mocks.setTunFd).not.toHaveBeenCalled()
    expect(mocks.stopVpn).not.toHaveBeenCalled()
  })

  it('stops the VPN when only confirmed IPv4-less members remain', async () => {
    setConfig('A')
    setConfig('B')
    setReady('A', '10.0.0.1')
    mocks.networkInfo.set('B', { my_node_info: {}, routes: [] })
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')

    mocks.listNetworkInstanceIds.mockResolvedValue({ running_inst_ids: ['B'] })
    await vpn.onNetworkInstanceChange('A')

    expect(mocks.stopVpn).toHaveBeenCalledTimes(1)
    expect(mocks.setTunFd).toHaveBeenLastCalledWith(0, undefined, expect.any(String))
    expect(vi.getTimerCount()).toBe(0)
  })

  it('applies DHCP updates while another member has no configured IPv4', async () => {
    setConfig('A')
    setConfig('B')
    mocks.configs.get('A')!.dhcp = true
    setReady('A', '10.0.0.1')
    mocks.networkInfo.set('B', { my_node_info: {}, routes: [] })
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')

    setReady('A', '10.0.1.1')
    await vpn.onNetworkInstanceUpdate('A')

    expect(mocks.stopVpn).toHaveBeenCalledTimes(1)
    expect(mocks.startVpn).toHaveBeenLastCalledWith(expect.objectContaining({
      ipv4Addrs: ['10.0.1.1/24'],
      routes: ['10.0.1.0/24'],
    }))
    expect(vi.getTimerCount()).toBe(0)
  })

  it.each([
    { virtualIpv4: '', info: { routes: [] } },
    { virtualIpv4: '10.0.1.1', info: { my_node_info: {}, routes: [] } },
  ])('waits for unconfirmed static IPv4 state: %j', async ({ virtualIpv4, info }) => {
    setConfig('A')
    setConfig('B')
    mocks.configs.get('B')!.virtual_ipv4 = virtualIpv4
    setReady('A', '10.0.0.1')
    mocks.networkInfo.set('B', info)
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')

    mocks.listNetworkInstanceIds.mockResolvedValue({ running_inst_ids: ['B'] })
    await vpn.onNetworkInstanceChange('A')

    expect(mocks.stopVpn).not.toHaveBeenCalled()
    expect(vi.getTimerCount()).toBe(1)
  })

  it('removes a shared member when its DHCP address is withdrawn', async () => {
    setConfig('A', false, 'shared0')
    setConfig('B', false, 'shared0')
    mocks.configs.get('B')!.dhcp = true
    setReady('A', '10.0.0.1')
    setReady('B', '10.0.1.1')
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')

    mocks.networkInfo.set('B', { my_node_info: {}, routes: [] })
    await vpn.onNetworkInstanceUpdate('B')

    expect(mocks.stopVpn).toHaveBeenCalledTimes(1)
    expect(mocks.startVpn).toHaveBeenLastCalledWith(expect.objectContaining({
      ipv4Addrs: ['10.0.0.1/24'],
    }))
    expect(mocks.setTunFd).toHaveBeenLastCalledWith(1, ['A', 'B'], expect.any(String), false)
  })

  it('uses manual routes instead of peer proxy routes', async () => {
    setConfig('A')
    mocks.configs.get('A')!.enable_manual_routes = true
    mocks.configs.get('A')!.routes = ['192.0.2.0/24']
    setReady('A', '10.0.0.1')
    const info = mocks.networkInfo.get('A') as { routes: unknown[] }
    info.routes = [{ proxy_cidrs: ['10.9.0.0/16'] }]
    const vpn = await loadVpnModule()

    await vpn.onNetworkInstanceChange('A')

    expect(mocks.startVpn).toHaveBeenCalledWith(expect.objectContaining({
      routes: ['10.0.0.0/24', '192.0.2.0/24'],
    }))
  })

  it('keeps the VPN during pre-run of another instance', async () => {
    setConfig('A')
    setConfig('B')
    setReady('A', '10.0.0.1')
    const vpn = await loadVpnModule()

    await vpn.onNetworkInstanceChange('A')
    mocks.stopVpn.mockClear()

    await vpn.prepareVpnService('B')

    expect(mocks.stopVpn).not.toHaveBeenCalled()
  })

  it('preserves the VPN while retrying the same instance', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    const vpn = await loadVpnModule()

    await vpn.onNetworkInstanceChange('A')
    mocks.stopVpn.mockClear()
    mocks.networkInfo.delete('A')

    await vpn.onNetworkInstanceUpdate('A')

    expect(mocks.stopVpn).not.toHaveBeenCalled()
  })

  it('reconciles all running members after any member update', async () => {
    setConfig('A')
    setConfig('B', false, 'other0')
    setReady('A', '10.0.0.1')
    setReady('B', '10.0.1.1')
    const vpn = await loadVpnModule()

    await vpn.onNetworkInstanceChange('A')
    mocks.startVpn.mockClear()
    setReady('B', '10.0.1.2')

    await vpn.onNetworkInstanceUpdate('A')

    expect(mocks.startVpn).toHaveBeenCalledWith(expect.objectContaining({
      ipv4Addrs: ['10.0.0.1/24', '10.0.1.2/24'],
    }))
  })

  it('does not apply a stale in-flight network result', async () => {
    setConfig('A')
    setConfig('B')
    setReady('A', '10.0.0.1')
    const vpn = await loadVpnModule()

    await vpn.onNetworkInstanceChange('A')
    mocks.startVpn.mockClear()
    mocks.stopVpn.mockClear()

    interface NetworkInfoResponse { info: { map: Record<string, unknown> } }
    let resolveNetworkInfo: (value: NetworkInfoResponse) => void = () => undefined
    let markCollectStarted: () => void = () => undefined
    const collectStarted = new Promise<void>((resolve) => {
      markCollectStarted = resolve
    })
    mocks.collectNetworkInfo.mockImplementationOnce(async () => await new Promise<NetworkInfoResponse>((resolve) => {
      resolveNetworkInfo = resolve
      markCollectStarted()
    }))

    const staleUpdate = vpn.onNetworkInstanceUpdate('A')
    await collectStarted
    const newerUpdate = vpn.onNetworkInstanceChange('B')
    resolveNetworkInfo({
      info: {
        map: {
          A: {
            my_node_info: {
              virtual_ipv4: {
                address: { addr: '10.0.0.99' },
                network_length: 24,
              },
            },
            routes: [],
          },
        },
      },
    })

    await Promise.all([staleUpdate, newerUpdate])

    expect(mocks.startVpn).not.toHaveBeenCalled()
    expect(mocks.stopVpn).not.toHaveBeenCalled()
  })

  it.each([
    { delay: 'native status', event: 'no_tun start' },
    { delay: 'running IDs', event: 'no_tun start' },
    { delay: 'native status', event: 'route update' },
    { delay: 'running IDs', event: 'route update' },
  ])('cleans up a restored VPN after $event while awaiting $delay', async ({ delay, event }) => {
    // A page reconstruction starts with no JS state, but the native VPN remains.
    setConfig('A')
    setConfig('C', true)
    const vpn = await loadVpnModule()
    const status = { running: true, interfaceId: 'restored', ipv4Addrs: ['10.0.0.1/24'], routes: [] }
    const runningIds = { running_inst_ids: ['C'] }
    mocks.getVpnStatus.mockResolvedValue(status)
    mocks.listNetworkInstanceIds.mockResolvedValue(runningIds)
    const queried = deferred<void>()
    const releaseQuery = deferred<void>()
    if (delay === 'native status') {
      mocks.getVpnStatus.mockImplementationOnce(async () => {
        queried.resolve()
        await releaseQuery.promise
        return status
      })
    }
    else {
      mocks.listNetworkInstanceIds.mockImplementationOnce(async () => {
        queried.resolve()
        await releaseQuery.promise
        return runningIds
      })
    }
    const stopping = vpn.syncMobileVpnService()
    await queried.promise
    const newer = event === 'no_tun start'
      ? vpn.onNetworkInstanceChange('C')
      : vpn.onNetworkInstanceUpdate('A')
    releaseQuery.resolve()
    await Promise.all([stopping, newer])
    await vi.advanceTimersByTimeAsync(125000)
    expect(mocks.stopVpn).toHaveBeenCalledOnce()
    expect(mocks.startVpn).not.toHaveBeenCalled()
    expect(vi.getTimerCount()).toBe(0)
  })

  it('samples native state even when a queued sync is superseded', async () => {
    setConfig('C', true)
    const vpn = await loadVpnModule()
    const queried = deferred<void>()
    const releaseQuery = deferred<void>()
    mocks.listNetworkInstanceIds.mockImplementationOnce(async () => {
      queried.resolve()
      await releaseQuery.promise
      return { running_inst_ids: ['C'] }
    })
    const updating = vpn.onNetworkInstanceUpdate('A')
    await queried.promise
    mocks.getVpnStatus.mockResolvedValue({ running: true, interfaceId: 'restored' })
    const stopping = vpn.syncMobileVpnService()
    const startingNoTun = vpn.onNetworkInstanceChange('C')
    releaseQuery.resolve()
    await Promise.all([updating, stopping, startingNoTun])
    expect(mocks.getVpnStatus).toHaveBeenCalledOnce()
    expect(mocks.stopVpn).toHaveBeenCalledOnce()
    expect(mocks.startVpn).not.toHaveBeenCalled()
    expect(vi.getTimerCount()).toBe(0)
  })

  it.each(['native status', 'running IDs'])('preserves a native stop during %s queries', async (delay) => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')
    const status = mocks.native.status
    const queried = deferred<void>()
    const releaseQuery = deferred<void>()
    mocks.listNetworkInstanceIds.mockResolvedValue({ running_inst_ids: [] })
    if (delay === 'native status') {
      mocks.getVpnStatus.mockImplementationOnce(async () => {
        queried.resolve()
        await releaseQuery.promise
        return status
      })
    }
    else {
      mocks.listNetworkInstanceIds.mockImplementationOnce(async () => {
        queried.resolve()
        await releaseQuery.promise
        return { running_inst_ids: [] }
      })
    }
    const syncing = vpn.syncMobileVpnService()
    await queried.promise
    await publishNativeStop(status.interfaceId)
    releaseQuery.resolve()
    await syncing
    expect(mocks.stopVpn).not.toHaveBeenCalled()
    expect(mocks.startVpn).toHaveBeenCalledOnce()
  })

  it('queues native sampling behind an in-flight VPN start', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    const vpn = await loadVpnModule()
    const attaching = deferred<void>()
    const releaseAttachment = deferred<void>()
    mocks.setTunFd.mockImplementationOnce(async () => {
      attaching.resolve()
      await releaseAttachment.promise
      return makeMobileTunConfig(['A'])
    })
    const starting = vpn.onNetworkInstanceChange('A')
    await attaching.promise
    // The instance stops while its native start is still in flight.
    mocks.listNetworkInstanceIds.mockResolvedValue({ running_inst_ids: [] })
    const syncing = vpn.syncMobileVpnService()
    await vi.advanceTimersByTimeAsync(0)
    expect(mocks.getVpnStatus).not.toHaveBeenCalled()
    releaseAttachment.resolve()
    await Promise.all([starting, syncing])
    expect(mocks.startVpn).toHaveBeenCalledOnce()
    expect(mocks.stopVpn).toHaveBeenCalledOnce()
  })

  it('lets the latest queued sync reconcile an intermediate empty instance list', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')
    const queried = deferred<void>()
    const reply = deferred<{ running_inst_ids: unknown[] }>()
    mocks.listNetworkInstanceIds.mockImplementationOnce(() => {
      queried.resolve()
      return reply.promise
    })
    const oldSync = vpn.syncMobileVpnService()
    await queried.promise
    const newSync = vpn.syncMobileVpnService()
    reply.resolve({ running_inst_ids: [] })
    await Promise.all([oldSync, newSync])
    expect(mocks.stopVpn).not.toHaveBeenCalled()
    expect(mocks.startVpn).toHaveBeenCalledOnce()
  })

  it('preserves a native VPN while network info is unavailable', async () => {
    setConfig('A')
    mocks.getVpnStatus.mockResolvedValue({
      running: true,
      interfaceId: 'restored',
      ipv4Addrs: ['10.0.0.1/24'],
      routes: [],
    })
    mocks.listNetworkInstanceIds.mockResolvedValue({ running_inst_ids: ['A'] })
    const vpn = await loadVpnModule()

    await vpn.syncMobileVpnService()

    expect(mocks.stopVpn).not.toHaveBeenCalled()
    expect(mocks.startVpn).not.toHaveBeenCalled()
  })
})

describe('Android app policy', () => {
  it('updates a single shared interface and sends exactly one kind of application list', async () => {
    setConfig('A')
    setConfig('B')
    setReady('A', '10.0.0.1')
    setReady('B', '10.0.1.1')
    mocks.configs.get('A')!.enable_magic_dns = true
    mocks.configs.get('A')!.auto_exit_node_group = 'exits'
    mocks.installedPackages.set('org.selected', 1001)
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')

    await expect(vpn.applyMobileVpnAppSettings({ mode: 'include', packages: ['org.selected'] }))
      .resolves.toEqual({ status: 'applied', unavailablePackages: [] })
    const include = mocks.startVpn.mock.lastCall?.[0]
    expect(include).toMatchObject({
      allowedApplications: ['org.selected'],
      ipv4Addrs: ['10.0.0.1/24', '10.0.1.1/24'],
      routes: ['0.0.0.0/0', '10.0.0.0/24', '10.0.1.0/24', '100.100.100.101/32'],
      dns: '100.100.100.101',
    })
    expect(include).not.toHaveProperty('disallowedApplications')
    expect(include).not.toHaveProperty('excludeOwnApplication')
    expect(mocks.setTunFd).toHaveBeenLastCalledWith(1, ['A', 'B'], expect.any(String), true)

    const excluded = { mode: 'exclude', packages: ['org.missing', 'org.selected'] } satisfies AndroidVpnAppSettings
    await expect(vpn.applyMobileVpnAppSettings(excluded))
      .resolves.toEqual({ status: 'applied', unavailablePackages: ['org.missing'] })
    const exclude = mocks.startVpn.mock.lastCall?.[0]
    expect(exclude).toMatchObject({
      disallowedApplications: excluded.packages,
      excludeOwnApplication: true,
      routes: include!.routes,
    })
    expect(exclude).not.toHaveProperty('allowedApplications')
    expect(mocks.vpnSettings.committed).toEqual(excluded)
    expect(mocks.stopVpn).toHaveBeenCalledTimes(2)
  })

  it('switches between overlay-only and full IPv4 while keeping the EasyTier UID excluded', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')
    const overlayPolicy = mocks.native.status.appPolicy
    expect(mocks.native.status.routes).toEqual(['10.0.0.0/24'])

    await expect(vpn.applyMobileVpnAppSettings({ mode: 'all', packages: [] }))
      .resolves.toEqual({ status: 'applied', unavailablePackages: [] })
    expect(mocks.getMobileTunConfig).toHaveBeenLastCalledWith(['A'], true)
    expect(mocks.setTunFd).toHaveBeenLastCalledWith(1, ['A'], mocks.native.status.interfaceId, true)
    expect(mocks.native.status.routes).toEqual(['0.0.0.0/0', '10.0.0.0/24'])
    expect(mocks.native.status.appPolicy).toEqual(overlayPolicy)

    await expect(vpn.applyMobileVpnAppSettings({ mode: 'exclude', packages: [] }))
      .resolves.toEqual({ status: 'applied', unavailablePackages: [] })
    expect(mocks.vpnSettings.committed).toEqual({ mode: 'exclude', packages: [] })
    expect(mocks.startVpn).toHaveBeenCalledTimes(2)
    expect(mocks.stopVpn).toHaveBeenCalledOnce()

    await expect(vpn.applyMobileVpnAppSettings({ mode: 'standard', packages: [] }))
      .resolves.toEqual({ status: 'applied', unavailablePackages: [] })
    expect(mocks.getMobileTunConfig).toHaveBeenLastCalledWith(['A'], false)
    expect(mocks.setTunFd).toHaveBeenLastCalledWith(1, ['A'], mocks.native.status.interfaceId, false)
    expect(mocks.native.status.routes).toEqual(['10.0.0.0/24'])
    expect(mocks.native.status.appPolicy).toEqual(overlayPolicy)
  })

  it('reports a route-only change as pending while the existing VPN has incomplete network information', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')
    mocks.networkInfo.delete('A')

    await expect(vpn.applyMobileVpnAppSettings({ mode: 'all', packages: [] }))
      .resolves.toEqual({ status: 'pending', unavailablePackages: [] })
    expect(mocks.native.status.routes).toEqual(['10.0.0.0/24'])

    setReady('A', '10.0.0.1')
    await vi.advanceTimersByTimeAsync(2000)
    expect(mocks.native.status.routes).toContain('0.0.0.0/0')
  })

  it('reattaches the shared TUN when only the default route owner changes', async () => {
    setConfig('A')
    setConfig('B')
    setReady('A', '10.0.0.1')
    setReady('B', '10.0.1.1')
    mocks.configs.get('A')!.auto_exit_node_group = 'exits'
    mocks.vpnSettings.committed = { mode: 'all', packages: [] }
    const vpn = await loadVpnModule()
    await vpn.syncMobileVpnService('running')
    const previous = mocks.native.status

    delete mocks.configs.get('A')!.auto_exit_node_group
    mocks.configs.get('B')!.auto_exit_node_group = 'exits'
    await vpn.onNetworkInstanceUpdate('B')
    expect(mocks.stopVpn).toHaveBeenCalledWith(previous.interfaceId)
    expect(mocks.native.status.interfaceId).not.toBe(previous.interfaceId)
    expect(mocks.native.status.routes).toEqual(previous.routes)
    expect(mocks.native.status.ipv4Addrs).toEqual(previous.ipv4Addrs)
    expect(mocks.setTunFd).toHaveBeenLastCalledWith(1, ['A', 'B'], mocks.native.status.interfaceId, true)
    await vpn.onNetworkInstanceUpdate('B')
    expect(mocks.startVpn).toHaveBeenCalledTimes(2)
  })

  it.each(['A', 'B'])('rechecks the actual default owner after a get/attach race with next owner %s', async (nextOwner) => {
    setConfig('A')
    setConfig('B')
    setReady('A', '10.0.0.1')
    setReady('B', '10.0.1.1')
    mocks.configs.get('A')!.auto_exit_node_group = 'exits'
    mocks.vpnSettings.committed = { mode: 'all', packages: [] }
    const actual = { ...makeMobileTunConfig(['A', 'B'], true), ipv4_default_instance_id: 'B' }
    mocks.setTunFd.mockResolvedValueOnce(actual)
    const vpn = await loadVpnModule()
    await vpn.syncMobileVpnService('running')
    expect(mocks.startVpn).toHaveBeenCalledOnce()

    delete mocks.configs.get('A')!.auto_exit_node_group
    mocks.configs.get(nextOwner)!.auto_exit_node_group = 'exits'
    await vi.advanceTimersByTimeAsync(2000)
    expect(mocks.getMobileTunConfig).toHaveBeenCalledTimes(2)
    expect(mocks.startVpn).toHaveBeenCalledTimes(nextOwner === 'A' ? 2 : 1)
  })

  it('keeps the previous interface and reports the native full-routing conflict', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')
    mocks.getMobileTunConfig.mockResolvedValueOnce({
      instance_ids: [], addresses: [], routes: [],
      rejected: [{ instance_id: 'A', error: 'ambiguous default route' }],
    })

    await expect(vpn.applyMobileVpnAppSettings({ mode: 'all', packages: [] }))
      .resolves.toEqual({ status: 'failed', error: 'A: ambiguous default route', unavailablePackages: [] })
    expect(mocks.stopVpn).not.toHaveBeenCalled()
    expect(mocks.native.status.routes).toEqual(['10.0.0.0/24'])
  })

  it('does not confirm a full VPN whose default route disappeared during attachment', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    mocks.vpnSettings.committed = { mode: 'all', packages: [] }
    mocks.setTunFd.mockResolvedValueOnce(makeMobileTunConfig(['A']))
    const vpn = await loadVpnModule()

    await expect(vpn.syncMobileVpnService('running')).rejects.toThrow('default VPN route')
    expect(mocks.confirmVpnAttachment).not.toHaveBeenCalled()
    expect(mocks.stopVpn).toHaveBeenCalledOnce()
  })

  it('leaves the current interface and committed preference intact on invalid or unapproved changes', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    mocks.installedPackages.set('org.available', 1001)
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')

    await expect(vpn.applyMobileVpnAppSettings({ mode: 'include', packages: ['org.missing'] }))
      .rejects.toThrow('vpn_no_allowed_apps')
    mocks.prepareVpn.mockResolvedValueOnce({ granted: false })
    await expect(vpn.applyMobileVpnAppSettings({ mode: 'include', packages: ['org.available'] }))
      .rejects.toThrow('vpn_permission_denied')
    expect(mocks.saveAndroidVpnAppSettings).not.toHaveBeenCalled()
    expect(mocks.stopVpn).not.toHaveBeenCalled()
    expect(mocks.startVpn).toHaveBeenCalledOnce()
  })

  it('surfaces a stale saved allow-list error to a caller requiring a running VPN', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    mocks.vpnSettings.committed = { mode: 'include', packages: ['org.removed'] }
    const vpn = await loadVpnModule()

    await expect(vpn.syncMobileVpnService('running')).rejects.toThrow('vpn_no_allowed_apps')
    expect(mocks.startVpn).not.toHaveBeenCalled()
  })

  it('stops an active allow-list VPN if a GUI sync discovers the last package was removed', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    mocks.installedPackages.set('org.selected', 1001)
    const settings = { mode: 'include', packages: ['org.selected'] } satisfies AndroidVpnAppSettings
    mocks.vpnSettings.committed = settings
    const vpn = await loadVpnModule()
    const errorHandler = vi.fn()
    vpn.setMobileVpnErrorHandler(errorHandler)
    await vpn.onNetworkInstanceChange('A')
    const { interfaceId } = mocks.native.status

    mocks.installedPackages.delete('org.selected')
    await vpn.syncMobileVpnService()
    expect(mocks.stopVpn).toHaveBeenCalledWith(interfaceId)
    expect(mocks.setTunFd).toHaveBeenLastCalledWith(0, undefined, expect.any(String))
    expect(mocks.startVpn).toHaveBeenCalledOnce()
    expect(mocks.native.status.running).toBe(false)
    expect(mocks.vpnSettings.committed).toEqual(settings)
    expect(errorHandler).toHaveBeenCalledWith('vpn_no_allowed_apps')
  })

  it('restarts the VPN with the saved app policy after the last allowed package was removed', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    mocks.installedPackages.set('org.removed', 1001)
    mocks.installedPackages.set('org.replacement', 1002)
    mocks.vpnSettings.committed = { mode: 'include', packages: ['org.removed'] }
    const vpn = await loadVpnModule()
    vpn.setMobileVpnErrorHandler(vi.fn())
    await vpn.onNetworkInstanceChange('A')
    const previousInterfaceId = mocks.native.status.interfaceId

    mocks.installedPackages.delete('org.removed')
    await vpn.syncMobileVpnService()
    expect(mocks.native.status.running).toBe(false)

    const settings = { mode: 'include', packages: ['org.replacement'] } satisfies AndroidVpnAppSettings
    await expect(vpn.applyMobileVpnAppSettings(settings))
      .resolves.toEqual({ status: 'applied', unavailablePackages: [] })
    expect(mocks.vpnSettings.committed).toEqual(settings)
    expect(mocks.startVpn).toHaveBeenCalledTimes(2)
    expect(mocks.startVpn).toHaveBeenLastCalledWith(expect.objectContaining({ allowedApplications: settings.packages }))
    expect(mocks.native.status.interfaceId).not.toBe(previousInterfaceId)
    expect(mocks.native.status.attached).toBe(true)
    expect(mocks.setTunFd.mock.lastCall?.[1]).toEqual(['A'])
  })

  it('only saves the app policy when the running profiles do not use a TUN', async () => {
    setConfig('transport', true)
    const vpn = await loadVpnModule()
    const settings = { mode: 'exclude', packages: [] } satisfies AndroidVpnAppSettings

    await expect(vpn.applyMobileVpnAppSettings(settings))
      .resolves.toEqual({ status: 'saved', unavailablePackages: [] })
    expect(mocks.vpnSettings.committed).toEqual(settings)
    expect(mocks.startVpn).not.toHaveBeenCalled()
    setConfig('A')
    setReady('A', '10.0.0.1')
    await vpn.syncMobileVpnService('running')
    expect(mocks.native.status.routes).toContain('0.0.0.0/0')
  })

  it('waits for the matching native stop and ignores an old stop or start after replacement', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    mocks.installedPackages.set('org.selected', 1001)
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')
    const previous = mocks.native.status
    expect(previous.interfaceId).toBeDefined()
    mocks.stopVpn.mockResolvedValueOnce({})

    const applying = vpn.applyMobileVpnAppSettings({ mode: 'include', packages: ['org.selected'] })
    await vi.waitFor(() => expect(mocks.stopVpn).toHaveBeenCalledWith(previous.interfaceId))
    await mocks.listeners.get('vpn_service_stop')?.({ interfaceId: 'unrelated' })
    await vi.advanceTimersByTimeAsync(200)
    expect(mocks.startVpn).toHaveBeenCalledOnce()

    await publishNativeStop(previous.interfaceId)
    await vi.advanceTimersByTimeAsync(100)
    await expect(applying).resolves.toEqual({ status: 'applied', unavailablePackages: [] })
    expect(mocks.startVpn).toHaveBeenCalledTimes(2)
    const attachmentCount = mocks.setTunFd.mock.calls.length
    await mocks.listeners.get('vpn_service_start')?.({ fd: 90, interfaceId: previous.interfaceId, appPolicy: previous.appPolicy })
    await mocks.listeners.get('vpn_service_stop')?.({ interfaceId: previous.interfaceId })
    expect(mocks.setTunFd).toHaveBeenCalledTimes(attachmentCount)
    await expect(vpn.syncMobileVpnService('running')).resolves.toBeUndefined()
    expect(mocks.startVpn).toHaveBeenCalledTimes(2)
  })

  it('cleans up a start that expires without attaching its late descriptor', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    const vpn = await loadVpnModule()
    mocks.startVpn.mockImplementationOnce(async ({ interfaceId }) => {
      mocks.native.status = { running: false, interfaceId }
      return {}
    })
    const startup = expect(vpn.syncMobileVpnService('running')).rejects.toThrow('vpn_start_timeout')
    await vi.waitFor(() => expect(mocks.startVpn).toHaveBeenCalledOnce())
    const { interfaceId } = mocks.startVpn.mock.calls[0][0]
    await vi.advanceTimersByTimeAsync(5100)
    await startup
    expect(mocks.stopVpn).toHaveBeenCalledWith(interfaceId)

    await mocks.listeners.get('vpn_service_start')?.({ fd: 90, interfaceId })
    expect(mocks.setTunFd.mock.calls.some(([fd]) => fd === 90)).toBe(false)
  })

  it('applies the saved policy on retry after the previous native interface stops', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    mocks.installedPackages.set('org.selected', 1001)
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')
    const previous = mocks.native.status
    mocks.stopVpn.mockResolvedValueOnce({})

    const settings = { mode: 'include', packages: ['org.selected'] } satisfies AndroidVpnAppSettings
    const applying = vpn.applyMobileVpnAppSettings(settings)
    await vi.waitFor(() => expect(mocks.stopVpn).toHaveBeenCalledWith(previous.interfaceId))
    await vi.advanceTimersByTimeAsync(5100)
    await expect(applying).resolves.toEqual({
      status: 'failed', error: 'vpn_stop_timeout', unavailablePackages: [],
    })
    expect(mocks.vpnSettings.committed).toEqual(settings)
    expect(mocks.startVpn).toHaveBeenCalledOnce()

    await publishNativeStop(previous.interfaceId)
    await expect(vpn.syncMobileVpnService('running')).resolves.toBeUndefined()
    expect(mocks.startVpn).toHaveBeenCalledTimes(2)
    expect(mocks.startVpn).toHaveBeenLastCalledWith(expect.objectContaining({ allowedApplications: settings.packages }))
  })

  it('tracks a replacement package with the same UID and reacts to its later UID change', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    mocks.installedPackages.set('org.previous', 1001)
    mocks.installedPackages.set('org.next', 1001)
    mocks.vpnSettings.committed = { mode: 'include', packages: ['org.previous'] }
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')
    expect(mocks.native.status.appPolicy?.uids).toEqual([1001])

    await expect(vpn.applyMobileVpnAppSettings({ mode: 'include', packages: ['org.next'] }))
      .resolves.toEqual({ status: 'applied', unavailablePackages: [] })
    expect(mocks.startVpn).toHaveBeenCalledTimes(2)
    expect(mocks.native.status.appPolicy?.packages).toEqual(['org.next'])
    expect(mocks.native.status.appPolicy?.uids).toEqual([1001])

    mocks.installedPackages.set('org.next', 1002)
    await mocks.listeners.get('vpn_app_packages_changed')?.({ interfaceId: mocks.native.status.interfaceId })
    await vi.waitFor(() => {
      expect(mocks.native.status.appPolicy?.uids).toEqual([1002])
      expect(mocks.native.status.attached).toBe(true)
    })
    expect(mocks.stopVpn).toHaveBeenCalledTimes(2)
    expect(mocks.startVpn).toHaveBeenCalledTimes(3)
    expect(mocks.saveAndroidVpnAppSettings).toHaveBeenCalledOnce()
  })

  it('tracks a newly selected exclusion before that package becomes available', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')

    await expect(vpn.applyMobileVpnAppSettings({ mode: 'exclude', packages: ['org.unavailable'] }))
      .resolves.toEqual({ status: 'applied', unavailablePackages: ['org.unavailable'] })
    expect(mocks.startVpn).toHaveBeenCalledTimes(2)
    expect(mocks.native.status.appPolicy?.uids).toEqual([ownUid])

    mocks.installedPackages.set('org.unavailable', 1001)
    await mocks.listeners.get('vpn_app_packages_changed')?.({ interfaceId: mocks.native.status.interfaceId })
    await vi.waitFor(() => {
      expect(mocks.native.status.appPolicy?.uids).toEqual([ownUid, 1001])
      expect(mocks.native.status.attached).toBe(true)
    })
    expect(mocks.startVpn).toHaveBeenCalledTimes(3)
  })
})

describe('mobile VPN tile action delivery', () => {
  it('reports a failed stop expectation while a shared VPN still has an active profile', async () => {
    setConfig('A')
    setReady('A', '10.0.0.1')
    const vpn = await loadVpnModule()
    await vpn.onNetworkInstanceChange('A')
    const { interfaceId } = mocks.native.status

    await expect(vpn.syncMobileVpnService('stopped')).rejects.toThrow('vpn_previous_interface_active')
    expect(mocks.stopVpn).not.toHaveBeenCalled()

    mocks.listNetworkInstanceIds.mockResolvedValue({ running_inst_ids: [] })
    await expect(vpn.syncMobileVpnService('stopped')).resolves.toBeUndefined()
    expect(mocks.stopVpn).toHaveBeenCalledWith(interfaceId)
  })

  it('does not consume a pending action before a handler is ready', async () => {
    const vpn = await loadVpnModule()

    expect(await vpn.consumePendingMobileVpnTileAction()).toBe(false)
    expect(mocks.consumeVpnTileAction).not.toHaveBeenCalled()
  })

  it('consumes and dispatches a pending action once a handler is registered', async () => {
    const vpn = await loadVpnModule()
    const handler = vi.fn(async () => undefined)
    mocks.consumeVpnTileAction.mockResolvedValue({ action: 'start' })
    vpn.setMobileVpnTileActionHandler(handler)

    expect(await vpn.consumePendingMobileVpnTileAction()).toBe(true)
    expect(handler).toHaveBeenCalledWith('start')
  })
})
