import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { listenGlobalEvents } from './event'

const { invoke, listeners } = vi.hoisted(() => ({
  invoke: vi.fn(),
  listeners: new Map<string, (event: { payload: unknown }) => void>(),
}))

vi.mock('@tauri-apps/api/core', () => ({ invoke }))
vi.mock('@tauri-apps/api/event', () => ({
  listen: (name: string, handler: (event: { payload: unknown }) => void) => {
    listeners.set(name, handler)
    return () => listeners.delete(name)
  },
}))
vi.mock('@tauri-apps/plugin-os', () => ({ type: () => 'macos' }))
vi.mock('easytier-frontend-lib', () => ({
  NetworkTypes: { normalizeNetworkConfig: (value: unknown) => value },
  Utils: {},
}))
vi.mock('./mobile_vpn', () => ({}))

const profiles = [{ config: { instance_id: 'profile' }, source: 'webhook' }]
const setItem = vi.fn()
let unlisten: () => void

beforeEach(async () => {
  setItem.mockReset()
  invoke.mockReset().mockResolvedValue(undefined)
  vi.stubGlobal('localStorage', { setItem })
  unlisten = await listenGlobalEvents()
})

afterEach(() => {
  unlisten()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

it('confirms an MCP profile snapshot after saving it in the normal GUI store', () => {
  listeners.get('save_configs')?.({ payload: { receipt: 'success', configs: profiles } })
  expect(setItem).toHaveBeenCalledWith(
    'networkList',
    JSON.stringify([{ config: { instance_id: 'profile' }, source: 'web' }]),
  )
  expect(invoke).toHaveBeenCalledWith('confirm_profile_save', { receipt: 'success', saved: true })
  expect(setItem.mock.invocationCallOrder[0]).toBeLessThan(invoke.mock.invocationCallOrder[0])
})

it('reports a storage failure to the MCP operation', () => {
  vi.spyOn(console, 'error').mockImplementation(() => {})
  setItem.mockImplementation(() => { throw new Error('storage quota') })
  listeners.get('save_configs')?.({ payload: { receipt: 'failure', configs: profiles } })
  expect(invoke).toHaveBeenCalledWith('confirm_profile_save', { receipt: 'failure', saved: false })
})

it('still handles existing GUI save events without an MCP receipt', () => {
  listeners.get('save_configs')?.({ payload: profiles })
  expect(setItem).toHaveBeenCalledWith('networkList', expect.any(String))
  expect(invoke).not.toHaveBeenCalled()
})
