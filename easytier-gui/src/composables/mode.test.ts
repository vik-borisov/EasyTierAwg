import { expect, it, vi } from 'vitest'
import { shouldInstallService } from './mode'

vi.mock('./android_management', () => ({}))

it('attaches to a running service across a GUI version change', () => {
  expect(shouldInstallService('Running', false, 'old', 'new')).toBe(false)
  expect(shouldInstallService('Running', false, undefined, 'new')).toBe(false)
})

it('installs a missing service and applies explicit service option changes', () => {
  expect(shouldInstallService('NotInstalled', false, 'new', 'new')).toBe(true)
  expect(shouldInstallService('Running', true, 'new', 'new')).toBe(true)
})

it('upgrades an already stopped service when its version differs', () => {
  expect(shouldInstallService('Stopped', false, 'old', 'new')).toBe(true)
  expect(shouldInstallService('Stopped', false, 'new', 'new')).toBe(false)
})
