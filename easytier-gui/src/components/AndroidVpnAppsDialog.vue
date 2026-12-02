<script setup lang="ts">
import type { VpnApp } from 'tauri-plugin-vpnservice-api'
import { get_vpn_status, list_vpn_apps } from 'tauri-plugin-vpnservice-api'
import { getAndroidVpnAppSettings, type AndroidVpnAppSettings } from '~/composables/android_management'
import { applyMobileVpnAppSettings, syncMobileVpnService } from '~/composables/mobile_vpn'
import { vpnAppErrorMessage } from '~/composables/mobile_vpn_app_policy'

const visible = defineModel<boolean>({ required: true })
const { t } = useI18n()
const modes = ['standard', 'all', 'include', 'exclude'] as const
const draft = ref<AndroidVpnAppSettings>({ mode: 'standard', packages: [] })
const apps = shallowRef<VpnApp[]>([])
const search = ref('')
const loading = ref(false)
const loaded = ref(false)
const saving = ref(false)
const listError = ref('')
const applyError = ref('')
const savedStatus = ref<'saved' | 'applied' | 'pending'>()
const canRetry = ref(false)
let loadRevision = 0

const groups = computed(() => {
  const appsByUid = new Map<number, VpnApp[]>()
  for (const app of apps.value) {
    const members = appsByUid.get(app.uid) ?? []
    members.push(app)
    appsByUid.set(app.uid, members)
  }
  const query = search.value.trim().toLocaleLowerCase()
  return [...appsByUid.values()].filter(members => members.some(app =>
    app.label.toLocaleLowerCase().includes(query) || app.packageName.toLocaleLowerCase().includes(query),
  ))
})

const missingPackages = computed(() => {
  const available = new Set(apps.value.map(app => app.packageName))
  return loaded.value ? draft.value.packages.filter(name => !available.has(name)) : []
})
const emptyInclude = computed(() => draft.value.mode === 'include'
  && (draft.value.packages.length === 0 || (loaded.value && missingPackages.value.length === draft.value.packages.length)))

function selected(members: VpnApp[]) {
  return members.some(app => draft.value.packages.includes(app.packageName))
}

function setSelected(members: VpnApp[], checked: boolean) {
  const packages = new Set(draft.value.packages)
  for (const app of members) {
    if (checked)
      packages.add(app.packageName)
    else
      packages.delete(app.packageName)
  }
  draft.value.packages = [...packages].sort()
}

function errorText(error: unknown) {
  return vpnAppErrorMessage(error, t)
}

async function loadApps() {
  const revision = ++loadRevision
  loading.value = true
  listError.value = ''
  try {
    const result = await list_vpn_apps()
    if (revision === loadRevision) {
      apps.value = result
      loaded.value = true
    }
  }
  catch (error) {
    if (revision === loadRevision)
      listError.value = errorText(error)
  }
  finally {
    if (revision === loadRevision)
      loading.value = false
  }
}

watch(visible, async (open) => {
  if (!open) {
    loadRevision++
    return
  }
  draft.value = getAndroidVpnAppSettings()
  search.value = ''
  apps.value = []
  loaded.value = false
  applyError.value = ''
  savedStatus.value = undefined
  canRetry.value = false
  await loadApps()
  const status = await get_vpn_status().catch(() => null)
  if (visible.value && status?.errorMsg && !saving.value) {
    applyError.value = errorText(status.errorMsg)
    canRetry.value = true
  }
})

function onVisibilityChange() {
  if (visible.value && document.visibilityState === 'visible')
    void loadApps()
}
onMounted(() => document.addEventListener('visibilitychange', onVisibilityChange))
onUnmounted(() => document.removeEventListener('visibilitychange', onVisibilityChange))

watch(draft, () => {
  savedStatus.value = undefined
  applyError.value = ''
  canRetry.value = false
}, { deep: true })

async function save() {
  if (saving.value || emptyInclude.value)
    return
  saving.value = true
  applyError.value = ''
  savedStatus.value = undefined
  canRetry.value = false
  try {
    const result = await applyMobileVpnAppSettings(draft.value)
    if (result.status === 'failed') {
      applyError.value = t('android_vpn_apps.apply_failed', { error: errorText(result.error) })
      canRetry.value = true
    }
    else {
      savedStatus.value = result.status
      canRetry.value = result.status === 'pending'
    }
    if (result.unavailablePackages.length)
      await loadApps()
  }
  catch (error) {
    applyError.value = errorText(error)
  }
  finally {
    saving.value = false
  }
}

async function retry() {
  saving.value = true
  applyError.value = ''
  try {
    await syncMobileVpnService('running')
    savedStatus.value = 'applied'
    canRetry.value = false
  }
  catch (error) {
    applyError.value = t('android_vpn_apps.apply_failed', { error: errorText(error) })
  }
  finally {
    saving.value = false
  }
}
</script>

<template>
  <Dialog
    v-model:visible="visible"
    modal
    :closable="!saving"
    :close-on-escape="!saving"
    :header="t('android_vpn_apps.title')"
    :style="{ width: 'min(34rem, calc(100vw - 2rem))' }"
  >
    <div class="flex flex-col gap-3">
      <p>{{ t('android_vpn_apps.scope') }}</p>
      <fieldset class="flex flex-col gap-2" :disabled="saving">
        <legend class="mb-2 font-medium">{{ t('android_vpn_apps.mode') }}</legend>
        <label v-for="mode in modes" :key="mode" class="flex items-center gap-2">
          <input v-model="draft.mode" type="radio" name="android-vpn-app-mode" :value="mode" />
          {{ t('android_vpn_apps.' + mode) }}
        </label>
      </fieldset>

      <small v-if="draft.mode !== 'standard'" class="p-text-secondary">{{ t('android_vpn_apps.full_ipv4_help') }}</small>

      <template v-if="draft.mode === 'include' || draft.mode === 'exclude'">
        <InputText v-model="search" :placeholder="t('android_vpn_apps.search')" :aria-label="t('android_vpn_apps.search')" />
        <small class="p-text-secondary">{{ t('android_vpn_apps.visible_packages') }}</small>
        <Message v-if="listError" severity="error" :closable="false">{{ listError }}</Message>
        <Button v-if="listError" severity="secondary" :label="t('client.retry')" :disabled="loading" @click="loadApps" />
        <small v-if="loading" role="status">{{ t('android_vpn_apps.loading') }}</small>
        <div v-else class="flex max-h-56 flex-col gap-2 overflow-y-auto">
          <small v-if="!groups.length && !listError">{{ t('android_vpn_apps.no_results') }}</small>
          <label v-for="members in groups" :key="members[0].uid" class="flex items-start gap-2">
            <input
              type="checkbox"
              class="mt-1"
              :checked="selected(members)"
              :disabled="saving"
              @change="setSelected(members, ($event.target as HTMLInputElement).checked)"
            />
            <span class="min-w-0 flex flex-col">
              <span class="break-words">{{ members.map(app => app.label).join(', ') }}</span>
              <small class="break-all p-text-secondary">{{ members.map(app => app.packageName).join(', ') }}</small>
              <small v-if="members.length > 1" class="p-text-secondary">{{ t('android_vpn_apps.shared_uid') }}</small>
            </span>
          </label>
        </div>
        <div v-if="missingPackages.length">
          <small class="p-text-secondary">{{ t('android_vpn_apps.unavailable') }}</small>
          <div v-for="name in missingPackages" :key="name" class="flex items-center justify-between gap-2">
            <small class="break-all">{{ name }}</small>
            <Button
              text
              size="small"
              severity="secondary"
              :label="t('android_vpn_apps.remove')"
              :disabled="saving"
              @click="draft.packages = draft.packages.filter(value => value !== name)"
            />
          </div>
        </div>
        <Message v-if="emptyInclude" severity="warn" :closable="false">{{ t('android_vpn_apps.empty_include') }}</Message>
      </template>

      <Message v-if="applyError" severity="error" :closable="false">{{ applyError }}</Message>
      <Message v-else-if="savedStatus" severity="info" :closable="false">{{ t('android_vpn_apps.' + savedStatus) }}</Message>
    </div>
    <template #footer>
      <Button text :label="t('web.common.cancel')" :disabled="saving" @click="visible = false" />
      <Button v-if="canRetry" severity="secondary" :label="t('client.retry')" :disabled="saving" @click="retry" />
      <Button :label="t('web.common.save')" :disabled="emptyInclude" :loading="saving" @click="save" />
    </template>
  </Dialog>
</template>
