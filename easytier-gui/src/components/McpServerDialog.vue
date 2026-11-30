<script setup lang="ts">
import { invoke } from '@tauri-apps/api/core'
import { writeText } from '@tauri-apps/plugin-clipboard-manager'
import { useToast } from 'primevue'

interface ServerStatus {
  enabled: boolean
  port: number
  url: string | null
  token: string | null
}

defineProps<{ remoteMode: boolean }>()
const visible = defineModel<boolean>('visible', { required: true })
const { t } = useI18n()
const toast = useToast()
const server = ref<ServerStatus | null>(null)
const switchChecked = ref(false)
const port = ref<number | null>(null)
const busy = ref(false)
const error = ref('')
const tokenVisible = ref(false)

async function refresh() {
  if (busy.value)
    return

  tokenVisible.value = false
  error.value = ''
  busy.value = true
  try {
    const status = await invoke<ServerStatus>('get_mcp_server_status')
    server.value = status
    switchChecked.value = status.enabled
    if (status.enabled || port.value === null)
      port.value = status.port
  } catch (cause) {
    server.value = null
    error.value = String(cause)
  } finally {
    busy.value = false
  }
}

async function setEnabled(enabled: boolean) {
  if (busy.value || enabled === server.value?.enabled)
    return

  const selectedPort = port.value
  if (enabled && (selectedPort === null || !Number.isInteger(selectedPort) || selectedPort < 1 || selectedPort > 65535)) {
    error.value = t('mcp_server.invalid_port')
    await nextTick()
    switchChecked.value = false
    return
  }

  error.value = ''
  busy.value = true
  try {
    server.value = await invoke<ServerStatus>('set_mcp_server', {
      enabled,
      port: enabled ? selectedPort : null,
    })
    tokenVisible.value = false
  } catch (cause) {
    error.value = String(cause)
  } finally {
    switchChecked.value = server.value?.enabled ?? false
    busy.value = false
  }
}

async function copy(value: string) {
  error.value = ''
  try {
    await writeText(value)
    toast.add({ severity: 'success', summary: t('mcp_server.copied'), life: 1800 })
  } catch (cause) {
    error.value = String(cause)
  }
}
</script>

<template>
  <Dialog v-model:visible="visible" modal :header="t('mcp_server.title')"
    :style="{ width: 'min(36rem, calc(100vw - 2rem))' }" @show="refresh" @hide="tokenVisible = false">
    <div class="flex flex-col gap-4">
      <Message v-if="error" severity="error" :closable="false">
        {{ error }}
      </Message>
      <Button v-if="!server && !busy" :label="t('client.retry')" @click="refresh" />
      <span v-if="busy && !server" role="status">{{ t('mcp_server.loading') }}</span>
      <template v-if="server">
        <div class="flex items-center justify-between gap-4">
          <div class="flex flex-col gap-1">
            <label for="mcp-enabled" class="font-medium">{{ t('mcp_server.enable') }}</label>
            <small class="p-text-secondary">{{ t('mcp_server.session') }}</small>
          </div>
          <ToggleSwitch v-model="switchChecked" input-id="mcp-enabled" :disabled="busy"
            @update:model-value="setEnabled" />
        </div>

        <div class="flex flex-col gap-2">
          <label for="mcp-port">{{ t('mcp_server.port') }}</label>
          <InputNumber v-model="port" input-id="mcp-port" :use-grouping="false" :min="1" :max="65535"
            :disabled="busy || server.enabled" />
        </div>

        <Message v-if="remoteMode" severity="info" :closable="false">
          {{ t('mcp_server.local_modes') }}
        </Message>

        <div v-if="server.url" class="flex flex-col gap-2">
          <label for="mcp-url">{{ t('mcp_server.url') }}</label>
          <div class="flex gap-2">
            <InputText id="mcp-url" class="min-w-0 flex-1" :model-value="server.url" readonly />
            <Button icon="pi pi-copy" :aria-label="t('mcp_server.copy_url')" severity="secondary"
              :disabled="busy" @click="copy(server.url)" />
          </div>
        </div>

        <div v-if="server.token" class="flex flex-col gap-2">
          <label for="mcp-token">{{ t('mcp_server.token') }}</label>
          <div class="flex gap-2">
            <InputText id="mcp-token" class="min-w-0 flex-1" :model-value="server.token" readonly
              :type="tokenVisible ? 'text' : 'password'" autocomplete="off" spellcheck="false" />
            <Button :icon="tokenVisible ? 'pi pi-eye-slash' : 'pi pi-eye'" severity="secondary"
              :aria-label="t(tokenVisible ? 'mcp_server.hide_token' : 'mcp_server.show_token')"
              :disabled="busy" @click="tokenVisible = !tokenVisible" />
            <Button icon="pi pi-copy" :aria-label="t('mcp_server.copy_token')" severity="secondary"
              :disabled="busy" @click="copy(server.token)" />
          </div>
        </div>
        <small v-else-if="server.enabled" class="p-text-secondary">{{ t('mcp_server.launch_token') }}</small>
      </template>
    </div>
  </Dialog>
</template>
