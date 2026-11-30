import AutoImport from 'unplugin-auto-import/vite'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  plugins: [
    AutoImport({
      imports: ['vue', 'pinia', 'vue-i18n'],
      dirs: ['src/composables', 'src/stores'],
      dts: false,
    }),
  ],
  test: {
    fileParallelism: false,
  },
})
