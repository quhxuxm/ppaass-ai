import { defineConfig, loadEnv } from 'vite'
import vue from '@vitejs/plugin-vue'

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  const apiTarget =
    env.PPAASS_PROXY_REGISTRY_API_TARGET ?? 'http://127.0.0.1:8787'

  return {
    plugins: [vue()],
    build: {
      rolldownOptions: {
        output: {
          codeSplitting: {
            includeDependenciesRecursively: false,
            groups: [
              { name: 'primeuix', test: /[\\/]node_modules[\\/]@primeuix[\\/]/ },
              {
                name: 'primevue-table',
                test: /[\\/]primevue[\\/]datatable[\\/]/,
                priority: 10,
              },
              { name: 'primevue', test: /[\\/]node_modules[\\/](primevue|@primevue)[\\/]/ },
              { name: 'vue', test: /[\\/]node_modules[\\/](vue|@vue)[\\/]/ },
            ],
          },
        },
      },
    },
    server: {
      host: '127.0.0.1',
      port: 5173,
      proxy: {
        '/api': {
          target: apiTarget,
          changeOrigin: true,
        },
        '/healthz': {
          target: apiTarget,
          changeOrigin: true,
        },
      },
    },
  }
})
