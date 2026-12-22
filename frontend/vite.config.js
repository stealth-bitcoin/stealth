import { readFileSync, readdirSync } from 'node:fs'
import { posix } from 'node:path'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// The fonts are under the SIL OFL 1.1, which asks that every copy carry the
// license: the build writes the license of each family next to the font files.
function fontLicenses() {
  let assetsDir
  return {
    name: 'font-licenses',
    apply: 'build',
    configResolved(config) {
      assetsDir = config.build.assetsDir
    },
    generateBundle() {
      const fonts = new URL('./src/assets/fonts/', import.meta.url)
      for (const name of readdirSync(fonts).filter((file) => file.endsWith('-OFL.txt'))) {
        this.emitFile({
          type: 'asset',
          fileName: posix.join(assetsDir, name),
          source: readFileSync(new URL(name, fonts)),
        })
      }
    },
  }
}

export default defineConfig({
  plugins: [react(), fontLicenses()],
  server: {
    proxy: {
      '/api': 'http://localhost:20899'
    }
  }
})
