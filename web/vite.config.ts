/// <reference types="vitest/config" />
import { writeFileSync } from "node:fs"
import path from "node:path"
import tailwindcss from "@tailwindcss/vite"
import react from "@vitejs/plugin-react"
import { defineConfig, type Plugin } from "vite"

// web/embed.go embeds web/dist, and go:embed fails on a missing or empty
// directory. The repository therefore tracks web/dist/.keep (everything else
// in dist is ignored); the build empties dist, so it is written back here,
// byte for byte, to leave the working tree clean.
function keepFile(): Plugin {
  return {
    name: "scalemail-keep-dist",
    apply: "build",
    closeBundle() {
      writeFileSync(
        path.resolve(import.meta.dirname, "dist/.keep"),
        "Tracked so that go:embed finds web/dist on a fresh checkout. Built by `pnpm build`.\n"
      )
    },
  }
}

// The gateway serves the built UI under a strict Content-Security-Policy
// ('self' only, nothing inline), so the build must not inline scripts,
// styles or fonts as data: URLs.
export default defineConfig({
  plugins: [react(), tailwindcss(), keepFile()],
  resolve: {
    alias: { "@": path.resolve(import.meta.dirname, "src") },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    assetsInlineLimit: 0,
    sourcemap: false,
    // The shared chunk (React, Base UI, TanStack Query, the router, i18next
    // and the bundled texts of every language) is about 655 kB, 210 kB
    // gzipped, served from loopback; pages and the charts library load on
    // demand.
    chunkSizeWarningLimit: 700,
  },
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      // changeOrigin stays false: the gateway refuses state-changing
      // requests whose Origin does not match Host, and accepts only an IP
      // address or localhost as Host.
      "/api": { target: process.env.SCALEMAIL_API ?? "http://127.0.0.1:8080", changeOrigin: false },
    },
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test/setup.ts"],
    include: ["src/**/*.test.{ts,tsx}"],
  },
})
