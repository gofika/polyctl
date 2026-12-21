// The pages are built by build.mjs into dist/; Vite only publishes them as static assets.
import { cloudflare } from "@cloudflare/vite-plugin";
import { defineConfig } from "vite";

export default defineConfig({
  publicDir: "dist",
  build: { outDir: ".cloudflare/vite" },
  plugins: [cloudflare()],
});
