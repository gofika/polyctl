// The site of polyctl at https://polyctl.top, on Workers Static Assets.
// build.mjs writes dist/, which vite.config.js publishes. Every address is a
// file that is the same for every visitor, so a request costs no Worker call;
// src/worker.js only answers the addresses that have no file.
import { bindings, defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "polyctl-site",
    compatibilityDate: "2026-12-01",
    entrypoint: "src/worker.js",
    env: { ASSETS: bindings.assets() },
    assets: {
      htmlHandling: "auto-trailing-slash",
      // The Worker sends the 404 page: "404-page" would send it with the cache rules of _headers.
      notFoundHandling: "none",
    },
    domains: ["polyctl.top"],
    workersDev: false,
    previewUrls: false,
  },
});
