import path from "node:path";
import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    alias: {
      "cloudflare:workers": path.resolve(
        import.meta.dirname,
        "test/shims/cloudflare-workers.ts",
      ),
    },
  },
  test: {
    environment: "node",
    include: ["test/**/*.test.ts"],
    clearMocks: true,
    restoreMocks: true,
    server: {
      deps: {
        inline: [/@cloudflare\/containers/, /@cloudflare\/sandbox/],
      },
    },
  },
});
