import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // Isolated Docker/Chromium fixtures can overlap across parallel test files.
    testTimeout: 30_000,
  },
});
