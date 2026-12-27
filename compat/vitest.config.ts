import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    globalSetup: ["./harness/global-setup.ts"],
    // Bounded worker count for this 8-CPU host; explicit --maxWorkers=N still
    // overrides this default. Pairings are additionally bounded inside the
    // harness via BLOODY_PAIR_CONCURRENCY (default 4).
    maxWorkers: 4,
    // Under concurrent pairings/child hosts, slow crypto and fixture tests can
    // exceed the 30s default without indicating a hang; scenario timeouts stay
    // explicit (120s control / 480s all-pairing).
    testTimeout: 120_000,
    hookTimeout: 120_000,
  },
});
