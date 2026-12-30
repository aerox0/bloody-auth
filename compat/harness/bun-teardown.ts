import { afterAll } from "vitest";
import { closeDatabaseFixture } from "./database.js";

// Ensure every compat test file tears down its per-file reference worker pool,
// live peers, and PostgreSQL admin pool under `bun test --parallel` (--isolate),
// even when a test file does not register an explicit `afterAll(closeDatabaseFixture)`.
afterAll(async () => {
  await closeDatabaseFixture();
});
