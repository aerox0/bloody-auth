import { afterAll } from "bun:test";
import { closeDatabaseFixture } from "./database.js";

// Ensure every Bun worker (including persistent non-isolated multi-file
// workers) tears down its reference worker pool, live peers, shared Chromium
// browser, and PostgreSQL admin pool once all assigned files finish.
afterAll(async () => {
  await closeDatabaseFixture({ force: true });
});
