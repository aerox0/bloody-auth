import {
  ensureAdminTool,
  ensureAllProbes,
  ensureAwslcConsumerServer,
  ensureBloodProbe,
  ensureBloodServer,
  ensureSchemaTool,
  ensureTypesTool,
} from "./probes.js";

type PrebuildGroup = "all" | "server" | "probe" | "tools";

function parseGroup(argv: readonly string[]): PrebuildGroup {
  for (const arg of argv) {
    if (arg.startsWith("--only=")) {
      const value = arg.slice("--only=".length);
      if (
        value === "all" ||
        value === "server" ||
        value === "probe" ||
        value === "tools"
      ) {
        return value;
      }
      throw new Error(`Unsupported --only value: ${value}`);
    }
  }
  return "all";
}

async function timed<T>(label: string, run: () => Promise<T>): Promise<T> {
  const start = Date.now();
  console.log(`[prebuild] starting ${label}...`);
  const result = await run();
  const elapsed = ((Date.now() - start) / 1000).toFixed(1);
  console.log(`[prebuild] finished ${label} in ${elapsed}s`);
  return result;
}

async function main(): Promise<void> {
  const group = parseGroup(process.argv.slice(2));
  if (group === "all" || group === "server") {
    await timed("bloody-auth server", () => ensureBloodServer());
  }
  if (group === "all" || group === "probe") {
    await timed("bloody-auth probe host", () => ensureBloodProbe());
  }
  if (group === "all" || group === "tools") {
    await timed("auxiliary probes (transport, formats, schema-probe)", () =>
      ensureAllProbes(),
    );
    await timed("bloody-auth-schema CLI", () => ensureSchemaTool());
    await timed("bloody-auth-types CLI", () => ensureTypesTool());
    await timed("bloody-auth-admin CLI", () => ensureAdminTool());
    await timed("awslc-consumer DI server", () => ensureAwslcConsumerServer());
  }
  console.log(`[prebuild] completed group=${group}`);
}

await main();
