import {
  ensureAdminTool,
  ensureAllProbes,
  ensureBloodHosts,
  ensureSchemaTool,
  ensureTypesTool,
} from "./probes.js";

async function main(): Promise<void> {
  await ensureBloodHosts();
  await ensureAllProbes();
  await ensureSchemaTool();
  await ensureTypesTool();
  await ensureAdminTool();
  console.log("Prebuilt all Blood hosts, probes, and CLI tools.");
}

await main();
