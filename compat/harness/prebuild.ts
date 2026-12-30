import {
  ensureAdminTool,
  ensureAllProbes,
  ensureAwslcConsumerServer,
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
  await ensureAwslcConsumerServer();
  console.log("Prebuilt all Blood hosts, probes, CLI tools, and AWS-LC DI consumer.");
}

await main();
