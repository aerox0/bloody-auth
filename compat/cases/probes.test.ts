import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { expect, it } from "vitest";
import { ensureProbe, probeFingerprint } from "../harness/probes.js";

const execFileAsync = promisify(execFile);
const compatRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const tsxCli = resolve(compatRoot, "node_modules/tsx/dist/cli.mjs");
const probesModule = resolve(compatRoot, "harness/probes.ts");

it(
  "builds a missing probe, rebuilds stale probes and serializes concurrent builds",
  { timeout: 120_000 },
  async () => {
    const directory = await mkdtemp("/tmp/opencode/probe-bootstrap-");
    try {
      const output = join(directory, "transport");
      const stamp = join(directory, "transport.stamp.json");
      const builtPath = await ensureProbe("transport", {
        outputPath: output,
        stampPath: stamp,
      });
      expect(builtPath).toBe(output);
      const built = await readFile(output);
      expect(built.length).toBeGreaterThan(0);
      const fingerprint = await probeFingerprint("transport");
      const firstStamp = JSON.parse(await readFile(stamp, "utf8")) as {
        fingerprint: string;
        outputSha256: string;
      };
      expect(firstStamp.fingerprint).toBe(fingerprint);

      // A stale binary with a matching source stamp is detected by the output hash.
      await writeFile(output, "stale-probe-binary", "utf8");
      await ensureProbe("transport", { outputPath: output, stampPath: stamp });
      const rebuilt = await readFile(output);
      expect(rebuilt.length).toBeGreaterThan(1000);
      expect(rebuilt.toString("utf8")).not.toContain("stale-probe-binary");

      // A stale source/toolchain stamp is detected even when the binary still exists.
      const currentStamp = JSON.parse(await readFile(stamp, "utf8")) as {
        fingerprint: string;
        outputSha256: string;
      };
      await writeFile(
        stamp,
        `${JSON.stringify({ ...currentStamp, fingerprint: "0".repeat(64) })}\n`,
        "utf8",
      );
      await ensureProbe("transport", { outputPath: output, stampPath: stamp });
      const fingerprintRebuilt = await readFile(output);
      expect(fingerprintRebuilt.length).toBeGreaterThan(1000);
      const finalStamp = JSON.parse(await readFile(stamp, "utf8")) as {
        fingerprint: string;
        outputSha256: string;
      };
      expect(finalStamp.fingerprint).toBe(fingerprint);
      expect(finalStamp.outputSha256).not.toBe("0".repeat(64));

      const concurrentOutput = join(directory, "concurrent-transport");
      const concurrentStamp = join(directory, "concurrent-transport.stamp.json");
      const script = join(directory, "ensure.mts");
      await writeFile(
        script,
        [
          `import { ensureProbe } from ${JSON.stringify(pathToFileURL(probesModule).href)};`,
          "const [outputPath, stampPath] = process.argv.slice(2);",
          "if (!outputPath || !stampPath) throw new Error('missing probe paths');",
          "await ensureProbe('transport', { outputPath, stampPath });",
          "",
        ].join("\n"),
        "utf8",
      );
      const isBun = typeof process.versions.bun === "string";
      const workerArgs = isBun
        ? ["--smol", script, concurrentOutput, concurrentStamp]
        : [tsxCli, script, concurrentOutput, concurrentStamp];
      await Promise.all([
        execFileAsync(process.execPath, workerArgs, {
          cwd: compatRoot,
          encoding: "utf8",
          timeout: 120_000,
        }),
        execFileAsync(process.execPath, workerArgs, {
          cwd: compatRoot,
          encoding: "utf8",
          timeout: 120_000,
        }),
      ]);
      const concurrentBytes = await readFile(concurrentOutput);
      expect(concurrentBytes.length).toBeGreaterThan(1000);
      const concurrentStampText = JSON.parse(
        await readFile(concurrentStamp, "utf8"),
      ) as { fingerprint: string };
      expect(concurrentStampText.fingerprint).toBe(fingerprint);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);
