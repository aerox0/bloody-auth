import { createRequire } from "node:module";
import { realpath } from "node:fs/promises";
import { dirname, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { describe, expect, it } from "bun:test";
import {
  pin,
  resolveCompatSdkEntry,
  validatePin,
} from "../harness/reference.js";

const compatRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const cloneRoot = resolve(compatRoot, "../../better-auth");

describe("pinned Better Auth reference", () => {
  it("rejects a same-version fork", async () => {
    const p = await pin("../../better-auth");
    expect(p.version).toBe("1.7.31");
    expect(() => validatePin({ ...p, commit: "0".repeat(40) })).toThrow();
  });

  it("reports the pinned clone, lockfile, runtime and SDK", async () => {
    const p = await pin("../../better-auth");
    expect(p).toEqual({
      commit: "4428f08025f4183537a6c29fc924d994a9f974a1",
      version: "1.7.31",
      lockfileSha256:
        "438ac013c7b69588b8db05c9d12544c7fbd0d30e92cb45fc6694895a1eef6c37",
      nodeVersion: process.version,
      sdkVersion: "1.7.31",
    });
    expect(() => validatePin(p)).not.toThrow();
  });

  it.each([
    ["commit", { commit: "0".repeat(40) }],
    ["version", { version: "1.7.30" }],
    [
      "lockfile SHA-256",
      { lockfileSha256: "0".repeat(64) },
    ],
    ["Node version", { nodeVersion: "v24.0.0" }],
    ["SDK version", { sdkVersion: "1.7.30" }],
  ])("rejects drift in the pinned %s", async (_field, drift) => {
    const p = await pin("../../better-auth");
    expect(() => validatePin({ ...p, ...drift })).toThrow();
  });

  it("resolves the independent SDK inside compat/node_modules/better-auth", async () => {
    const entry = await resolveCompatSdkEntry("better-auth");
    const realEntry = await realpath(entry);
    const realPackage = await realpath(
      resolve(compatRoot, "node_modules/better-auth"),
    );
    expect(realEntry.startsWith(`${realPackage}${sep}`)).toBe(true);
    expect(realPackage.startsWith(`${await realpath(compatRoot)}${sep}`)).toBe(
      true,
    );
  });

  it("imports the server from the clone and the SDK from compat", async () => {
    validatePin(await pin("../../better-auth"));

    const serverEntry = createRequire(
      resolve(cloneRoot, "packages/better-auth/package.json"),
    ).resolve("better-auth");
    const sdkEntry = createRequire(resolve(compatRoot, "package.json")).resolve(
      "better-auth/client",
    );

    const server = await import(pathToFileURL(serverEntry).href);
    const sdk = await import(pathToFileURL(sdkEntry).href);
    expect(typeof server.betterAuth).toBe("function");
    expect(typeof sdk.createAuthClient).toBe("function");

    const serverPath = await realpath(serverEntry);
    const sdkPath = await realpath(sdkEntry);
    const serverPackage = await realpath(
      resolve(cloneRoot, "packages/better-auth"),
    );
    const sdkPackage = await realpath(resolve(compatRoot, "node_modules/better-auth"));
    expect(serverPath.startsWith(`${serverPackage}${sep}`)).toBe(true);
    expect(sdkPath.startsWith(`${sdkPackage}${sep}`)).toBe(true);
    expect(serverPath).not.toBe(sdkPath);
    expect(serverPackage).not.toBe(sdkPackage);
  });
});
