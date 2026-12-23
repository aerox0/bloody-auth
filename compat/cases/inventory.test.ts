import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  collectExports,
  collectOptionRows,
  collectSecurityTestRows,
  diffInventory,
  inventory,
} from "../harness/inventory.js";
import type { Inventory } from "../harness/inventory.js";

const compatRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const contractPath = resolve(compatRoot, "contracts/1.7.31.json");
const cloneRoot = "../../better-auth";

describe("versioned contract inventory", () => {
  it("keeps hidden operations", async () => {
    const x = await inventory(cloneRoot);
    const missing = structuredClone(x);
    missing.rows = missing.rows.filter(
      (row) => !(row.feature === "core" && row.operation === "setPassword"),
    );

    expect([x.paths.length, x.http.length, x.social.length, x.presets.length]).toEqual([
      30, 32, 36, 10,
    ]);
    expect(diffInventory(missing, x).join(" ")).toContain("setPassword");
  });

  it("merges duplicate option declarations without splitting union type text", async () => {
    const x = await inventory(cloneRoot);
    const typeOf = (operation: string) =>
      x.rows.find((row) => row.operation === operation)?.schema.type;

    expect(typeOf("options.database.casing")).toBe('"snake" | "camel"');
    expect(typeOf("options.database.debugLogs.count")).toBe(
      "boolean | undefined",
    );
    expect(typeOf("options.database.debugLogs.logCondition")).toBe(
      "(() => boolean) | undefined",
    );
  });

  it("regenerates the saved contract deterministically", async () => {
    const savedText = await readFile(contractPath, "utf8");
    const saved = JSON.parse(savedText) as Inventory;
    const actual = await inventory(cloneRoot);

    expect(diffInventory(saved, actual)).toEqual([]);
    expect(`${JSON.stringify(actual, null, 2)}\n`).toBe(savedText);
    expect(`${JSON.stringify(await inventory(cloneRoot), null, 2)}\n`).toBe(
      savedText,
    );
  });

  it("tracks every server-only operation named by upstream security tests", async () => {
    const x = await inventory(cloneRoot);
    const hidden = x.rows.filter((row) => row.visibility === "server-only");
    const operations = hidden.map((row) => row.operation);

    for (const operation of [
      "setPassword",
      "addMember",
      "viewBackupCodes",
      "generateTOTP",
      "createVerificationOTP",
      "getVerificationOTP",
      "signJWT",
      "verifyJWT",
    ]) {
      expect(operations).toContain(operation);
    }
    expect(hidden.every((row) => row.mode === "library")).toBe(true);
  });

  it("records provenance, activation, schema, errors and uncovered status for every row", async () => {
    const x = await inventory(cloneRoot);
    const keys = new Set<string>();

    expect(x.rows.length).toBeGreaterThan(0);
    for (const row of x.rows) {
      expect(row.source).toMatch(/^packages\//);
      expect(row.activation.length).toBeGreaterThan(0);
      expect(row.schema).toBeTypeOf("object");
      expect(Array.isArray(row.publicErrors)).toBe(true);
      expect(row.status).toBe("uncovered");
      keys.add(
        [row.feature, row.operation, row.visibility, row.method, row.path, row.mode].join(
          "\u0000",
        ),
      );
    }
    expect(keys.size).toBe(x.rows.length);
  });

  it("inventories companion package subpath and client exports", async () => {
    const x = await inventory(cloneRoot);
    const exports = x.rows.filter((row) => row.mode === "package-export");

    for (const [feature, operation] of [
      ["api-key", "apiKeyClient"],
      ["electron", "electronClient"],
      ["expo", "expoClient"],
      ["i18n", "i18nClient"],
      ["oauth-provider", "oauthProviderClient"],
      ["passkey", "passkeyClient"],
      ["sso", "ssoClient"],
      ["stripe", "stripeClient"],
    ] as const) {
      const row = exports.find(
        (candidate) =>
          candidate.feature === feature && candidate.operation === operation,
      );
      expect(row, `${feature}:${operation}`).toBeDefined();
      expect(row?.path).toBe("./client");
      expect(row?.activation).toContain("./client");
      expect(row?.source).toMatch(/\/client\.ts$/);
    }

    const subpaths = new Set(
      x.rows
        .filter((row) => row.mode === "package-subpath")
        .map((row) => `${row.feature}:${row.operation}`),
    );
    for (const subpath of [
      "api-key:./types",
      "cimd:./node",
      "oauth-provider:./resource-client",
      "electron:./storage",
      "i18n:./locales",
    ]) {
      expect(subpaths.has(subpath), subpath).toBe(true);
    }

    const apiKeyClient = exports.find(
      (row) => row.feature === "api-key" && row.operation === "apiKeyClient",
    );
    if (!apiKeyClient) throw new Error("apiKeyClient export missing");
    const missing = structuredClone(x);
    missing.rows = missing.rows.filter(
      (row) =>
        !(
          row.feature === "api-key" &&
          row.operation === "apiKeyClient" &&
          row.path === "./client"
        ),
    );
    expect(diffInventory(missing, x).join(" ")).toContain("apiKeyClient");
  });

  it("resolves helper and middleware public errors", async () => {
    const x = await inventory(cloneRoot);
    const setPassword = x.rows.find(
      (row) => row.feature === "core" && row.operation === "setPassword",
    );
    expect(setPassword?.publicErrors).toEqual(
      expect.arrayContaining([
        "PASSWORD_ALREADY_SET",
        "PASSWORD_TOO_SHORT",
        "PASSWORD_TOO_LONG",
        "UNAUTHORIZED",
      ]),
    );

    const verifyApiKey = x.rows.find(
      (row) => row.feature === "api-key" && row.operation === "verifyApiKey",
    );
    expect(verifyApiKey?.publicErrors).toEqual(
      expect.arrayContaining([
        "INVALID_API_KEY",
        "KEY_NOT_FOUND",
        "KEY_DISABLED",
        "KEY_EXPIRED",
        "USAGE_EXCEEDED",
        "FAILED_TO_UPDATE_API_KEY",
        "RATE_LIMITED",
        "NO_DEFAULT_API_KEY_CONFIGURATION_FOUND",
      ]),
    );

    const listSessions = x.rows.find(
      (row) =>
        row.feature === "core" &&
        row.operation === "listSessions" &&
        row.method === "GET",
    );
    expect(listSessions?.publicErrors).toEqual(
      expect.arrayContaining(["SESSION_NOT_FRESH", "UNAUTHORIZED"]),
    );
  });

  it("walks imported option types and fails on unresolved type and export targets", async () => {
    const x = await inventory(cloneRoot);
    const options = x.rows.filter((row) => row.mode === "option");
    const operations = new Set(options.map((row) => row.operation));
    for (const operation of [
      "options.secondaryStorage.get",
      "options.secondaryStorage.getAndDelete",
      "options.secondaryStorage.set",
      "options.secondaryStorage.delete",
      "options.logger.disabled",
      "options.logger.level",
    ]) {
      expect(operations.has(operation), operation).toBe(true);
    }

    const root = await mkdtemp(join("/tmp/opencode", "inventory-targets-"));
    try {
      await writeFile(join(root, "a.ts"), 'export * from "./missing";\n');
      await expect(collectExports(join(root, "a.ts"), root)).rejects.toThrow(
        /Unresolved export \* target \.\/missing.*a\.ts:1/,
      );

      await mkdir(join(root, "packages/core/src/types"), { recursive: true });
      await writeFile(
        join(root, "packages/core/src/types/init-options.ts"),
        "export type BetterAuthOptions = {\n  broken?: MissingType;\n};\n",
      );
      await expect(collectOptionRows(root)).rejects.toThrow(
        /Unresolved option type reference MissingType.*init-options\.ts:2/,
      );
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("tracks checkpoint security tests and fails when a required test is absent", async () => {
    const x = await inventory(cloneRoot);
    const sources = new Set(
      x.rows
        .filter((row) => row.mode === "security-test")
        .map((row) => row.source),
    );
    for (const required of [
      "packages/better-auth/src/cookies/cookies.test.ts",
      "packages/better-auth/src/crypto/password.test.ts",
      "packages/better-auth/src/crypto/secret-rotation.test.ts",
      "packages/better-auth/src/oauth2/state.test.ts",
      "packages/better-auth/src/api/routes/password.test.ts",
    ]) {
      expect(sources.has(required), required).toBe(true);
    }

    const root = await mkdtemp(join("/tmp/opencode", "inventory-security-"));
    try {
      await expect(collectSecurityTestRows(root)).rejects.toThrow(
        /Required checkpoint security test missing/,
      );
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("rejects a root that is not the pinned checkout", async () => {
    await expect(inventory("../../better-auth/packages")).rejects.toThrow(
      /Not a checkout root/,
    );
  });

  it("reports changed and added rows as well as removed rows", async () => {
    const x = await inventory(cloneRoot);
    const changed = structuredClone(x);
    const target = changed.rows.find(
      (row) => row.operation === "getSession" && row.method === "GET",
    );
    if (!target) throw new Error("getSession GET row missing");
    target.activation = "changed-activation";

    const changedDiff = diffInventory(x, changed).join("\n");
    expect(changedDiff).toContain("getSession");
    expect(changedDiff).toContain("activation");

    const added = structuredClone(x);
    added.rows.push({
      ...target,
      operation: "extraOperation",
      mode: "extra",
      activation: "extra-activation",
    });
    expect(diffInventory(x, added).join(" ")).toContain("extraOperation");
  });
});
