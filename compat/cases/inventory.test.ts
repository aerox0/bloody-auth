import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { diffInventory, inventory } from "../harness/inventory.js";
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
