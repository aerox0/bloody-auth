import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { Pool } from "pg";
import { afterAll, describe, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import {
  referenceAuthOptions,
  referenceProfile,
  type Profile,
} from "../harness/profile.js";
import { ensureBloodHosts } from "../harness/probes.js";
import { record } from "../harness/trace.js";
import {
  CLAIMS_CUSTOM_SALT,
  claimsProfile,
  claimsDisableCleanupProfile,
  claimsIdentifierProfile,
  VERIFICATION_CREATE_AFTER_HOOK,
  VERIFICATION_DELETE_AFTER_HOOK,
  VERIFICATION_VETO_CREATE_VALUE,
  VERIFICATION_VETO_DELETE_VALUE,
} from "../profiles/claims.js";

afterAll(async () => {
  await closeDatabaseFixture();
});

type VerificationView = {
  id: string;
  expiresAt: string;
  createdAt: string;
  updatedAt: string;
};

type VerificationTable = {
  schema: string;
  table: string;
  id: string;
  identifier: string;
  value: string;
  expiresAt: string;
  createdAt: string;
  updatedAt: string;
  internal?: { column: string; defaultValue: string };
};

type VerificationRowInput = {
  id: string;
  identifier: string;
  value: string;
  expiresAt: string;
  createdAt: string;
  updatedAt: string;
};

function quoteIdent(name: string): string {
  return `"${name.replaceAll('"', '""')}"`;
}

function qualified(schema: string, table: string): string {
  return `${quoteIdent(schema)}.${quoteIdent(table)}`;
}

function verificationTable(profile: Profile): VerificationTable {
  const options = profile.options as Record<string, unknown>;
  const raw = (options.verification ?? {}) as Record<string, unknown>;
  const table = typeof raw.modelName === "string" ? raw.modelName : "verification";
  const fields = (raw.fields ?? {}) as Record<string, string>;
  const additional = (raw.additionalFields ?? {}) as Record<
    string,
    { fieldName?: string; defaultValue?: unknown }
  >;
  const internalSpec = additional.verificationInternal;
  const internal =
    internalSpec !== undefined
      ? {
          column: internalSpec.fieldName ?? "verificationInternal",
          defaultValue:
            typeof internalSpec.defaultValue === "string"
              ? internalSpec.defaultValue
              : "",
        }
      : undefined;
  return {
    schema: profile.schema,
    table,
    id: "id",
    identifier: fields.identifier ?? "identifier",
    value: fields.value ?? "value",
    expiresAt: fields.expiresAt ?? "expiresAt",
    createdAt: fields.createdAt ?? "createdAt",
    updatedAt: fields.updatedAt ?? "updatedAt",
    ...(internal !== undefined ? { internal } : {}),
  };
}

async function insertVerificationRow(
  pool: Pool,
  table: VerificationTable,
  row: VerificationRowInput,
): Promise<void> {
  await pool.query(
    `INSERT INTO ${qualified(table.schema, table.table)}
       (${quoteIdent(table.id)}, ${quoteIdent(table.identifier)}, ${quoteIdent(table.value)},
        ${quoteIdent(table.expiresAt)}, ${quoteIdent(table.createdAt)}, ${quoteIdent(table.updatedAt)})
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [
      row.id,
      row.identifier,
      row.value,
      row.expiresAt,
      row.createdAt,
      row.updatedAt,
    ],
  );
}

async function deleteVerificationRows(
  pool: Pool,
  table: VerificationTable,
  identifier?: string,
): Promise<void> {
  if (identifier === undefined) {
    await pool.query(`DELETE FROM ${qualified(table.schema, table.table)}`);
    return;
  }
  await pool.query(
    `DELETE FROM ${qualified(table.schema, table.table)}
      WHERE ${quoteIdent(table.identifier)} = $1`,
    [identifier],
  );
}

async function countVerificationRows(
  pool: Pool,
  table: VerificationTable,
  identifier?: string,
): Promise<number> {
  const result =
    identifier === undefined
      ? await pool.query<{ n: number }>(
          `SELECT COUNT(*)::int AS n FROM ${qualified(table.schema, table.table)}`,
        )
      : await pool.query<{ n: number }>(
          `SELECT COUNT(*)::int AS n FROM ${qualified(table.schema, table.table)}
            WHERE ${quoteIdent(table.identifier)} = $1`,
          [identifier],
        );
  return result.rows[0]!.n;
}

async function storedRow(
  pool: Pool,
  table: VerificationTable,
  id: string,
): Promise<Record<string, unknown> | undefined> {
  const result = await pool.query(
    `SELECT * FROM ${qualified(table.schema, table.table)}
      WHERE ${quoteIdent(table.id)} = $1`,
    [id],
  );
  return result.rows[0] as Record<string, unknown> | undefined;
}

function asView(value: unknown): VerificationView {
  expect(value).not.toBeNull();
  expect(typeof value).toBe("object");
  const view = value as VerificationView;
  expect(Object.keys(view).sort()).toEqual([
    "createdAt",
    "expiresAt",
    "id",
    "updatedAt",
  ]);
  expect(typeof view.id).toBe("string");
  expect(typeof view.expiresAt).toBe("string");
  expect(typeof view.createdAt).toBe("string");
  expect(typeof view.updatedAt).toBe("string");
  return view;
}

async function hookEffects(
  s: Pair,
): Promise<Array<{ name: string; peer: string; data?: unknown }>> {
  const trace = await record(s);
  return trace.effects.hooks.map((hook) => ({
    name: hook.name,
    peer: hook.peer,
    ...(hook.data !== undefined ? { data: hook.data } : {}),
  }));
}

function effectRowId(hook: { data?: unknown }): string | undefined {
  if (typeof hook.data !== "object" || hook.data === null) return undefined;
  const verification = (hook.data as { verification?: unknown }).verification;
  if (typeof verification !== "object" || verification === null) return undefined;
  const id = (verification as { id?: unknown }).id;
  return typeof id === "string" ? id : undefined;
}

async function waitForHookCount(
  s: Pair,
  peer: "a" | "b",
  name: string,
  rowId: string,
  expected: number,
  timeoutMs = 2_000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const hooks = await hookEffects(s);
    const count = hooks.filter(
      (hook) =>
        hook.peer === peer &&
        hook.name === name &&
        effectRowId(hook) === rowId,
    ).length;
    if (count >= expected) return;
    if (Date.now() > deadline) {
      expect(count).toBe(expected);
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

function forbiddenValues(s: Pair): string[] {
  const values = [s.profile.keys.secret];
  const url = s.db.options.connectionString;
  if (url) {
    values.push(url);
    try {
      const parsed = new URL(url);
      if (parsed.password) values.push(parsed.password);
    } catch {
      // The fixture URL is always valid on normal runs.
    }
  }
  return values.filter((value) => value.length > 0);
}

async function expectSafeFailure(
  promise: Promise<unknown>,
  forbidden: readonly string[],
): Promise<Error> {
  const error = await promise.then(
    () => null,
    (reason: unknown) => reason,
  );
  expect(error).toBeInstanceOf(Error);
  const failure = error as Error;
  const text = `${failure.name}: ${failure.message}`;
  for (const value of forbidden) {
    expect(text).not.toContain(value);
  }
  return failure;
}

scenario("claims", async (s) => {
  const table = verificationTable(s.profile);
  const forbidden = forbiddenValues(s);
  const suffix = randomBytes(6).toString("hex");
  const now = Date.now();
  const iso = (offsetMs: number) => new Date(now + offsetMs).toISOString();
  const idFor = (label: string) => `claims-${label}-${suffix}`;
  const identifierFor = (label: string) => `claims-${label}-${suffix}`;
  const save = async (
    side: Side,
    row: VerificationRowInput,
  ): Promise<VerificationView | null> =>
    (await side.direct("saveVerification", row)) as VerificationView | null;

  try {
    // Private probe operations are never mounted on the public listener.
    for (const operation of [
      "saveVerification",
      "findVerification",
      "consumeVerification",
    ]) {
      const response = await s.a.request(`/${operation}`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: s.profile.origin,
        },
        body: JSON.stringify({}),
      });
      expect(response.status).toBe(404);
      await response.text();
    }

    // Required scenario: older valid + newest expired rows. Both sequential
    // consume calls return null, and the stale valid row cannot be revived.
    {
      const identifier = identifierFor("stale");
      const olderId = idFor("stale-older");
      const expiredId = idFor("stale-expired");
      const older = await save(s.a, {
        id: olderId,
        identifier,
        value: "synthetic-stale-older",
        expiresAt: iso(60_000),
        createdAt: iso(-120_000),
        updatedAt: iso(-120_000),
      });
      expect(older?.id).toBe(olderId);
      const expired = await save(s.b, {
        id: expiredId,
        identifier,
        value: "synthetic-stale-expired",
        expiresAt: iso(-30_000),
        createdAt: iso(-60_000),
        updatedAt: iso(-60_000),
      });
      expect(expired?.id).toBe(expiredId);
      expect(await countVerificationRows(s.db, table, identifier)).toBe(2);
      expect(
        await s.a.direct("consumeVerification", { identifier }),
      ).toBeNull();
      expect(
        await s.b.direct("consumeVerification", { identifier }),
      ).toBeNull();
      expect(await countVerificationRows(s.db, table, identifier)).toBe(0);
      await waitForHookCount(s, "a", VERIFICATION_CREATE_AFTER_HOOK, olderId, 1);
      await waitForHookCount(s, "b", VERIFICATION_CREATE_AFTER_HOOK, expiredId, 1);
    }

    // Race two readers with a fresh row: exactly one non-null winner, one
    // null, zero rows left, and delete.after fires once for the winner.
    {
      const identifier = identifierFor("race");
      const freshId = idFor("race-fresh");
      const saved = await save(s.a, {
        id: freshId,
        identifier,
        value: "synthetic-race-fresh",
        expiresAt: iso(60_000),
        createdAt: iso(-1_000),
        updatedAt: iso(-1_000),
      });
      expect(saved?.id).toBe(freshId);
      const results = await Promise.all([
        s.a.direct("consumeVerification", { identifier }),
        s.b.direct("consumeVerification", { identifier }),
      ]);
      const winners = results.filter((result) => result !== null);
      expect(winners).toHaveLength(1);
      expect(asView(winners[0]).id).toBe(freshId);
      expect(results.filter((result) => result === null)).toHaveLength(1);
      expect(await countVerificationRows(s.db, table, identifier)).toBe(0);
      await waitForHookCount(s, "a", VERIFICATION_CREATE_AFTER_HOOK, freshId, 1);
      const deleteHooks = (await hookEffects(s)).filter(
        (hook) =>
          hook.name === VERIFICATION_DELETE_AFTER_HOOK &&
          effectRowId(hook) === freshId,
      );
      expect(deleteHooks).toHaveLength(1);
    }

    // First find on s.a triggers the throttled global expired-row sweep;
    // valid rows survive, expired rows are deleted with hooks, and the
    // throttle prevents a second sweep until the interval elapses.
    {
      const validId = idFor("sweep-valid");
      const validIdentifier = identifierFor("sweep-valid");
      const expiredAId = idFor("sweep-expired-a");
      const expiredAIdentifier = identifierFor("sweep-expired-a");
      const expiredBId = idFor("sweep-expired-b");
      const expiredBIdentifier = identifierFor("sweep-expired-b");
      expect(
        (
          await save(s.a, {
            id: validId,
            identifier: validIdentifier,
            value: "synthetic-sweep-valid",
            expiresAt: iso(120_000),
            createdAt: iso(-30_000),
            updatedAt: iso(-30_000),
          })
        )?.id,
      ).toBe(validId);
      expect(
        (
          await save(s.a, {
            id: expiredAId,
            identifier: expiredAIdentifier,
            value: "synthetic-sweep-expired-a",
            expiresAt: iso(-20_000),
            createdAt: iso(-40_000),
            updatedAt: iso(-40_000),
          })
        )?.id,
      ).toBe(expiredAId);
      expect(
        (
          await save(s.a, {
            id: expiredBId,
            identifier: expiredBIdentifier,
            value: "synthetic-sweep-expired-b",
            expiresAt: iso(-10_000),
            createdAt: iso(-30_000),
            updatedAt: iso(-30_000),
          })
        )?.id,
      ).toBe(expiredBId);
      expect(
        await s.a.direct("findVerification", {
          identifier: identifierFor("sweep-missing"),
        }),
      ).toBeNull();
      expect(await countVerificationRows(s.db, table, validIdentifier)).toBe(1);
      expect(await countVerificationRows(s.db, table, expiredAIdentifier)).toBe(0);
      expect(await countVerificationRows(s.db, table, expiredBIdentifier)).toBe(0);
      await waitForHookCount(
        s,
        "a",
        VERIFICATION_DELETE_AFTER_HOOK,
        expiredAId,
        1,
      );
      await waitForHookCount(
        s,
        "a",
        VERIFICATION_DELETE_AFTER_HOOK,
        expiredBId,
        1,
      );

      // Throttled: a new expired row is not swept globally by a second find.
      const throttledId = idFor("sweep-throttled");
      const throttledIdentifier = identifierFor("sweep-throttled");
      expect(
        (
          await save(s.a, {
            id: throttledId,
            identifier: throttledIdentifier,
            value: "synthetic-sweep-throttled",
            expiresAt: iso(-5_000),
            createdAt: iso(-15_000),
            updatedAt: iso(-15_000),
          })
        )?.id,
      ).toBe(throttledId);
      expect(
        await s.a.direct("findVerification", {
          identifier: identifierFor("sweep-missing"),
        }),
      ).toBeNull();
      expect(await countVerificationRows(s.db, table, throttledIdentifier)).toBe(1);

      // A lookup that finds an expired row deletes every expired row for that
      // identifier, returns the expired row once, and never revives it.
      const throttledFound = asView(
        await s.a.direct("findVerification", { identifier: throttledIdentifier }),
      );
      expect(throttledFound.id).toBe(throttledId);
      expect(await countVerificationRows(s.db, table, throttledIdentifier)).toBe(0);
      expect(
        await s.a.direct("findVerification", { identifier: throttledIdentifier }),
      ).toBeNull();
      await waitForHookCount(
        s,
        "a",
        VERIFICATION_DELETE_AFTER_HOOK,
        throttledId,
        1,
      );
      await deleteVerificationRows(s.db, table, validIdentifier);
    }

    // Save/find/latest selection, mapped schema + additional field default,
    // sanitized views, and hook effects only for the consumed row.
    {
      const identifier = identifierFor("latest");
      const olderId = idFor("latest-older");
      const newerId = idFor("latest-newer");
      const older = asView(
        await save(s.a, {
          id: olderId,
          identifier,
          value: "synthetic-latest-older",
          expiresAt: iso(120_000),
          createdAt: iso(-20_000),
          updatedAt: iso(-20_000),
        }),
      );
      expect(older.id).toBe(olderId);
      const newer = asView(
        await save(s.b, {
          id: newerId,
          identifier,
          value: "synthetic-latest-newer",
          expiresAt: iso(120_000),
          createdAt: iso(-10_000),
          updatedAt: iso(-10_000),
        }),
      );
      expect(newer.id).toBe(newerId);
      const stored = await storedRow(s.db, table, olderId);
      expect(stored).toBeDefined();
      expect(stored?.[table.identifier]).toBe(identifier);
      expect(stored?.[table.value]).toBe("synthetic-latest-older");
      if (table.internal !== undefined) {
        expect(stored?.[table.internal.column]).toBe(table.internal.defaultValue);
      }
      const viewText = JSON.stringify(older);
      expect(viewText).not.toContain(identifier);
      expect(viewText).not.toContain("synthetic-latest-older");
      for (const value of forbidden) {
        expect(viewText).not.toContain(value);
      }
      expect(await countVerificationRows(s.db, table, identifier)).toBe(2);
      expect(asView(await s.a.direct("findVerification", { identifier })).id).toBe(
        newerId,
      );
      expect(asView(await s.b.direct("findVerification", { identifier })).id).toBe(
        newerId,
      );
      expect(await countVerificationRows(s.db, table, identifier)).toBe(2);
      const consumed = asView(
        await s.a.direct("consumeVerification", { identifier }),
      );
      expect(consumed.id).toBe(newerId);
      expect(await countVerificationRows(s.db, table, identifier)).toBe(0);
      await waitForHookCount(
        s,
        "a",
        VERIFICATION_DELETE_AFTER_HOOK,
        newerId,
        1,
      );
      const hooks = await hookEffects(s);
      expect(
        hooks.filter(
          (hook) =>
            hook.name === VERIFICATION_DELETE_AFTER_HOOK &&
            effectRowId(hook) === olderId,
        ),
      ).toHaveLength(0);
      expect(
        hooks.filter(
          (hook) =>
            hook.name === VERIFICATION_CREATE_AFTER_HOOK &&
            effectRowId(hook) === newerId &&
            hook.peer === "b",
        ),
      ).toHaveLength(1);
    }

    // Empty id generates a configured text id; a real insert failure rolls
    // back with no row and no create.after effect.
    {
      const identifier = identifierFor("generated");
      const generated = asView(
        await s.a.direct("saveVerification", {
          identifier,
          value: "synthetic-generated-id",
          expiresAt: iso(60_000),
          createdAt: iso(-1_000),
          updatedAt: iso(-1_000),
        }),
      );
      expect(generated.id).toMatch(/^[A-Za-z0-9]{32}$/);
      const stored = await storedRow(s.db, table, generated.id);
      expect(stored?.[table.identifier]).toBe(identifier);
      expect(
        asView(
          await s.b.direct("consumeVerification", { identifier }),
        ).id,
      ).toBe(generated.id);
      expect(await countVerificationRows(s.db, table, identifier)).toBe(0);

      const failIdentifier = identifierFor("rollback");
      const failId = idFor("rollback");
      const triggerName = `claims_fail_insert_${suffix}`;
      const functionName = `claims_fail_insert_fn_${suffix}`;
      await s.db.query(
        `CREATE OR REPLACE FUNCTION public.${quoteIdent(functionName)}()
         RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           RAISE EXCEPTION 'synthetic verification insert failure';
         END
         $$`,
      );
      await s.db.query(
        `CREATE TRIGGER ${quoteIdent(triggerName)}
         BEFORE INSERT ON ${qualified(table.schema, table.table)}
         FOR EACH ROW
         WHEN (NEW.${quoteIdent(table.value)} = 'synthetic-rollback-failure')
         EXECUTE FUNCTION public.${quoteIdent(functionName)}()`,
      );
      try {
        await expectSafeFailure(
          s.a.direct("saveVerification", {
            id: failId,
            identifier: failIdentifier,
            value: "synthetic-rollback-failure",
            expiresAt: iso(60_000),
            createdAt: iso(-1_000),
            updatedAt: iso(-1_000),
          }),
          forbidden,
        );
      } finally {
        await s.db.query(
          `DROP TRIGGER IF EXISTS ${quoteIdent(triggerName)}
             ON ${qualified(table.schema, table.table)}`,
        );
        await s.db.query(
          `DROP FUNCTION IF EXISTS public.${quoteIdent(functionName)}()`,
        );
      }
      expect(await countVerificationRows(s.db, table, failIdentifier)).toBe(0);
      expect(
        (await hookEffects(s)).filter(
          (hook) =>
            hook.name === VERIFICATION_CREATE_AFTER_HOOK &&
            effectRowId(hook) === failId,
        ),
      ).toHaveLength(0);
    }

    // s.b first find triggers its sweep; then an expired lookup deletes all
    // expired rows for the identifier and a newer valid row is preserved.
    {
      const expiredIdentifier = identifierFor("b-expired");
      const expiredOldId = idFor("b-expired-old");
      const expiredNewId = idFor("b-expired-new");
      expect(
        (
          await save(s.a, {
            id: expiredOldId,
            identifier: expiredIdentifier,
            value: "synthetic-b-expired-old",
            expiresAt: iso(-30_000),
            createdAt: iso(-60_000),
            updatedAt: iso(-60_000),
          })
        )?.id,
      ).toBe(expiredOldId);
      expect(
        (
          await save(s.a, {
            id: expiredNewId,
            identifier: expiredIdentifier,
            value: "synthetic-b-expired-new",
            expiresAt: iso(-10_000),
            createdAt: iso(-20_000),
            updatedAt: iso(-20_000),
          })
        )?.id,
      ).toBe(expiredNewId);
      const found = asView(
        await s.b.direct("findVerification", { identifier: expiredIdentifier }),
      );
      expect(found.id).toBe(expiredNewId);
      expect(await countVerificationRows(s.db, table, expiredIdentifier)).toBe(0);
      expect(
        await s.b.direct("findVerification", { identifier: expiredIdentifier }),
      ).toBeNull();

      const preserveIdentifier = identifierFor("preserve");
      const preservedExpiredId = idFor("preserve-expired");
      const preservedValidId = idFor("preserve-valid");
      expect(
        (
          await save(s.a, {
            id: preservedExpiredId,
            identifier: preserveIdentifier,
            value: "synthetic-preserve-expired",
            expiresAt: iso(-5_000),
            createdAt: iso(-20_000),
            updatedAt: iso(-20_000),
          })
        )?.id,
      ).toBe(preservedExpiredId);
      expect(
        (
          await save(s.a, {
            id: preservedValidId,
            identifier: preserveIdentifier,
            value: "synthetic-preserve-valid",
            expiresAt: iso(120_000),
            createdAt: iso(-1_000),
            updatedAt: iso(-1_000),
          })
        )?.id,
      ).toBe(preservedValidId);
      expect(
        asView(await s.b.direct("findVerification", { identifier: preserveIdentifier }))
          .id,
      ).toBe(preservedValidId);
      expect(await countVerificationRows(s.db, table, preserveIdentifier)).toBe(2);
      expect(
        asView(
          await s.b.direct("consumeVerification", { identifier: preserveIdentifier }),
        ).id,
      ).toBe(preservedValidId);
      expect(await countVerificationRows(s.db, table, preserveIdentifier)).toBe(0);
    }

    // Hook vetoes: create veto writes nothing and emits no after effect;
    // delete/consume veto aborts with no partial state; find cleanup veto
    // deletes neither row.
    {
      const vetoIdentifier = identifierFor("veto-create");
      const vetoId = idFor("veto-create");
      const beforeCreateHooks = (await hookEffects(s)).filter(
        (hook) => hook.name === VERIFICATION_CREATE_AFTER_HOOK,
      ).length;
      const vetoed = await save(s.a, {
        id: vetoId,
        identifier: vetoIdentifier,
        value: VERIFICATION_VETO_CREATE_VALUE,
        expiresAt: iso(60_000),
        createdAt: iso(-1_000),
        updatedAt: iso(-1_000),
      });
      expect(vetoed).toBeNull();
      expect(await countVerificationRows(s.db, table, vetoIdentifier)).toBe(0);
      expect(
        (await hookEffects(s)).filter(
          (hook) => hook.name === VERIFICATION_CREATE_AFTER_HOOK,
        ).length,
      ).toBe(beforeCreateHooks);

      const deleteVetoIdentifier = identifierFor("veto-delete");
      const deleteVetoId = idFor("veto-delete");
      expect(
        (
          await save(s.a, {
            id: deleteVetoId,
            identifier: deleteVetoIdentifier,
            value: VERIFICATION_VETO_DELETE_VALUE,
            expiresAt: iso(60_000),
            createdAt: iso(-1_000),
            updatedAt: iso(-1_000),
          })
        )?.id,
      ).toBe(deleteVetoId);
      expect(
        await s.a.direct("consumeVerification", {
          identifier: deleteVetoIdentifier,
        }),
      ).toBeNull();
      expect(await countVerificationRows(s.db, table, deleteVetoIdentifier)).toBe(1);
      expect(
        (await hookEffects(s)).filter(
          (hook) =>
            hook.name === VERIFICATION_DELETE_AFTER_HOOK &&
            effectRowId(hook) === deleteVetoId,
        ),
      ).toHaveLength(0);
      await deleteVerificationRows(s.db, table, deleteVetoIdentifier);

      const cleanupVetoIdentifier = identifierFor("veto-cleanup");
      const cleanupVetoA = idFor("veto-cleanup-a");
      const cleanupVetoB = idFor("veto-cleanup-b");
      expect(
        (
          await save(s.a, {
            id: cleanupVetoA,
            identifier: cleanupVetoIdentifier,
            value: VERIFICATION_VETO_DELETE_VALUE,
            expiresAt: iso(-20_000),
            createdAt: iso(-40_000),
            updatedAt: iso(-40_000),
          })
        )?.id,
      ).toBe(cleanupVetoA);
      expect(
        (
          await save(s.a, {
            id: cleanupVetoB,
            identifier: cleanupVetoIdentifier,
            value: "synthetic-veto-cleanup-normal",
            expiresAt: iso(-10_000),
            createdAt: iso(-30_000),
            updatedAt: iso(-30_000),
          })
        )?.id,
      ).toBe(cleanupVetoB);
      const found = asView(
        await s.a.direct("findVerification", { identifier: cleanupVetoIdentifier }),
      );
      expect(found.id).toBe(cleanupVetoB);
      expect(await countVerificationRows(s.db, table, cleanupVetoIdentifier)).toBe(2);
      expect(
        (await hookEffects(s)).filter(
          (hook) =>
            hook.name === VERIFICATION_DELETE_AFTER_HOOK &&
            (effectRowId(hook) === cleanupVetoA ||
              effectRowId(hook) === cleanupVetoB),
        ),
      ).toHaveLength(0);
      await deleteVerificationRows(s.db, table, cleanupVetoIdentifier);
    }

    // Consuming an expired row returns null but still deletes it and fires
    // delete.after once (upstream consumes then gates expiry).
    {
      const identifier = identifierFor("expired-after");
      const expiredId = idFor("expired-after");
      expect(
        (
          await save(s.a, {
            id: expiredId,
            identifier,
            value: "synthetic-expired-after",
            expiresAt: iso(-1_000),
            createdAt: iso(-2_000),
            updatedAt: iso(-2_000),
          })
        )?.id,
      ).toBe(expiredId);
      expect(
        await s.a.direct("consumeVerification", { identifier }),
      ).toBeNull();
      expect(await countVerificationRows(s.db, table, identifier)).toBe(0);
      await waitForHookCount(
        s,
        "a",
        VERIFICATION_DELETE_AFTER_HOOK,
        expiredId,
        1,
      );
    }

    // A row created while a consume is in flight is preserved: the trigger
    // pauses the DELETE of the latest row, the test inserts a newer row, and
    // the consume still returns only the earlier row.
    {
      const identifier = identifierFor("inflight");
      const firstId = idFor("inflight-first");
      const secondId = idFor("inflight-second");
      const triggerName = `claims_pause_${suffix}`;
      const functionName = `claims_pause_fn_${suffix}`;
      expect(
        (
          await save(s.a, {
            id: firstId,
            identifier,
            value: "synthetic-inflight-first",
            expiresAt: iso(120_000),
            createdAt: iso(-10_000),
            updatedAt: iso(-10_000),
          })
        )?.id,
      ).toBe(firstId);
      await s.db.query(
        `CREATE OR REPLACE FUNCTION public.${quoteIdent(functionName)}()
         RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           PERFORM pg_sleep(0.25);
           RETURN OLD;
         END
         $$`,
      );
      await s.db.query(
        `CREATE TRIGGER ${quoteIdent(triggerName)}
         BEFORE DELETE ON ${qualified(table.schema, table.table)}
         FOR EACH ROW WHEN (OLD.${quoteIdent(table.id)} = '${firstId}')
         EXECUTE FUNCTION public.${quoteIdent(functionName)}()`,
      );
      try {
        const pending = s.a.direct("consumeVerification", { identifier });
        await new Promise((resolve) => setTimeout(resolve, 60));
        await save(s.b, {
          id: secondId,
          identifier,
          value: "synthetic-inflight-second",
          expiresAt: iso(120_000),
          createdAt: iso(0),
          updatedAt: iso(0),
        });
        const consumed = asView(await pending);
        expect(consumed.id).toBe(firstId);
      } finally {
        await s.db.query(
          `DROP TRIGGER IF EXISTS ${quoteIdent(triggerName)}
             ON ${qualified(table.schema, table.table)}`,
        );
        await s.db.query(
          `DROP FUNCTION IF EXISTS public.${quoteIdent(functionName)}()`,
        );
      }
      expect(await countVerificationRows(s.db, table, identifier)).toBe(1);
      expect(asView(await s.b.direct("findVerification", { identifier })).id).toBe(
        secondId,
      );
      expect(
        asView(
          await s.b.direct("consumeVerification", { identifier }),
        ).id,
      ).toBe(secondId);
      expect(await countVerificationRows(s.db, table, identifier)).toBe(0);
    }

    // Failure messages never include raw identifiers, values, URLs or keys.
    {
      const sensitiveIdentifier = `sensitive-identifier-${suffix}`;
      const sensitiveValue = `sensitive-value-${suffix}`;
      const failure = await expectSafeFailure(
        s.a.direct("saveVerification", {
          identifier: sensitiveIdentifier,
          value: sensitiveValue,
          expiresAt: "not-a-timestamp",
        }),
        [...forbidden, sensitiveIdentifier, sensitiveValue],
      );
      expect(failure.message).not.toContain(sensitiveIdentifier);
      expect(failure.message).not.toContain(sensitiveValue);
    }

    // Cleanup: no synthetic rows remain.
    await deleteVerificationRows(s.db, table);
    expect(await countVerificationRows(s.db, table)).toBe(0);
  } finally {
    await deleteVerificationRows(s.db, table);
  }
});

function sha256Base64Url(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("base64url");
}

function saltedSha256Hex(salt: string, value: string): string {
  return createHash("sha256").update(`${salt}:${value}`, "utf8").digest("hex");
}

it(
  "claims identifier storage modes, prefix overrides, custom hasher and plain fallback",
  async () => {
    await runPair(claimsIdentifierProfile, async (s) => {
      const table = verificationTable(s.profile);
      const suffix = randomBytes(6).toString("hex");
      const now = Date.now();
      const iso = (offsetMs: number) => new Date(now + offsetMs).toISOString();
      const idFor = (label: string) => `claims-id-${label}-${suffix}`;
      const save = async (
        side: Side,
        row: VerificationRowInput,
      ): Promise<VerificationView | null> =>
        (await side.direct("saveVerification", row)) as VerificationView | null;
      try {
        const hashedIdentifier = `reset-password:${suffix}`;
        const hashedId = idFor("hashed");
        expect(
          (
            await save(s.a, {
              id: hashedId,
              identifier: hashedIdentifier,
              value: "synthetic-hashed-value",
              expiresAt: iso(60_000),
              createdAt: iso(-1_000),
              updatedAt: iso(-1_000),
            })
          )?.id,
        ).toBe(hashedId);
        const hashedStored = await storedRow(s.db, table, hashedId);
        expect(hashedStored?.[table.identifier]).toBe(
          sha256Base64Url(hashedIdentifier),
        );
        expect(hashedStored?.[table.identifier]).not.toBe(hashedIdentifier);
        expect(
          asView(
            await s.b.direct("findVerification", {
              identifier: hashedIdentifier,
            }),
          ).id,
        ).toBe(hashedId);
        expect(
          asView(
            await s.a.direct("consumeVerification", {
              identifier: hashedIdentifier,
            }),
          ).id,
        ).toBe(hashedId);
        expect(await countVerificationRows(s.db, table, hashedIdentifier)).toBe(0);
        expect(
          await countVerificationRows(
            s.db,
            table,
            sha256Base64Url(hashedIdentifier),
          ),
        ).toBe(0);

        const plainIdentifier = `plain-prefix:${suffix}`;
        const plainId = idFor("plain");
        expect(
          (
            await save(s.a, {
              id: plainId,
              identifier: plainIdentifier,
              value: "synthetic-plain-value",
              expiresAt: iso(60_000),
              createdAt: iso(-1_000),
              updatedAt: iso(-1_000),
            })
          )?.id,
        ).toBe(plainId);
        expect((await storedRow(s.db, table, plainId))?.[table.identifier]).toBe(
          plainIdentifier,
        );
        expect(
          asView(
            await s.b.direct("consumeVerification", {
              identifier: plainIdentifier,
            }),
          ).id,
        ).toBe(plainId);

        const customIdentifier = `custom-prefix:${suffix}`;
        const customId = idFor("custom");
        expect(
          (
            await save(s.a, {
              id: customId,
              identifier: customIdentifier,
              value: "synthetic-custom-value",
              expiresAt: iso(60_000),
              createdAt: iso(-1_000),
              updatedAt: iso(-1_000),
            })
          )?.id,
        ).toBe(customId);
        const customStored = await storedRow(s.db, table, customId);
        expect(customStored?.[table.identifier]).toBe(
          saltedSha256Hex(CLAIMS_CUSTOM_SALT, customIdentifier),
        );
        expect(
          asView(
            await s.a.direct("findVerification", {
              identifier: customIdentifier,
            }),
          ).id,
        ).toBe(customId);
        expect(
          asView(
            await s.b.direct("consumeVerification", {
              identifier: customIdentifier,
            }),
          ).id,
        ).toBe(customId);

        // Legacy plain row written before switching to hashed storage.
        const legacyIdentifier = `legacy:${suffix}`;
        const legacyId = idFor("legacy");
        await insertVerificationRow(s.db, table, {
          id: legacyId,
          identifier: legacyIdentifier,
          value: "synthetic-legacy-value",
          expiresAt: iso(60_000),
          createdAt: iso(-1_000),
          updatedAt: iso(-1_000),
        });
        expect(
          asView(
            await s.a.direct("findVerification", {
              identifier: legacyIdentifier,
            }),
          ).id,
        ).toBe(legacyId);
        expect(
          asView(
            await s.b.direct("consumeVerification", {
              identifier: legacyIdentifier,
            }),
          ).id,
        ).toBe(legacyId);
        expect(await countVerificationRows(s.db, table, legacyIdentifier)).toBe(0);

        // If the hashed row is expired, consume invalidates it and gates
        // expiry without falling back to the plain row.
        const bothIdentifier = `both:${suffix}`;
        const bothHashedId = idFor("both-hashed");
        const bothPlainId = idFor("both-plain");
        expect(
          (
            await save(s.a, {
              id: bothHashedId,
              identifier: bothIdentifier,
              value: "synthetic-both-hashed",
              expiresAt: iso(-5_000),
              createdAt: iso(-10_000),
              updatedAt: iso(-10_000),
            })
          )?.id,
        ).toBe(bothHashedId);
        await insertVerificationRow(s.db, table, {
          id: bothPlainId,
          identifier: bothIdentifier,
          value: "synthetic-both-plain",
          expiresAt: iso(60_000),
          createdAt: iso(-20_000),
          updatedAt: iso(-20_000),
        });
        expect(
          await s.a.direct("consumeVerification", { identifier: bothIdentifier }),
        ).toBeNull();
        const remaining = await s.db.query<{ id: string }>(
          `SELECT ${quoteIdent(table.id)}::text AS id
             FROM ${qualified(table.schema, table.table)}
            WHERE ${quoteIdent(table.identifier)} = $1`,
          [bothIdentifier],
        );
        expect(remaining.rows.map((row) => row.id)).toEqual([bothPlainId]);
        await deleteVerificationRows(s.db, table, bothIdentifier);
      } finally {
        await deleteVerificationRows(s.db, table);
      }
    });
  },
  { timeout: 600_000 },
);

it(
  "claims disableCleanup preserves expired rows and returns them on lookup",
  async () => {
    await runPair(claimsDisableCleanupProfile, async (s) => {
      const table = verificationTable(s.profile);
      const suffix = randomBytes(6).toString("hex");
      const now = Date.now();
      const iso = (offsetMs: number) => new Date(now + offsetMs).toISOString();
      const identifier = `claims-disabled-${suffix}`;
      const expiredId = `claims-disabled-expired-${suffix}`;
      const validId = `claims-disabled-valid-${suffix}`;
      try {
        expect(
          (
            (await s.a.direct("saveVerification", {
              id: expiredId,
              identifier,
              value: "synthetic-disabled-expired",
              expiresAt: iso(-5_000),
              createdAt: iso(-10_000),
              updatedAt: iso(-10_000),
            })) as VerificationView | null
          )?.id,
        ).toBe(expiredId);
        expect(
          (
            (await s.a.direct("saveVerification", {
              id: validId,
              identifier: `claims-disabled-valid-${suffix}`,
              value: "synthetic-disabled-valid",
              expiresAt: iso(60_000),
              createdAt: iso(-1_000),
              updatedAt: iso(-1_000),
            })) as VerificationView | null
          )?.id,
        ).toBe(validId);
        expect(
          await s.a.direct("findVerification", {
            identifier: `claims-disabled-missing-${suffix}`,
          }),
        ).toBeNull();
        expect(await countVerificationRows(s.db, table, identifier)).toBe(1);
        const first = asView(
          await s.a.direct("findVerification", { identifier }),
        );
        expect(first.id).toBe(expiredId);
        expect(await countVerificationRows(s.db, table, identifier)).toBe(1);
        const second = asView(
          await s.b.direct("findVerification", { identifier }),
        );
        expect(second.id).toBe(expiredId);
        expect(await countVerificationRows(s.db, table, identifier)).toBe(1);
        expect(
          await countVerificationRows(
            s.db,
            table,
            `claims-disabled-valid-${suffix}`,
          ),
        ).toBe(1);
      } finally {
        await deleteVerificationRows(s.db, table);
      }
    });
  },
  { timeout: 600_000 },
);

it(
  "purges older valid sibling when newest expired is found on a sweep tick",
  async () => {
    await runPair(claimsProfile, async (s) => {
      // This hardening is intentionally stricter than upstream's sweep, which
      // deletes only expired rows globally and would let an older valid
      // sibling surface on the next lookup. Run on every pairing that has a
      // Blood side (embedded and standalone, in either side position).
      const peer: "a" | "b" | null =
        s.pairing.a === "blood"
          ? "a"
          : s.pairing.b === "blood"
            ? "b"
            : null;
      if (peer === null) return;
      const side = peer === "a" ? s.a : s.b;
      const table = verificationTable(s.profile);
      const suffix = randomBytes(6).toString("hex");
      const now = Date.now();
      const iso = (offsetMs: number) => new Date(now + offsetMs).toISOString();
      const idFor = (label: string) => `claims-sweep-${label}-${suffix}`;
      const identifierFor = (label: string) => `claims-sweep-${label}-${suffix}`;
      const save = async (
        row: VerificationRowInput,
      ): Promise<VerificationView | null> =>
        (await side.direct("saveVerification", row)) as VerificationView | null;
      try {
        // Same millisecond, microsecond-precision siblings: the expired newest
        // row must be swept and the older valid row purged on the sweep tick.
        const microIdentifier = identifierFor("micro");
        const olderMicroId = idFor("micro-older");
        const newestExpiredId = idFor("micro-expired");
        const baseMicro = iso(-120_000).replace(
          /\.\d{3}Z$/,
          ".123450Z",
        );
        const newestMicro = iso(-120_000).replace(
          /\.\d{3}Z$/,
          ".123999Z",
        );
        expect(
          (
            await save({
              id: olderMicroId,
              identifier: microIdentifier,
              value: "synthetic-sweep-micro-older",
              expiresAt: iso(120_000),
              createdAt: baseMicro,
              updatedAt: baseMicro,
            })
          )?.id,
        ).toBe(olderMicroId);
        expect(
          (
            await save({
              id: newestExpiredId,
              identifier: microIdentifier,
              value: "synthetic-sweep-micro-expired",
              expiresAt: iso(-10_000),
              createdAt: newestMicro,
              updatedAt: newestMicro,
            })
          )?.id,
        ).toBe(newestExpiredId);
        expect(await countVerificationRows(s.db, table, microIdentifier)).toBe(2);

        // First find runs the throttled sweep branch and must purge the older
        // valid sibling as well as the expired newest row.
        const found = asView(
          await side.direct("findVerification", { identifier: microIdentifier }),
        );
        expect(found.id).toBe(newestExpiredId);
        expect(await countVerificationRows(s.db, table, microIdentifier)).toBe(0);
        expect(
          await side.direct("findVerification", { identifier: microIdentifier }),
        ).toBeNull();

        // Exact-equal createdAt siblings rely on the (createdAt, id) tie-break.
        // Created after the sweep tick so this lookup exercises the non-sweep
        // expired-lookup branch within the throttle window.
        const tieIdentifier = identifierFor("tie");
        const olderTieId = idFor("tie-a");
        const newestTieId = idFor("tie-z");
        const tieCreatedAt = iso(-120_000);
        expect(
          (
            await save({
              id: olderTieId,
              identifier: tieIdentifier,
              value: "synthetic-sweep-tie-older",
              expiresAt: iso(120_000),
              createdAt: tieCreatedAt,
              updatedAt: tieCreatedAt,
            })
          )?.id,
        ).toBe(olderTieId);
        expect(
          (
            await save({
              id: newestTieId,
              identifier: tieIdentifier,
              value: "synthetic-sweep-tie-expired",
              expiresAt: iso(-10_000),
              createdAt: tieCreatedAt,
              updatedAt: tieCreatedAt,
            })
          )?.id,
        ).toBe(newestTieId);
        expect(await countVerificationRows(s.db, table, tieIdentifier)).toBe(2);

        const foundTie = asView(
          await side.direct("findVerification", { identifier: tieIdentifier }),
        );
        expect(foundTie.id).toBe(newestTieId);
        expect(await countVerificationRows(s.db, table, tieIdentifier)).toBe(0);
        expect(
          await side.direct("findVerification", { identifier: tieIdentifier }),
        ).toBeNull();

        await waitForHookCount(
          s,
          peer,
          VERIFICATION_DELETE_AFTER_HOOK,
          olderMicroId,
          1,
        );
        await waitForHookCount(
          s,
          peer,
          VERIFICATION_DELETE_AFTER_HOOK,
          newestExpiredId,
          1,
        );
        await waitForHookCount(
          s,
          peer,
          VERIFICATION_DELETE_AFTER_HOOK,
          olderTieId,
          1,
        );
        await waitForHookCount(
          s,
          peer,
          VERIFICATION_DELETE_AFTER_HOOK,
          newestTieId,
          1,
        );
      } finally {
        await deleteVerificationRows(s.db, table);
      }
    });
  },
  { timeout: 480_000 },
);

describe("claims verification option validation", () => {
  const baseProfile = claimsIdentifierProfile;

  it("maps serializable custom hasher fixtures to matching reference callbacks", () => {
    const profile: Profile = {
      ...baseProfile,
      options: {
        ...baseProfile.options,
        verification: {
          ...(baseProfile.options.verification as Record<string, unknown>),
          storeIdentifier: {
            fixture: "salted-sha256-hex",
            salt: "synthetic-mapping-salt",
          },
        },
      } as unknown as Profile["options"],
    };
    const reference = referenceProfile(profile);
    const options = referenceAuthOptions(reference, { marker: "database" });
    const verification = options.verification as {
      storeIdentifier: { hash: (value: string) => Promise<string> };
    };
    expect(typeof verification.storeIdentifier.hash).toBe("function");
    return verification.storeIdentifier
      .hash("synthetic-identifier")
      .then((value) => {
        expect(value).toBe(
          saltedSha256Hex("synthetic-mapping-salt", "synthetic-identifier"),
        );
      });
  });

  it("rejects unsupported custom callbacks and fixtures", () => {
    const withStoreIdentifier = (storeIdentifier: unknown): Profile =>
      ({
        ...baseProfile,
        options: {
          ...baseProfile.options,
          verification: {
            ...(baseProfile.options.verification as Record<string, unknown>),
            storeIdentifier,
          },
        },
      }) as unknown as Profile;
    expect(() =>
      referenceProfile(
        withStoreIdentifier({ hash: () => "synthetic-callback" }),
      ),
    ).toThrow(/function|hasher/i);
    expect(() =>
      referenceProfile(
        withStoreIdentifier({ fixture: "unsupported", salt: "synthetic" }),
      ),
    ).toThrow(/salted-sha256-hex|fixture/i);
    expect(() =>
      renderBloodHostConfig(
        withStoreIdentifier({ fixture: "salted-sha256-hex", salt: "" }),
      ),
    ).toThrow(/salt/i);
    expect(() =>
      renderBloodHostConfig(
        withStoreIdentifier({ default: "plain", overrides: { "": "hashed" } }),
      ),
    ).toThrow(/overrides/i);
  });

  it("rejects secondary-storage-only verification at startup safely", async () => {
    const profile: Profile = {
      ...baseProfile,
      id: "claims-unsupported-store",
      keys: { secret: "synthetic-claims-startup-secret-0123456789" },
      options: {
        ...baseProfile.options,
        verification: {
          ...(baseProfile.options.verification as Record<string, unknown>),
          storeInDatabase: false,
        },
      } as Profile["options"],
    };
    const toml = renderBloodHostConfig(profile);
    expect(toml).toContain("store_in_database = false");
    const hosts = await ensureBloodHosts();
    await mkdir("/tmp/opencode", { recursive: true });
    const directory = await mkdtemp("/tmp/opencode/bloody-auth-claims-startup-");
    const configPath = join(directory, "config.toml");
    try {
      await writeFile(configPath, toml, { encoding: "utf8", mode: 0o600 });
      const result = await new Promise<{
        exitCode: number | null;
        stderr: string;
        ready: boolean;
      }>((resolve, reject) => {
        const child = spawn(hosts.server, ["serve", configPath], {
          cwd: process.cwd(),
          env: {
            ...process.env,
            BETTER_AUTH_URL: profile.origin,
            BETTER_AUTH_SECRET: profile.keys.secret,
            DATABASE_URL:
              "postgresql://postgres:synthetic-startup-password@127.0.0.1:1/unused",
          },
          stdio: ["ignore", "pipe", "pipe"],
        });
        let stderr = "";
        let stdout = "";
        let ready = false;
        child.stderr.on("data", (chunk: Buffer) => {
          stderr = `${stderr}${chunk.toString("utf8")}`.slice(-8192);
        });
        child.stdout.on("data", (chunk: Buffer) => {
          stdout += chunk.toString("utf8");
          for (const line of stdout.split("\n")) {
            const trimmed = line.trim();
            if (!trimmed) continue;
            try {
              const parsed = JSON.parse(trimmed) as { kind?: string };
              if (parsed.kind === "ready") ready = true;
            } catch {
              // Ignore non-JSON output while waiting for an exit.
            }
          }
        });
        const timer = setTimeout(() => {
          child.kill("SIGKILL");
          reject(new Error("Timed out waiting for invalid verification startup"));
        }, 10_000);
        child.once("error", (error) => {
          clearTimeout(timer);
          reject(error);
        });
        child.once("exit", (code) => {
          clearTimeout(timer);
          resolve({ exitCode: code, stderr, ready });
        });
      });
      expect(result.exitCode).not.toBe(0);
      expect(result.exitCode).not.toBeNull();
      expect(result.ready).toBe(false);
      expect(result.stderr).not.toContain(profile.keys.secret);
      expect(result.stderr).not.toContain("synthetic-startup-password");
      expect(result.stderr).toContain("unsupported_feature");
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  }, { timeout: 120_000 });
});
