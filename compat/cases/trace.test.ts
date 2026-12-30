import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, expect, it } from "bun:test";
import { runSdk } from "../harness/browser.js";
import { closeDatabaseFixture } from "../harness/database.js";
import {
  generateDeliveryCertificates,
  startDeliverySink,
  type DeliveryCertificates,
  type DeliverySink,
} from "../harness/delivery-sink.js";
import type { Inventory } from "../harness/inventory.js";
import { runPair, type Pair } from "../harness/pair.js";
import type { Profile } from "../harness/profile.js";
import { report, type CaseKey, type Run } from "../harness/report.js";
import { pin, validatePin } from "../harness/reference.js";
import { compare, record, type Trace } from "../harness/trace.js";
import { defaultProfile } from "../profiles/default.js";

const TRACE_ENV = {
  emailUrl: "BLOOD_TEST_TRACE_EMAIL_URL",
  emailToken: "BLOOD_TEST_TRACE_EMAIL_TOKEN",
  trustRoots: "BLOOD_TEST_TRACE_CA_FILE",
} as const;

let traceCerts: DeliveryCertificates | null = null;
let traceSink: DeliverySink | null = null;

beforeAll(async () => {
  traceCerts = await generateDeliveryCertificates();
  const token = randomBytes(24).toString("hex");
  traceSink = await startDeliverySink({
    certPem: traceCerts.serverCertPem,
    keyPem: traceCerts.serverKeyPem,
    tokens: { email: token },
  });
  process.env[TRACE_ENV.emailUrl] = `${traceSink.url}/email`;
  process.env[TRACE_ENV.emailToken] = token;
  process.env[TRACE_ENV.trustRoots] = traceCerts.caPath;
});

afterAll(async () => {
  for (const key of Object.values(TRACE_ENV)) {
    delete process.env[key];
  }
  const errors: unknown[] = [];
  for (const close of [
    () => traceSink?.close(),
    () => traceCerts?.close(),
    () => closeDatabaseFixture(),
  ]) {
    try {
      await close();
    } catch (error) {
      errors.push(error);
    }
  }
  if (errors.length > 0) throw errors[0];
});

const compatRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = resolve(compatRoot, "..");

function assertSecretAbsent(text: string, secret: string, label: string): void {
  if (text.includes(secret)) {
    throw new Error(`Synthetic secret leaked into ${label}`);
  }
}

function walkStrings(
  value: unknown,
  visit: (text: string) => string,
): unknown {
  if (typeof value === "string") return visit(value);
  if (value instanceof Date) return new Date(value.getTime());
  if (Array.isArray(value)) {
    return value.map((entry) => walkStrings(entry, visit));
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value)) {
      out[key] = walkStrings(entry, visit);
    }
    return out;
  }
  return value;
}

function collectSyntheticValues(base: Trace): string[] {
  const values = new Set<string>();
  const add = (value: unknown) => {
    if (typeof value === "string" && value.length > 0) values.add(value);
  };
  const addRow = (row: Record<string, unknown>) => {
    for (const key of [
      "id",
      "userId",
      "accountId",
      "token",
      "password",
      "value",
      "accessToken",
      "refreshToken",
      "idToken",
    ]) {
      add(row[key]);
    }
  };
  const addObservation = (value: unknown) => {
    if (value === null || typeof value !== "object") return;
    const record = value as Record<string, unknown>;
    add(record.token);
    const user = record.user as Record<string, unknown> | undefined;
    if (user && typeof user === "object") addRow(user);
    const session = record.session as Record<string, unknown> | undefined;
    if (session && typeof session === "object") addRow(session);
    const data = record.data as Record<string, unknown> | undefined;
    if (data && typeof data === "object") addObservation(data);
  };

  for (const action of base.actions) {
    addObservation(action.body?.value);
    addObservation(action.sdk?.value);
    for (const cookie of Object.values(action.cookies ?? {})) {
      add(cookie.value);
    }
    for (const change of action.database?.added ?? []) addRow(change.row);
    for (const change of action.database?.removed ?? []) addRow(change.row);
    for (const change of action.database?.changed ?? []) {
      addRow(change.before);
      addRow(change.after);
    }
  }
  for (const cookie of Object.values(base.final.cookies)) add(cookie.value);
  for (const table of base.final.database.tables) {
    for (const row of table.rows) addRow(row);
  }
  const addEffectData = (value: unknown): void => {
    if (Array.isArray(value)) {
      for (const entry of value) addEffectData(entry);
      return;
    }
    if (value === null || typeof value !== "object") return;
    const record = value as Record<string, unknown>;
    for (const [key, entry] of Object.entries(record)) {
      if (
        [
          "id",
          "userId",
          "accountId",
          "token",
          "password",
          "value",
        ].includes(key)
      ) {
        add(entry);
      }
      addEffectData(entry);
    }
  };
  for (const hook of base.effects.hooks) addEffectData(hook.data);
  for (const delivery of base.effects.deliveries) {
    addEffectData(delivery.data);
    try {
      const url = new URL(delivery.url);
      for (const [key, value] of url.searchParams) {
        if (key === "token") add(value);
      }
    } catch {
      // Only valid delivery URLs have query tokens.
    }
  }
  return [...values].sort();
}

function remapSyntheticIds(base: Trace): Trace {
  const values = collectSyntheticValues(base);
  const replacements = new Map<string, string>();
  values.forEach((value, index) => {
    replacements.set(value, `synthetic-remap-${index}`);
  });
  const ordered = [...replacements.keys()].sort((a, b) => b.length - a.length);
  return walkStrings(structuredClone(base), (text) => {
    let next = text;
    for (const old of ordered) {
      if (next.includes(old)) {
        next = next.split(old).join(replacements.get(old)!);
      }
    }
    return next;
  }) as Trace;
}

function shiftIsoDates(trace: Trace, offsetMs: number): Trace {
  const iso = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
  const shift = (value: unknown): unknown => {
    if (value instanceof Date) {
      return new Date(value.getTime() + offsetMs);
    }
    if (typeof value === "string") {
      if (!iso.test(value)) return value;
      const parsed = Date.parse(value);
      if (!Number.isFinite(parsed)) return value;
      return new Date(parsed + offsetMs).toISOString();
    }
    if (Array.isArray(value)) return value.map(shift);
    if (value !== null && typeof value === "object") {
      const out: Record<string, unknown> = {};
      for (const [key, entry] of Object.entries(value)) {
        out[key] = shift(entry);
      }
      return out;
    }
    return value;
  };
  return shift(trace) as Trace;
}

function breakSessionOwner(
  trace: Trace,
  oldUserId: string,
  newUserId: string,
): void {
  const visit = (node: unknown, sessionContext: boolean): void => {
    if (Array.isArray(node)) {
      for (const entry of node) visit(entry, sessionContext);
      return;
    }
    if (node === null || typeof node !== "object") return;
    const record = node as Record<string, unknown>;
    const nextContext = sessionContext || record.table === "session";
    for (const [key, value] of Object.entries(record)) {
      const childContext = nextContext || key === "session";
      if (
        key === "userId" &&
        value === oldUserId &&
        childContext
      ) {
        record[key] = newUserId;
      } else {
        visit(value, childContext);
      }
    }
  };
  visit(trace, false);
}

function caseKey(
  contract: Inventory,
  feature: string,
  operation: string,
  method: string,
  path: string,
): CaseKey {
  const row = contract.rows.find(
    (candidate) =>
      candidate.feature === feature &&
      candidate.operation === operation &&
      candidate.method === method &&
      candidate.path === path,
  );
  if (!row) {
    throw new Error(`Contract row missing: ${feature} ${operation} ${method} ${path}`);
  }
  return {
    feature: row.feature,
    operation: row.operation,
    visibility: row.visibility,
    method: row.method,
    path: row.path,
    mode: row.mode,
  };
}

function bloodVersion(): { version: string; commit: string } {
  let output: string;
  try {
    output = execFileSync("blood", ["--version"], { encoding: "utf8" }).trim();
  } catch (error) {
    throw new Error(
      `Could not run blood --version: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  const match =
    /^blood\s+(\S+)\s+\((?:#([0-9a-f]+),?\s+)?store vintage #[0-9a-f]+\)$/.exec(
      output,
    );
  if (!match) {
    throw new Error(`Unexpected blood --version output: ${output}`);
  }
  return { version: match[1]!, commit: match[2] ?? "" };
}

it("keeps IDs linked and secrets private", async () => {
  const profile: Profile = {
    ...defaultProfile,
    id: "trace",
    options: {
      ...defaultProfile.options,
      emailVerification: { sendOnSignUp: true },
    },
    delivery: {
      allowPrivateIps: true,
      trustRootsEnv: TRACE_ENV.trustRoots,
      email: {
        urlEnv: TRACE_ENV.emailUrl,
        tokenEnv: TRACE_ENV.emailToken,
        timeoutMs: 1000,
        maxResponseBytes: 4096,
      },
      templates: [
        {
          name: "email.verification",
          channel: "email",
          body: "Verify {{name}} at {{url:link}} ({{url:token}})",
          link: "https://example.test/verify?token={{url:token}}",
        },
      ],
    },
    effects: {
      hooks: [{ hook: "user.create.after", name: "user.afterCreate" }],
      deliveries: [
        {
          delivery: "emailVerification",
          name: "email.verification",
          channel: "email",
        },
      ],
    },
  };
  // Standalone Blood keeps probe-only hook/effect observation inert (the
  // production public host never mounts private probe ops), so effect
  // assertions follow the sides that actually emit trace events.
  await runPair(profile, async (s: Pair) => {
    const emitsEffects = (side: "a" | "b"): boolean => {
      const kind = side === "a" ? s.pairing.a : s.pairing.b;
      return !(kind === "blood" && s.pairing.bloodMode === "standalone");
    };
    const effectsA = emitsEffects("a");
    const effectsB = emitsEffects("b");
    const fixture = s.profile.fixture();
    const signUp = await s.a.request("/sign-up/email", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: s.profile.origin,
      },
      body: JSON.stringify({
        name: fixture.user.name,
        email: fixture.user.email,
        password: fixture.user.password,
      }),
    });
    expect(signUp.status).toBe(200);
    const signUpBody = (await signUp.json()) as {
      user?: { id?: string; email?: string };
      token?: string;
    };
    expect(signUpBody.user?.email).toBe(fixture.user.email);
    const userId = signUpBody.user?.id;
    expect(typeof userId).toBe("string");

    const sessionResponse = await s.b.get("/get-session");
    expect(sessionResponse.status).toBe(200);
    const sessionBody = (await sessionResponse.json()) as {
      user?: { id?: string; email?: string };
      session?: { id?: string; userId?: string; token?: string };
    } | null;
    expect(sessionBody?.user?.email).toBe(fixture.user.email);
    expect(sessionBody?.session?.userId).toBe(userId);

    const browserFixture = s.profile.fixture();
    await s.route(s.b);
    const browserSignUp = await runSdk(s.page, "signUp", {
      origin: s.profile.origin,
      basePath: s.profile.basePath,
      user: browserFixture.user,
    });
    expect(browserSignUp.error).toBeNull();
    expect(browserSignUp.email).toBe(browserFixture.user.email);
    const browserSession = await runSdk(s.page, "getSession", {
      origin: s.profile.origin,
      basePath: s.profile.basePath,
    });
    expect(browserSession.error).toBeNull();
    expect(browserSession.email).toBe(browserFixture.user.email);
    expect(browserSession.hasSession).toBe(true);

    const directTables = await s.a.direct("fixture.tables", {});
    expect(directTables).toEqual([
      "account",
      "session",
      "user",
      "verification",
    ]);

    const base = await record(s);
    expect(base.actions).toHaveLength(5);
    const httpSignUp = base.actions[0]!;
    expect(httpSignUp.actor).toBe("a");
    expect(httpSignUp.kind).toBe("http");
    expect(httpSignUp.operation).toBe("POST /sign-up/email");
    expect(httpSignUp.status).toBe(200);
    expect(httpSignUp.body?.type).toBe("object");
    expect(httpSignUp.body?.fields).toContain("user.email");
    expect(
      httpSignUp.cookies?.["better-auth.session_token"]?.value.length,
    ).toBeGreaterThan(0);
    expect(
      httpSignUp.database?.added.some((change) => change.table === "session"),
    ).toBe(true);
    expect(
      httpSignUp.database?.added.some((change) => change.table === "user"),
    ).toBe(true);

    const httpSession = base.actions[1]!;
    expect(httpSession.actor).toBe("b");
    expect(httpSession.status).toBe(200);
    expect(httpSession.body?.fields).toContain("session.userId");
    expect(httpSession.body?.fields).toContain("user.id");

    const sdkSignUp = base.actions.find(
      (action) => action.kind === "sdk" && action.operation.includes("signUp"),
    );
    expect(sdkSignUp?.sdk?.fields).toContain("data.user.email");
    expect(
      sdkSignUp?.database?.added.some((change) => change.table === "session"),
    ).toBe(true);
    const sdkSession = base.actions.find(
      (action) => action.kind === "sdk" && action.operation.includes("getSession"),
    );
    expect(sdkSession?.sdk?.fields).toContain("data.session.userId");
    expect(sdkSession?.sdk?.fields).toContain("data.user.email");

    const directAction = base.actions[4]!;
    expect(directAction.actor).toBe("a");
    expect(directAction.kind).toBe("direct");
    expect(directAction.operation).toBe("fixture.tables");
    expect(directAction.body?.type).toBe("array");
    expect(directAction.body?.value).toEqual([
      "account",
      "session",
      "user",
      "verification",
    ]);
    expect(directAction.database).toEqual({
      added: [],
      removed: [],
      changed: [],
    });

    expect(
      base.final.cookies["better-auth.session_token"]?.value.length,
    ).toBeGreaterThan(0);
    expect(
      base.final.database.tables.find((table) => table.table === "user")?.rows,
    ).toHaveLength(2);
    expect(
      base.final.database.tables.find((table) => table.table === "session")?.rows,
    ).toHaveLength(2);
    const expectedHooks: Array<{
      name: string;
      peer: string;
      actionIndex: number;
    }> = [];
    if (effectsA) {
      expectedHooks.push({ name: "user.afterCreate", peer: "a", actionIndex: 0 });
    }
    if (effectsB) {
      expectedHooks.push({ name: "user.afterCreate", peer: "b", actionIndex: 2 });
    }
    expect<unknown>(
      base.effects.hooks.map((hook) => ({
        name: hook.name,
        peer: hook.peer,
        actionIndex: hook.actionIndex,
      })),
    ).toEqual(expectedHooks);
    const expectedDeliveries: Array<{
      name: string;
      channel: string;
      peer: string;
      actionIndex: number;
      target: string;
    }> = [];
    if (effectsA) {
      expectedDeliveries.push({
        name: "email.verification",
        channel: "email",
        peer: "a",
        actionIndex: 0,
        target: fixture.user.email,
      });
    }
    if (effectsB) {
      expectedDeliveries.push({
        name: "email.verification",
        channel: "email",
        peer: "b",
        actionIndex: 2,
        target: browserFixture.user.email,
      });
    }
    expect<unknown>(
      base.effects.deliveries.map((delivery) => ({
        name: delivery.name,
        channel: delivery.channel,
        peer: delivery.peer,
        actionIndex: delivery.actionIndex,
        target: delivery.target,
      })),
    ).toEqual(expectedDeliveries);
    const hookA = base.effects.hooks.find((hook) => hook.peer === "a");
    const hookB = base.effects.hooks.find((hook) => hook.peer === "b");
    const deliveryA = base.effects.deliveries.find(
      (delivery) => delivery.peer === "a",
    );
    const deliveryB = base.effects.deliveries.find(
      (delivery) => delivery.peer === "b",
    );
    if (effectsA) {
      expect(hookA!.data).toMatchObject({
        user: {
          id: userId,
          email: fixture.user.email,
          name: fixture.user.name,
          emailVerified: false,
        },
      });
      expect(
        deliveryA!.url.startsWith(
          `${s.profile.origin}${s.profile.basePath}/verify-email?`,
        ),
      ).toBe(true);
      const firstDeliveryToken = new URL(deliveryA!.url).searchParams.get(
        "token",
      );
      expect(typeof firstDeliveryToken).toBe("string");
      expect(deliveryA!.data).toMatchObject({
        token: firstDeliveryToken,
        user: { id: userId, email: fixture.user.email },
      });
      expect(hookA!.sequence).toBeLessThan(deliveryA!.sequence);
    }
    if (effectsB) {
      expect(hookB!.data).toMatchObject({
        user: {
          email: browserFixture.user.email,
          name: browserFixture.user.name,
          emailVerified: false,
        },
      });
      expect(
        deliveryB!.url.startsWith(
          `${s.profile.origin}${s.profile.basePath}/verify-email?`,
        ),
      ).toBe(true);
      const secondDeliveryToken = new URL(deliveryB!.url).searchParams.get(
        "token",
      );
      expect(typeof secondDeliveryToken).toBe("string");
      expect(deliveryB!.data).toMatchObject({
        token: secondDeliveryToken,
        user: { email: browserFixture.user.email },
      });
      expect(hookB!.sequence).toBeLessThan(deliveryB!.sequence);
    }
    if (effectsA && effectsB) {
      expect(deliveryA!.sequence).toBeLessThan(hookB!.sequence);
    }

    const same = shiftIsoDates(remapSyntheticIds(base), 60_000);
    if (base.effects.hooks.length > 0) {
      expect(same.effects.hooks[0]!.data).not.toEqual(
        base.effects.hooks[0]!.data,
      );
    }
    if (base.effects.deliveries.length > 0) {
      expect(same.effects.deliveries[0]!.url).not.toBe(
        base.effects.deliveries[0]!.url,
      );
      expect(same.effects.deliveries[0]!.data).not.toEqual(
        base.effects.deliveries[0]!.data,
      );
    }
    expect(compare(base, same)).toEqual([]);

    const broken = shiftIsoDates(remapSyntheticIds(base), 60_000);
    const brokenSession = (broken.actions[1]!.body!.value as {
      session?: { userId?: string };
    }).session;
    const owner = brokenSession?.userId;
    expect(typeof owner).toBe("string");
    const userRows =
      broken.final.database.tables.find((table) => table.table === "user")
        ?.rows ?? [];
    const otherOwner = userRows
      .map((row) => row.id)
      .find((id): id is string => typeof id === "string" && id !== owner);
    expect(typeof otherOwner).toBe("string");
    breakSessionOwner(broken, owner!, otherOwner!);
    const relationshipDifferences = compare(base, broken);
    expect(relationshipDifferences.length).toBeGreaterThan(0);
    expect(
      relationshipDifferences.some(
        (difference) =>
          difference.path.includes("session") &&
          difference.path.includes("userId"),
      ),
    ).toBe(true);

    const missing = shiftIsoDates(remapSyntheticIds(base), 60_000);
    const missingAction = missing.actions[1]!;
    const missingValue = missingAction.body!.value as {
      user?: Record<string, unknown>;
    };
    delete missingValue.user?.email;
    missingAction.body!.fields = missingAction.body!.fields.filter(
      (field) => field !== "user.email",
    );
    const missingDifferences = compare(base, missing);
    expect(missingDifferences.length).toBeGreaterThan(0);
    expect(
      missingDifferences.some(
        (difference) =>
          difference.path.includes("user") &&
          difference.path.includes("email"),
      ),
    ).toBe(true);

    const statusBroken = shiftIsoDates(remapSyntheticIds(base), 60_000);
    statusBroken.actions[1]!.status = 500;
    expect(
      compare(base, statusBroken).some(
        (difference) =>
          difference.kind === "status" &&
          difference.path === "actions/1/status",
      ),
    ).toBe(true);

    const cookieMissing = shiftIsoDates(remapSyntheticIds(base), 60_000);
    delete cookieMissing.actions[0]!.cookies?.["better-auth.session_token"];
    expect(
      compare(base, cookieMissing).some(
        (difference) =>
          difference.path ===
          "actions/0/cookies/better-auth.session_token",
      ),
    ).toBe(true);

    const dateLate = shiftIsoDates(remapSyntheticIds(base), 600_000);
    const dateDifferences = compare(base, dateLate);
    expect(dateDifferences.length).toBeGreaterThan(0);
    expect(
      dateDifferences.some((difference) => difference.kind === "date"),
    ).toBe(true);

    const undeclaredA = structuredClone(base);
    const undeclaredB = structuredClone(base);
    const bodyA = undeclaredA.actions[0]!.body!;
    const bodyB = undeclaredB.actions[0]!.body!;
    (bodyA.value as Record<string, unknown>).observedAt =
      "2030-01-01T00:00:00.000Z";
    (bodyB.value as Record<string, unknown>).observedAt =
      "2030-01-01T00:00:01.000Z";
    bodyA.fields = [...bodyA.fields, "observedAt"].sort();
    bodyB.fields = [...bodyB.fields, "observedAt"].sort();
    const undeclaredDifferences = compare(undeclaredA, undeclaredB);
    expect(undeclaredDifferences.length).toBeGreaterThan(0);
    expect(
      undeclaredDifferences.some((difference) =>
        difference.path.includes("observedAt"),
      ),
    ).toBe(true);

    if (base.effects.deliveries.length > 0) {
      const deliveryBroken = shiftIsoDates(remapSyntheticIds(base), 60_000);
      deliveryBroken.effects.deliveries[0]!.url =
        "https://delivery.example.test/wrong?token=different";
      const deliveryDifferences = compare(base, deliveryBroken);
      expect(
        deliveryDifferences.some(
          (difference) =>
            difference.path === "effects/deliveries/0/url" &&
            difference.kind === "url",
        ),
      ).toBe(true);
    }

    if (base.effects.hooks.length > 0) {
      const hookBroken = shiftIsoDates(remapSyntheticIds(base), 60_000);
      hookBroken.effects.hooks[0]!.data = {
        user: {
          id: "synthetic-unknown-owner",
          email: fixture.user.email,
        },
      };
      const hookDifferences = compare(base, hookBroken);
      expect(
        hookDifferences.some((difference) =>
          difference.path.includes("effects/hooks/0/data/user/id"),
        ),
      ).toBe(true);
    }

    const contract = JSON.parse(
      await readFile(resolve(compatRoot, "contracts/1.7.31.json"), "utf8"),
    ) as Inventory;
    const signUpKey = caseKey(
      contract,
      "core",
      "signUpEmail",
      "POST",
      "/sign-up/email",
    );
    const getSessionKey = caseKey(
      contract,
      "core",
      "getSession",
      "GET",
      "/get-session",
    );
    const signOutKey = caseKey(
      contract,
      "core",
      "signOut",
      "POST",
      "/sign-out",
    );

    const pinned = await pin("../../better-auth");
    validatePin(pinned);
    const versionRows = await s.db.query<{ server_version: string }>(
      "SHOW server_version",
    );
    const serverVersion = versionRows.rows[0]?.server_version;
    expect(typeof serverVersion).toBe("string");
    expect(serverVersion).toMatch(/^16\./);
    const repositoryCommit = execFileSync("git", ["rev-parse", "HEAD"], {
      cwd: repoRoot,
      encoding: "utf8",
    }).trim();
    const blood = bloodVersion();

    const marker = `synthetic_secret_${randomBytes(8).toString("hex")}`;
    const bodyCanary = `synthetic_body_canary_${randomBytes(8).toString("hex")}`;
    const dbCanary = `synthetic_db_canary_${randomBytes(8).toString("hex")}`;
    const errorCanary = `synthetic_error_canary_${randomBytes(8).toString("hex")}`;
    const actualBodyToken = (
      base.actions[0]!.body!.value as { token?: string }
    ).token;
    expect(typeof actualBodyToken).toBe("string");
    const actualPasswordHash =
      base.final.database.tables.find((table) => table.table === "account")
        ?.rows[0]?.password;
    expect(typeof actualPasswordHash).toBe("string");
    if (typeof actualPasswordHash !== "string") {
      throw new Error("Synthetic password hash missing");
    }
    const actualCookie = base.final.cookies["better-auth.session_token"]?.value;
    expect(typeof actualCookie).toBe("string");
    const actualDatabaseUrl = base.environment.databaseUrl;
    const actualDatabasePassword = new URL(actualDatabaseUrl).password;
    const actualDeliveryToken =
      base.effects.deliveries.length > 0
        ? new URL(base.effects.deliveries[0]!.url).searchParams.get("token")
        : null;
    if (base.effects.deliveries.length > 0) {
      expect(typeof actualDeliveryToken).toBe("string");
    }

    const rawTrace = structuredClone(base);
    rawTrace.final.cookies["synthetic_marker_cookie"] = {
      name: "synthetic_marker_cookie",
      value: marker,
      path: "/",
      httpOnly: true,
    };
    rawTrace.environment.databaseUrl =
      `postgresql://postgres:${marker}@127.0.0.1:5432/synthetic?secret=${marker}`;
    (
      rawTrace.actions[0]!.body!.value as Record<string, unknown>
    ).syntheticBodyToken = bodyCanary;
    const rawAccountTable = rawTrace.final.database.tables.find(
      (table) => table.table === "account",
    );
    if (!rawAccountTable?.rows[0]) {
      throw new Error("Synthetic account row missing");
    }
    rawAccountTable.rows[0]!.syntheticDbSecret = dbCanary;
    rawTrace.effects.deliveries.push({
      name: "synthetic.marker.delivery",
      channel: "email",
      target: "synthetic-marker@example.test",
      url: `https://delivery.example.test/reset?token=${marker}`,
      peer: "a",
      sequence: 999,
      actionIndex: rawTrace.actions.length,
    });

    const run: Run = {
      profileId: s.profile.id,
      pin: pinned,
      repositoryCommit,
      blood,
      serverVersion: serverVersion!,
      cases: [
        { key: signUpKey, control: base, other: same },
        { key: getSessionKey, control: base, other: broken },
        {
          key: signOutKey,
          control: rawTrace,
          other: rawTrace,
          error: [
            "synthetic delivery error",
            marker,
            bodyCanary,
            dbCanary,
            errorCanary,
            actualBodyToken,
            actualPasswordHash,
            actualDeliveryToken,
          ].join(" "),
        },
      ],
    };
    const rawSerialized = JSON.stringify(run);
    const actualDeliverySecrets =
      actualDeliveryToken === null ? [] : [actualDeliveryToken];
    for (const secret of [
      marker,
      bodyCanary,
      dbCanary,
      errorCanary,
      actualBodyToken!,
      actualPasswordHash!,
      ...actualDeliverySecrets,
    ]) {
      if (!rawSerialized.includes(secret)) {
        throw new Error("Synthetic secret missing from raw fixture");
      }
    }

    const publicReport = report(run);
    const serialized = JSON.stringify(publicReport);
    for (const secret of [
      marker,
      bodyCanary,
      dbCanary,
      errorCanary,
      s.profile.keys.secret,
      actualCookie!,
      actualDatabaseUrl,
      actualDatabasePassword,
      actualBodyToken!,
      actualPasswordHash!,
      ...actualDeliverySecrets,
    ]) {
      assertSecretAbsent(serialized, secret, "public report");
    }
    expect(serialized.includes("synthetic delivery error")).toBe(false);

    expect(Object.keys(publicReport).sort()).toEqual([
      "cases",
      "commits",
      "outcomes",
      "pins",
      "profileId",
      "schemaVersion",
      "versions",
    ]);
    expect(publicReport.schemaVersion).toBe(1);
    expect(publicReport.profileId).toBe(profile.id);
    expect(publicReport.commits).toEqual({
      betterAuth: pinned.commit,
      repository: repositoryCommit,
      blood: blood.commit,
    });
    expect<unknown>(publicReport.versions).toEqual({
      node: pinned.nodeVersion,
      sdk: pinned.sdkVersion,
      betterAuth: pinned.version,
      blood: blood.version,
      postgres: serverVersion,
    });
    expect(publicReport.pins).toEqual({ betterAuth: pinned });
    expect(publicReport.cases.map((entry) => entry.key)).toEqual([
      signUpKey,
      getSessionKey,
      signOutKey,
    ]);
    expect(publicReport.cases[0]).toEqual({
      key: signUpKey,
      outcome: "match",
      differences: [],
      error: null,
    });
    expect(publicReport.cases[1]!.outcome).toBe("difference");
    expect(publicReport.cases[1]!.differences.length).toBeGreaterThan(0);
    expect(publicReport.cases[2]!.outcome).toBe("error");
    expect(publicReport.cases[2]!.error).toBe("case_error");
    expect(publicReport.outcomes).toEqual({
      total: 3,
      match: 1,
      difference: 1,
      error: 1,
    });

    const missingBothReport = report({
      ...run,
      cases: [{ key: signUpKey }],
    });
    expect(missingBothReport.cases).toEqual([
      {
        key: signUpKey,
        outcome: "error",
        differences: [],
        error: "missing_traces",
      },
    ]);
    expect(missingBothReport.outcomes).toEqual({
      total: 1,
      match: 0,
      difference: 0,
      error: 1,
    });
    const missingControlReport = report({
      ...run,
      cases: [{ key: signUpKey, other: base }],
    });
    expect(missingControlReport.cases).toEqual([
      {
        key: signUpKey,
        outcome: "error",
        differences: [],
        error: "missing_control_trace",
      },
    ]);
    const missingOtherReport = report({
      ...run,
      cases: [{ key: signUpKey, control: base }],
    });
    expect(missingOtherReport.cases).toEqual([
      {
        key: signUpKey,
        outcome: "error",
        differences: [],
        error: "missing_other_trace",
      },
    ]);
    expect(Object.keys(publicReport.cases[0]!).sort()).toEqual([
      "differences",
      "error",
      "key",
      "outcome",
    ]);
    expect(Object.keys(publicReport.cases[1]!.differences[0]!).sort()).toEqual([
      "action",
      "detail",
      "kind",
      "path",
    ]);

    const keySecret = `synthetic_key_${randomBytes(8).toString("hex")}`;
    const nestedKeySecret = `synthetic_nested_${randomBytes(8).toString("hex")}`;
    const cookieNameSecret = `better-auth.synthetic_cookie_${randomBytes(8).toString("hex")}`;
    const keyControl = structuredClone(base);
    const keyOther = structuredClone(base);
    const controlBodyValue = keyControl.actions[0]!.body!.value as Record<
      string,
      unknown
    >;
    const otherBodyValue = keyOther.actions[0]!.body!.value as Record<
      string,
      unknown
    >;
    controlBodyValue[keySecret] = "synthetic-present";
    controlBodyValue.nested = { [nestedKeySecret]: "alpha" };
    otherBodyValue.nested = { [nestedKeySecret]: "beta" };
    keyControl.actions[0]!.body!.fields = [
      ...keyControl.actions[0]!.body!.fields,
      keySecret,
    ].sort();
    keyControl.final.cookies[cookieNameSecret] = {
      name: cookieNameSecret,
      value: "synthetic-cookie-value",
      path: "/",
    };
    const keyDifferences = compare(keyControl, keyOther);
    for (const [label, secret] of [
      ["object key", keySecret],
      ["nested key", nestedKeySecret],
      ["cookie name", cookieNameSecret],
    ] as const) {
      if (!keyDifferences.some((difference) => difference.path.includes(secret))) {
        throw new Error(`Expected raw difference path to include ${label}`);
      }
    }
    const keyRun: Run = {
      ...run,
      cases: [{ key: signUpKey, control: keyControl, other: keyOther }],
    };
    const keyReport = report(keyRun);
    const keySerialized = JSON.stringify(keyReport);
    for (const secret of [keySecret, nestedKeySecret, cookieNameSecret]) {
      assertSecretAbsent(keySerialized, secret, "keyed report");
    }
    expect(keyReport.cases[0]!.outcome).toBe("difference");
    expect(keyReport.cases[0]!.differences.length).toBeGreaterThan(0);

    const directory = await mkdtemp(join("/tmp/opencode", "trace-report-"));
    try {
      const reportPath = join(directory, "report.json");
      await writeFile(reportPath, `${JSON.stringify(publicReport, null, 2)}\n`);
      const onDisk = await readFile(reportPath, "utf8");
      for (const secret of [
        marker,
        bodyCanary,
        dbCanary,
        errorCanary,
        s.profile.keys.secret,
        actualCookie!,
        actualDatabaseUrl,
        actualDatabasePassword,
        actualBodyToken!,
        actualPasswordHash!,
        ...actualDeliverySecrets,
      ]) {
        assertSecretAbsent(onDisk, secret, "report on disk");
      }
      expect(onDisk.includes("synthetic delivery error")).toBe(false);
      const keyReportPath = join(directory, "key-report.json");
      await writeFile(
        keyReportPath,
        `${JSON.stringify(keyReport, null, 2)}\n`,
      );
      const keyOnDisk = await readFile(keyReportPath, "utf8");
      for (const secret of [keySecret, nestedKeySecret, cookieNameSecret]) {
        assertSecretAbsent(keyOnDisk, secret, "keyed report on disk");
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
}, { timeout: 120_000 });
