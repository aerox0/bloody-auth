import { spawnSync } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, beforeAll, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import {
  generateDeliveryCertificates,
  startDeliverySink,
  type DeliveryCertificates,
  type DeliverySink,
} from "../harness/delivery-sink.js";
import {
  githubPeerProfile,
  startGithubPeer,
  type GithubPeer,
} from "../harness/github-peer.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import { ensureBloodHosts, ensureSchemaTool } from "../harness/probes.js";
import { referenceProfile, type Profile } from "../harness/profile.js";
import { GITHUB_ENV } from "../profiles/github.js";
import {
  SESSIONS_EMAIL_OTP_TEMPLATE,
  SESSIONS_ENV,
  SESSIONS_MAGIC_LINK_TEMPLATE,
  sessionsAdditionalAdminProfile,
  sessionsAdditionalFieldsProfile,
  sessionsAdditionalOAuthProfile,
  sessionsCustomCacheProfile,
  sessionsCustomFlagsProfile,
  sessionsCustomMutateProfile,
  sessionsDisabledProfile,
  sessionsLastLoginAllowMethodsProfile,
  sessionsLastLoginCustomProfile,
  sessionsLastLoginDbProfile,
  sessionsLastLoginFailProfile,
  sessionsLastLoginMethodsProfile,
  sessionsLastLoginResolverProfile,
  sessionsLastLoginVetoProfile,
  sessionsLimitProfile,
  sessionsMappedProfile,
  sessionsOriginProfile,
  sessionsProfile,
  sessionsSerialProfile,
  sessionsUnicodeUpperProfile,
  sessionsZeroLimitProfile,
} from "../profiles/sessions.js";

const GITHUB_CLIENT_ID = "synthetic-sessions-github-client-id";
const GITHUB_CLIENT_SECRET = randomBytes(24).toString("hex");
let certs: DeliveryCertificates | null = null;
let sink: DeliverySink | null = null;
let emailToken = "";
let githubPeer: GithubPeer | null = null;

beforeAll(async () => {
  certs = await generateDeliveryCertificates();
  emailToken = randomBytes(24).toString("hex");
  sink = await startDeliverySink({
    certPem: certs.serverCertPem,
    keyPem: certs.serverKeyPem,
    tokens: { email: emailToken },
  });
  process.env[SESSIONS_ENV.emailUrl] = `${sink.url}/email`;
  process.env[SESSIONS_ENV.emailToken] = emailToken;
  process.env[SESSIONS_ENV.trustRoots] = certs.caPath;

  githubPeer = await startGithubPeer({
    clientId: GITHUB_CLIENT_ID,
    clientSecret: GITHUB_CLIENT_SECRET,
  });
  process.env[GITHUB_ENV.clientId] = GITHUB_CLIENT_ID;
  process.env[GITHUB_ENV.clientSecret] = GITHUB_CLIENT_SECRET;
  process.env[GITHUB_ENV.authorizeUrl] = githubPeer.authorizeUrl;
  process.env[GITHUB_ENV.tokenUrl] = githubPeer.tokenUrl;
  process.env[GITHUB_ENV.userUrl] = githubPeer.userUrl;
  process.env[GITHUB_ENV.emailsUrl] = githubPeer.emailsUrl;
  process.env[GITHUB_ENV.trustRoots] = githubPeer.caPath;
});

afterAll(async () => {
  const errors: unknown[] = [];
  for (const key of [
    ...Object.values(SESSIONS_ENV),
    GITHUB_ENV.clientId,
    GITHUB_ENV.clientSecret,
    GITHUB_ENV.authorizeUrl,
    GITHUB_ENV.tokenUrl,
    GITHUB_ENV.userUrl,
    GITHUB_ENV.emailsUrl,
    GITHUB_ENV.trustRoots,
  ]) {
    delete process.env[key];
  }
  for (const close of [
    () => sink?.close(),
    () => certs?.close(),
    () => githubPeer?.close(),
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

function uniqueEmail(label: string): string {
  return `${label}-${randomBytes(6).toString("hex")}@example.test`;
}

function syntheticPassword(): string {
  return `Synthetic-Pass-${randomBytes(8).toString("hex")}`;
}

function cookiePair(cookie: string): { name: string; value: string } {
  const first = cookie.split(";")[0] ?? "";
  const eq = first.indexOf("=");
  if (eq <= 0) return { name: first, value: "" };
  return { name: first.slice(0, eq), value: first.slice(eq + 1) };
}

function findSetCookie(response: Response, name: string): string | undefined {
  return response.headers
    .getSetCookie()
    .find((entry) => cookiePair(entry).name === name);
}

function cookieValueFromResponse(response: Response, name: string): string | undefined {
  const entry = findSetCookie(response, name);
  return entry === undefined ? undefined : cookiePair(entry).value;
}

function cookieMapFromHeader(cookie: string): Map<string, string> {
  const map = new Map<string, string>();
  for (const part of cookie.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf("=");
    if (eq > 0) map.set(trimmed.slice(0, eq), trimmed.slice(eq + 1));
  }
  return map;
}

function applySetCookies(base: string, response: Response): string {
  const map = cookieMapFromHeader(base);
  for (const entry of response.headers.getSetCookie()) {
    const first = entry.split(";")[0] ?? "";
    const eq = first.indexOf("=");
    if (eq <= 0) continue;
    const name = first.slice(0, eq);
    const value = first.slice(eq + 1);
    if (value.length === 0 || /;\s*max-age=0\b/i.test(entry)) map.delete(name);
    else map.set(name, value);
  }
  return [...map.entries()].map(([name, value]) => `${name}=${value}`).join("; ");
}

function cookieHeaderFromResponse(response: Response): string {
  return applySetCookies("", response);
}

async function postJson(
  side: Side,
  origin: string,
  path: string,
  body: object,
  cookie?: string,
): Promise<Response> {
  const headers: Record<string, string> = {
    "content-type": "application/json",
    origin,
  };
  if (cookie) headers.cookie = cookie;
  return side.request(path, {
    method: "POST",
    credentials: "omit",
    headers,
    body: JSON.stringify(body),
  });
}

async function getWithCookie(
  side: Side,
  origin: string,
  path: string,
  cookie?: string,
): Promise<Response> {
  const headers: Record<string, string> = { origin };
  if (cookie) headers.cookie = cookie;
  return side.request(path, {
    method: "GET",
    credentials: "omit",
    headers,
  });
}

async function githubCallbackFor(
  side: Side,
  startUrl: string,
  startResponse: Response,
): Promise<Response> {
  const peer = githubPeer;
  if (!peer) throw new Error("github peer unavailable");
  const state = new URL(startUrl).searchParams.get("state") ?? "";
  const startJar = applySetCookies("", startResponse);
  const authorization = peer.authorizeFromUrl(startUrl);
  return side.request(
    `/callback/github?code=${encodeURIComponent(authorization.code)}&state=${encodeURIComponent(state)}`,
    {
      method: "GET",
      credentials: "omit",
      headers: { cookie: startJar },
    },
  );
}

async function directOp(side: Side, operation: string, input: object): Promise<unknown> {
  try {
    return await side.direct(operation, input);
  } catch (error) {
    throw new Error(
      `direct ${operation} failed: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

function latestEmailReceipt(recipient: string, template: string): {
  body: string;
  link: string;
} {
  const receipts = (sink?.receipts ?? []).filter(
    (receipt) =>
      receipt.channel === "email" &&
      receipt.recipient === recipient &&
      receipt.template === template,
  );
  const receipt = receipts[receipts.length - 1];
  if (!receipt) throw new Error(`missing delivery receipt for ${recipient}`);
  return { body: receipt.body, link: decodeURIComponent(receipt.link) };
}

function latestEmailCode(recipient: string, template: string): string {
  const receipt = latestEmailReceipt(recipient, template);
  const match = /(\d{6,64})/.exec(receipt.body);
  if (!match) throw new Error("email receipt missing code");
  return match[1]!;
}

function latestMagicLinkToken(recipient: string): string {
  const receipt = latestEmailReceipt(recipient, SESSIONS_MAGIC_LINK_TEMPLATE);
  const token = new URL(receipt.link).searchParams.get("token");
  if (!token) throw new Error("magic link missing token");
  return token;
}

function userColumns(s: Pair): Promise<string[]> {
  return s.db
    .query<{ column_name: string }>(
      "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'user' ORDER BY column_name",
    )
    .then((result) => result.rows.map((row) => row.column_name));
}

function sessionColumns(s: Pair): Promise<string[]> {
  return s.db
    .query<{ column_name: string }>(
      "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'session' ORDER BY column_name",
    )
    .then((result) => result.rows.map((row) => row.column_name));
}

async function userRowByEmail(
  s: Pair,
  email: string,
): Promise<Record<string, unknown> | undefined> {
  const result = await s.db.query('SELECT * FROM "user" WHERE "email" = $1', [email]);
  return result.rows[0] as Record<string, unknown> | undefined;
}

async function sessionCountForUser(s: Pair, userId: string): Promise<number> {
  const result = await s.db.query<{ n: number }>(
    'SELECT COUNT(*)::int AS n FROM "session" WHERE "userId" = $1',
    [userId],
  );
  return result.rows[0]!.n;
}

function multiSessionSetCookies(response: Response): string[] {
  return response.headers
    .getSetCookie()
    .filter((entry) =>
      cookiePair(entry).name.startsWith("better-auth.session_token_multi-"),
    );
}

function uniquePhone(): string {
  return `+1${Math.floor(100000000 + Math.random() * 900000000)}`;
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32Decode(text: string): Buffer {
  const clean = text.toUpperCase().replace(/=+$/g, "");
  let buffer = 0;
  let bits = 0;
  const out: number[] = [];
  for (const char of clean) {
    const value = BASE32_ALPHABET.indexOf(char);
    if (value < 0) throw new Error(`invalid base32 character: ${char}`);
    buffer = (buffer << 5) | value;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      out.push((buffer >> bits) & 0xff);
    }
  }
  return Buffer.from(out);
}

function totpFromUri(uri: string, timeMs: number = Date.now()): string {
  const parsed = new URL(uri);
  const secret = parsed.searchParams.get("secret");
  if (!secret) throw new Error("totp URI missing secret");
  const digits = Number(parsed.searchParams.get("digits") ?? "6");
  const period = Number(parsed.searchParams.get("period") ?? "30");
  const key = base32Decode(secret);
  const counter = Math.floor(timeMs / 1000 / period);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac("sha1", key).update(msg).digest();
  const offset = digest[digest.length - 1]! & 0x0f;
  const binary =
    ((digest[offset]! & 0x7f) << 24) |
    ((digest[offset + 1]! & 0xff) << 16) |
    ((digest[offset + 2]! & 0xff) << 8) |
    (digest[offset + 3]! & 0xff);
  return String(binary % 10 ** digits).padStart(digits, "0");
}

function sqlLiteral(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

async function withRenamedPublicTable<T>(
  s: Pair,
  table: string,
  run: () => Promise<T>,
): Promise<T> {
  const suffix = randomBytes(6).toString("hex");
  const hidden = `${table}_hidden_${suffix}`;
  await s.db.query(`ALTER TABLE "public"."${table}" RENAME TO "${hidden}"`);
  try {
    return await run();
  } finally {
    await s.db.query(
      `ALTER TABLE IF EXISTS "public"."${hidden}" RENAME TO "${table}"`,
    );
  }
}

async function installSessionDeleteFailure(
  s: Pair,
  token: string,
): Promise<() => Promise<void>> {
  const suffix = randomBytes(6).toString("hex");
  const fn = `sessions_fail_delete_fn_${suffix}`;
  const trg = `sessions_fail_delete_trg_${suffix}`;
  await s.db.query(
    `CREATE OR REPLACE FUNCTION public."${fn}"()
     RETURNS trigger LANGUAGE plpgsql AS $$
     BEGIN
       IF OLD."token" = TG_ARGV[0] THEN
         RAISE EXCEPTION 'injected session delete failure';
       END IF;
       RETURN OLD;
     END
     $$`,
  );
  await s.db.query(
    `CREATE TRIGGER "${trg}" BEFORE DELETE ON "public"."session"
     FOR EACH ROW EXECUTE FUNCTION public."${fn}"(${sqlLiteral(token)})`,
  );
  return async () => {
    await s.db
      .query(`DROP TRIGGER IF EXISTS "${trg}" ON "public"."session"`)
      .catch(() => {});
    await s.db
      .query(`DROP FUNCTION IF EXISTS public."${fn}"()`)
      .catch(() => {});
  };
}

async function installSessionDeleteRenameUser(
  s: Pair,
  token: string,
): Promise<() => Promise<void>> {
  const suffix = randomBytes(6).toString("hex");
  const fn = `sessions_delete_hide_user_fn_${suffix}`;
  const trg = `sessions_delete_hide_user_trg_${suffix}`;
  const hidden = `user_hidden_${suffix}`;
  await s.db.query(
    `CREATE OR REPLACE FUNCTION public."${fn}"()
     RETURNS trigger LANGUAGE plpgsql AS $$
     BEGIN
       IF OLD."token" = TG_ARGV[0] THEN
         ALTER TABLE "public"."user" RENAME TO "${hidden}";
       END IF;
       RETURN OLD;
     END
     $$`,
  );
  await s.db.query(
    `CREATE TRIGGER "${trg}" AFTER DELETE ON "public"."session"
     FOR EACH ROW EXECUTE FUNCTION public."${fn}"(${sqlLiteral(token)})`,
  );
  return async () => {
    await s.db
      .query(`DROP TRIGGER IF EXISTS "${trg}" ON "public"."session"`)
      .catch(() => {});
    await s.db
      .query(`DROP FUNCTION IF EXISTS public."${fn}"()`)
      .catch(() => {});
    const exists = await s.db
      .query<{ present: boolean }>(
        `SELECT to_regclass('public.${hidden}') IS NOT NULL AS present`,
      )
      .catch(() => ({ rows: [{ present: false }] }));
    if (exists.rows[0]?.present) {
      await s.db
        .query(`ALTER TABLE "public"."${hidden}" RENAME TO "user"`)
        .catch(() => {});
    }
  };
}

async function installUserLookupFailureAfterSessionInsert(
  s: Pair,
): Promise<() => Promise<void>> {
  const suffix = randomBytes(6).toString("hex");
  const base = `user_base_${suffix}`;
  const guard = `sessions_user_select_guard_${suffix}`;
  const flagTable = `sessions_user_fail_flag_${suffix}`;
  const setter = `sessions_user_fail_set_${suffix}`;
  const trigger = `sessions_user_fail_trigger_${suffix}`;
  await s.db.query(
    `CREATE TABLE "public"."${flagTable}" (active boolean PRIMARY KEY DEFAULT true)`,
  );
  await s.db.query(
    `ALTER TABLE "public"."user" RENAME TO "${base}"`,
  );
  await s.db.query(
    `CREATE OR REPLACE FUNCTION public."${guard}"() RETURNS boolean LANGUAGE plpgsql AS $$
     BEGIN
       IF current_query() ILIKE 'SELECT "id"::text AS "id"%'
         AND current_query() ILIKE '%WHERE "id" =%'
         AND EXISTS (SELECT 1 FROM "public"."${flagTable}" WHERE active)
       THEN
         RAISE EXCEPTION 'injected user select failure';
       END IF;
       RETURN true;
     END
     $$`,
  );
  await s.db.query(
    `CREATE VIEW "public"."user" AS SELECT * FROM "public"."${base}" WHERE public."${guard}"()`,
  );
  await s.db.query(
    `CREATE OR REPLACE FUNCTION public."${setter}"() RETURNS trigger LANGUAGE plpgsql AS $$
     BEGIN
       INSERT INTO "public"."${flagTable}" (active) VALUES (true) ON CONFLICT DO NOTHING;
       RETURN NEW;
     END
     $$`,
  );
  await s.db.query(
    `CREATE TRIGGER "${trigger}" AFTER INSERT ON "public"."session"
     FOR EACH ROW EXECUTE FUNCTION public."${setter}"()`,
  );
  return async () => {
    await s.db
      .query(`DROP TRIGGER IF EXISTS "${trigger}" ON "public"."session"`)
      .catch(() => {});
    await s.db
      .query(`DROP VIEW IF EXISTS "public"."user"`)
      .catch(() => {});
    await s.db
      .query(`ALTER TABLE IF EXISTS "public"."${base}" RENAME TO "user"`)
      .catch(() => {});
    await s.db
      .query(`DROP FUNCTION IF EXISTS public."${guard}"()`)
      .catch(() => {});
    await s.db
      .query(`DROP FUNCTION IF EXISTS public."${setter}"()`)
      .catch(() => {});
    await s.db
      .query(`DROP TABLE IF EXISTS "public"."${flagTable}"`)
      .catch(() => {});
  };
}

async function installSelectFailureView(
  s: Pair,
  table: "session" | "user",
  guardSql: string,
): Promise<() => Promise<void>> {
  const suffix = randomBytes(6).toString("hex");
  const base = `${table}_base_${suffix}`;
  const fn = `sessions_${table}_select_guard_${suffix}`;
  await s.db.query(
    `ALTER TABLE "public"."${table}" RENAME TO "${base}"`,
  );
  await s.db.query(
    `CREATE OR REPLACE FUNCTION public."${fn}"() RETURNS boolean LANGUAGE plpgsql AS $$
     BEGIN
       ${guardSql}
       RETURN true;
     END
     $$`,
  );
  await s.db.query(
    `CREATE VIEW "public"."${table}" AS SELECT * FROM "public"."${base}" WHERE public."${fn}"()`,
  );
  return async () => {
    await s.db
      .query(`DROP VIEW IF EXISTS "public"."${table}"`)
      .catch(() => {});
    await s.db
      .query(`ALTER TABLE IF EXISTS "public"."${base}" RENAME TO "${table}"`)
      .catch(() => {});
    await s.db
      .query(`DROP FUNCTION IF EXISTS public."${fn}"()`)
      .catch(() => {});
  };
}

async function expectSchemaToolParity(s: Pair, label: string): Promise<void> {
  const schemaTool = await ensureSchemaTool();
  const configPath = join(
    "/tmp/opencode",
    `sessions-${label}-schema-${randomBytes(6).toString("hex")}.toml`,
  );
  await writeFile(configPath, renderBloodHostConfig(s.profile), "utf8");
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    BETTER_AUTH_URL: s.profile.origin,
    BETTER_AUTH_SECRET: s.profile.keys.secret,
    DATABASE_URL: s.db.options.connectionString ?? "",
  };
  delete env.BETTER_AUTH_SECRETS;
  try {
    const check = spawnSync(schemaTool, ["check", configPath], {
      cwd: join(process.cwd(), ".."),
      env,
      encoding: "utf8",
      timeout: 30_000,
    });
    expect(check.status, check.stderr).toBe(0);
    const preview = spawnSync(schemaTool, ["preview", configPath], {
      cwd: join(process.cwd(), ".."),
      env,
      encoding: "utf8",
      timeout: 30_000,
    });
    expect(preview.status, preview.stderr).toBe(0);
    const apply = spawnSync(schemaTool, ["apply", configPath], {
      cwd: join(process.cwd(), ".."),
      env,
      encoding: "utf8",
      timeout: 30_000,
    });
    expect(apply.status, apply.stderr).toBe(0);
  } finally {
    await rm(configPath, { force: true });
  }
}

// ---------------------------------------------------------------------------
// Required scenario: switch device sessions with public custom projections
// ---------------------------------------------------------------------------

scenario("sessions", async (s) => {
  const adaEmail = uniqueEmail("ada");
  const ada = await s.a.post("/sign-up/email", {
    name: "Ada Lovelace",
    email: adaEmail,
    password: syntheticPassword(),
    nickname: "Ada",
  });
  expect(ada.status).toBe(200);
  const adaBody = (await ada.json()) as { token?: string };
  expect(typeof adaBody.token).toBe("string");
  const sessionToken = adaBody.token!;

  const grace = await s.a.post("/sign-up/email", {
    name: "Grace Hopper",
    email: uniqueEmail("grace"),
    password: syntheticPassword(),
    nickname: "Grace",
  });
  expect(grace.status).toBe(200);

  expect((await s.b.post("/multi-session/set-active",{sessionToken})).ok).toBe(true)
  const view = await (await s.a.get("/get-session")).json()
  // @ts-expect-error response JSON is typed unknown by the test harness
  expect(view.label).toBe("Ada")
  // @ts-expect-error response JSON is typed unknown by the test harness
  expect(view.user).not.toHaveProperty("staffNote");
});

// ---------------------------------------------------------------------------
// Multi-session device cookies, list, switch, revoke, limits and sign-out
// ---------------------------------------------------------------------------

it("sessions multi-session device lifecycle and limits", async () => {
  await runPair(sessionsProfile, async (s) => {
    const origin = s.profile.origin;
    const adaEmail = uniqueEmail("ada");
    const graceEmail = uniqueEmail("grace");
    const ada = await postJson(s.a, origin, "/sign-up/email", {
      name: "Ada Lovelace",
      email: adaEmail,
      password: syntheticPassword(),
      nickname: "Ada",
    });
    expect(ada.status).toBe(200);
    const adaBody = (await ada.json()) as { token: string; user: Record<string, unknown> };
    const tokenA = adaBody.token;
    expect(adaBody.user.nickname).toBe("Ada");
    expect(adaBody.user).not.toHaveProperty("staffNote");
    const multiNameA = `better-auth.session_token_multi-${tokenA.toLowerCase()}`;
    const multiEntryA = findSetCookie(ada, multiNameA);
    expect(multiEntryA).toBeDefined();
    expect(multiEntryA).toContain("HttpOnly");
    expect(multiEntryA).toContain("Path=/");
    expect(multiEntryA).toContain("Max-Age=");
    const multiValueA = cookiePair(multiEntryA!).value;
    expect(decodeURIComponent(multiValueA).startsWith(`${tokenA}.`)).toBe(true);
    const sessionEntryA = findSetCookie(ada, "better-auth.session_token");
    expect(sessionEntryA).toBeDefined();

    const grace = await postJson(s.a, origin, "/sign-up/email", {
      name: "Grace Hopper",
      email: graceEmail,
      password: syntheticPassword(),
      nickname: "Grace",
    });
    expect(grace.status).toBe(200);
    const graceBody = (await grace.json()) as { token: string; user: Record<string, unknown> };
    const tokenB = graceBody.token;
    const multiNameB = `better-auth.session_token_multi-${tokenB.toLowerCase()}`;
    const multiValueB = cookieValueFromResponse(grace, multiNameB);
    expect(multiValueB).toBeDefined();
    expect(findSetCookie(grace, "better-auth.session_token")).toBeDefined();

    let jar = applySetCookies("", ada);
    jar = applySetCookies(jar, grace);
    const cookieHeader = jar;

    // list-device-sessions returns public session/user projections in cookie order.
    const list = await getWithCookie(s.a, origin, "/multi-session/list-device-sessions", cookieHeader);
    expect(list.status).toBe(200);
    const listText = await list.text();
    const listBody = JSON.parse(listText) as Array<{
      session: Record<string, unknown>;
      user: Record<string, unknown>;
    }>;
    expect(listBody).toHaveLength(2);
    expect(listBody.map((entry) => entry.user.email)).toEqual([adaEmail, graceEmail]);
    expect(listBody[0]!.user.nickname).toBe("Ada");
    expect(listBody[0]!.user).not.toHaveProperty("staffNote");
    expect(listBody[0]!.session.theme).toBe("light");
    expect(listBody[0]!.session).not.toHaveProperty("sessionNote");
    expect(listText).not.toContain("staff-only-note");
    expect(listText).not.toContain("session-hidden-note");

    // No cookie -> empty list; no session required.
    const emptyList = await s.b.request("/multi-session/list-device-sessions", {
      method: "GET",
      credentials: "omit",
    });
    expect(emptyList.status).toBe(200);
    expect(await emptyList.json()).toEqual([]);

    // set-active switches the chosen signed device session into the cookie jar.
    const switched = await postJson(
      s.b,
      origin,
      "/multi-session/set-active",
      { sessionToken: tokenA },
      cookieHeader,
    );
    expect(switched.status).toBe(200);
    const switchedBody = (await switched.json()) as {
      session: { token: string };
      user: { email: string; nickname?: string };
    };
    expect(switchedBody.session.token).toBe(tokenA);
    expect(switchedBody.user.email).toBe(adaEmail);
    expect(switchedBody.user.nickname).toBe("Ada");
    const activeAfterSwitch = await getWithCookie(
      s.a,
      origin,
      "/get-session",
      applySetCookies(cookieHeader, switched),
    );
    expect(activeAfterSwitch.status).toBe(200);
    const activeBody = (await activeAfterSwitch.json()) as {
      label: string;
      user: { email: string; nickname?: string };
    };
    expect(activeBody.user.email).toBe(adaEmail);
    expect(activeBody.label).toBe("Ada");

    // set-active accepts only multi-session cookies (no active session cookie).
    const multiOnly = cookieHeader
      .split("; ")
      .filter((pair) => !pair.startsWith("better-auth.session_token="))
      .join("; ");
    const multiOnlySwitch = await postJson(
      s.b,
      origin,
      "/multi-session/set-active",
      { sessionToken: tokenB },
      multiOnly,
    );
    expect(multiOnlySwitch.status).toBe(200);
    const multiOnlyBody = (await multiOnlySwitch.json()) as {
      session: { token: string };
      user: { email: string };
    };
    expect(multiOnlyBody.session.token).toBe(tokenB);
    expect(multiOnlyBody.user.email).toBe(graceEmail);
    expect(findSetCookie(multiOnlySwitch, "better-auth.session_token")).toBeDefined();

    // Body validation matches zod schema messages.
    const missingToken = await postJson(s.a, origin, "/multi-session/set-active", {}, cookieHeader);
    expect(missingToken.status).toBe(400);
    expect(await missingToken.json()).toMatchObject({
      code: "VALIDATION_ERROR",
      message: "[body.sessionToken] Invalid input: expected string, received undefined",
    });
    const badTokenType = await postJson(
      s.a,
      origin,
      "/multi-session/set-active",
      { sessionToken: 42 },
      cookieHeader,
    );
    expect(badTokenType.status).toBe(400);
    expect(await badTokenType.json()).toMatchObject({
      code: "VALIDATION_ERROR",
      message: "[body.sessionToken] Invalid input: expected string, received number",
    });
    const badRevokeBody = await postJson(
      s.a,
      origin,
      "/multi-session/revoke",
      { sessionToken: false },
      cookieHeader,
    );
    expect(badRevokeBody.status).toBe(400);
    expect(await badRevokeBody.json()).toMatchObject({
      code: "VALIDATION_ERROR",
      message: "[body.sessionToken] Invalid input: expected string, received boolean",
    });

    // Revoke requires an active session.
    const revokeUnauth = await postJson(
      s.a,
      origin,
      "/multi-session/revoke",
      { sessionToken: tokenA },
      multiOnly,
    );
    expect(revokeUnauth.status).toBe(401);
    expect(await revokeUnauth.json()).toMatchObject({
      code: "UNAUTHORIZED",
      message: "Unauthorized",
    });

    // Revoke a non-active session deletes it and expires its device cookie while
    // keeping the active session cookie untouched.
    const revokeNonActive = await postJson(
      s.a,
      origin,
      "/multi-session/revoke",
      { sessionToken: tokenA },
      cookieHeader,
    );
    expect(revokeNonActive.status, await revokeNonActive.clone().text()).toBe(200);
    expect(await revokeNonActive.json()).toEqual({ status: true });
    expect(findSetCookie(revokeNonActive, multiNameA)).toMatch(/Max-Age=0/i);
    expect(findSetCookie(revokeNonActive, "better-auth.session_token")).toBeUndefined();
    expect(await sessionCountForUser(s, String(adaBody.user.id))).toBe(0);
    const stillActive = await getWithCookie(
      s.a,
      origin,
      "/get-session",
      applySetCookies(cookieHeader, revokeNonActive),
    );
    const stillActiveBody = (await stillActive.json()) as {
      session: { token: string };
      user: { email: string };
    };
    expect(stillActiveBody.session.token).toBe(tokenB);
    expect(stillActiveBody.user.email).toBe(graceEmail);

    // Signing up a third user adds its device cookie; revoking the active
    // third session switches to the first remaining held session (tokenB).
    const third = await postJson(
      s.a,
      origin,
      "/sign-up/email",
      {
        name: "Third User",
        email: uniqueEmail("third"),
        password: syntheticPassword(),
        nickname: "Third",
      },
      applySetCookies(cookieHeader, revokeNonActive),
    );
    expect(third.status).toBe(200);
    const thirdBody = (await third.json()) as { token: string };
    const afterThirdJar = applySetCookies(applySetCookies(cookieHeader, revokeNonActive), third);
    const revokeActive = await postJson(
      s.a,
      origin,
      "/multi-session/revoke",
      { sessionToken: thirdBody.token },
      afterThirdJar,
    );
    expect(revokeActive.status).toBe(200);
    expect(await revokeActive.json()).toEqual({ status: true });
    expect(findSetCookie(revokeActive, `better-auth.session_token_multi-${thirdBody.token.toLowerCase()}`)).toMatch(/Max-Age=0/i);
    const nextSessionEntry = findSetCookie(revokeActive, "better-auth.session_token");
    expect(nextSessionEntry).toBeDefined();
    expect(decodeURIComponent(cookiePair(nextSessionEntry!).value).startsWith(`${tokenB}.`)).toBe(true);
    const graceId = String(graceBody.user.id);
    expect(await sessionCountForUser(s, graceId)).toBe(1);

    // Revoking the last held active session expires session cookies.
    const revokeLast = await postJson(
      s.a,
      origin,
      "/multi-session/revoke",
      { sessionToken: tokenB },
      applySetCookies(afterThirdJar, revokeActive),
    );
    expect(revokeLast.status).toBe(200);
    expect(await revokeLast.json()).toEqual({ status: true });
    expect(findSetCookie(revokeLast, "better-auth.session_token")).toMatch(/Max-Age=0/i);
    expect(await sessionCountForUser(s, graceId)).toBe(0);

    // Revoked/stale multi cookie cannot activate and is expired.
    const stale = await postJson(
      s.b,
      origin,
      "/multi-session/set-active",
      { sessionToken: tokenA },
      `${multiNameA}=${multiValueA}`,
    );
    expect(stale.status).toBe(401);
    expect(await stale.json()).toMatchObject({
      code: "INVALID_SESSION_TOKEN",
      message: "Invalid session token",
    });
    expect(findSetCookie(stale, multiNameA)).toMatch(/Max-Age=0/i);

    // Revoke invalid/missing cookie -> INVALID_SESSION_TOKEN.
    const activeOnlySignup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Active Only",
      email: uniqueEmail("active-only"),
      password: syntheticPassword(),
      nickname: "Active Only",
    });
    expect(activeOnlySignup.status).toBe(200);
    const activeOnlyCookie = cookieHeaderFromResponse(activeOnlySignup);
    const missingMulti = await postJson(
      s.a,
      origin,
      "/multi-session/revoke",
      { sessionToken: tokenA },
      activeOnlyCookie,
    );
    expect(missingMulti.status).toBe(401);
    expect(await missingMulti.json()).toMatchObject({
      code: "INVALID_SESSION_TOKEN",
      message: "Invalid session token",
    });

    // Signed cookie value is authoritative, not the body-named cookie slot:
    // a valid multi cookie for caller C placed under D's cookie name cannot
    // revoke D's session.
    const callerEmail = uniqueEmail("bind-caller");
    const otherEmail = uniqueEmail("bind-other");
    const callerSignup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Bind Caller",
      email: callerEmail,
      password: syntheticPassword(),
      nickname: "Caller",
    });
    expect(callerSignup.status).toBe(200);
    const callerBody = (await callerSignup.json()) as { token: string };
    const callerCookie = cookieHeaderFromResponse(callerSignup);
    const callerMultiName = `better-auth.session_token_multi-${callerBody.token.toLowerCase()}`;
    const callerMultiValue = cookieValueFromResponse(callerSignup, callerMultiName);
    expect(callerMultiValue).toBeDefined();
    const otherSignup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Bind Other",
      email: otherEmail,
      password: syntheticPassword(),
      nickname: "Other",
    });
    expect(otherSignup.status).toBe(200);
    const otherBody = (await otherSignup.json()) as { token: string };
    const otherCookie = cookieHeaderFromResponse(otherSignup);
    const forgedCookie = `${callerCookie}; better-auth.session_token_multi-${otherBody.token.toLowerCase()}=${callerMultiValue}`;
    const craftedRevoke = await postJson(
      s.a,
      origin,
      "/multi-session/revoke",
      { sessionToken: otherBody.token },
      forgedCookie,
    );
    expect(craftedRevoke.status).toBe(200);
    expect(await craftedRevoke.json()).toEqual({ status: true });
    const otherAfter = await getWithCookie(s.a, origin, "/get-session", otherCookie);
    expect(otherAfter.status).toBe(200);
    const otherAfterBody = (await otherAfter.json()) as { session: { token: string }; user: { email: string } };
    expect(otherAfterBody.session.token).toBe(otherBody.token);
    expect(otherAfterBody.user.email).toBe(otherEmail);

    // Sign-out expires every held multi cookie and deletes all device sessions.
    const signOutUserA = await postJson(s.a, origin, "/sign-up/email", {
      name: "Sign Out A",
      email: uniqueEmail("signout-a"),
      password: syntheticPassword(),
      nickname: "Out A",
    });
    expect(signOutUserA.status).toBe(200);
    const signOutUserB = await postJson(s.a, origin, "/sign-up/email", {
      name: "Sign Out B",
      email: uniqueEmail("signout-b"),
      password: syntheticPassword(),
      nickname: "Out B",
    });
    expect(signOutUserB.status).toBe(200);
    let signOutJar = applySetCookies("", signOutUserA);
    signOutJar = applySetCookies(signOutJar, signOutUserB);
    const signOut = await postJson(s.a, origin, "/sign-out", {}, signOutJar);
    expect(signOut.status).toBe(200);
    const signOutEntries = signOut.headers.getSetCookie();
    expect(signOutEntries.filter((entry) => cookiePair(entry).name.includes("_multi-"))).toHaveLength(2);
    expect(signOutEntries.every((entry) => entry.includes("_multi-") ? /Max-Age=0/i.test(entry) : true)).toBe(true);
    const signedOutUserIds = [
      ((await signOutUserA.json()) as { user: { id: string } }).user.id,
      ((await signOutUserB.json()) as { user: { id: string } }).user.id,
    ];
    for (const id of signedOutUserIds) {
      expect(await sessionCountForUser(s, String(id))).toBe(0);
    }
    const listAfterSignOut = await getWithCookie(
      s.a,
      origin,
      "/multi-session/list-device-sessions",
      applySetCookies(signOutJar, signOut),
    );
    expect(await listAfterSignOut.json()).toEqual([]);

    // Fault-injected multi-session DB failures: target the Blood side in mixed
    // pairings and the reference control in upstream/upstream, with every
    // trigger/rename scoped to this pairing's isolated database.
    const faultSide = s.pairing.a === "blood" ? s.a : s.b;
    const faultSideIsBlood =
      s.pairing.a === "blood" || s.pairing.b === "blood";
    const signUpFault = async (label: string, jar?: string) => {
      const response = await postJson(
        faultSide,
        origin,
        "/sign-up/email",
        {
          name: `Fault ${label}`,
          email: uniqueEmail(label),
          password: syntheticPassword(),
          nickname: label,
        },
        jar,
      );
      expect(response.status, label).toBe(200);
      const body = (await response.json()) as {
        token: string;
        user: { id: string; email: string };
      };
      return { response, body, jar: applySetCookies(jar ?? "", response) };
    };

    // List and set-active lookup failure (session relation unavailable).
    {
      const a = await signUpFault("fault-list-a");
      const b = await signUpFault("fault-list-b", a.jar);
      const listLookup = await withRenamedPublicTable(s, "session", () =>
        getWithCookie(
          faultSide,
          origin,
          "/multi-session/list-device-sessions",
          b.jar,
        ),
      );
      expect(listLookup.status).toBe(500);
      const setActiveLookup = await withRenamedPublicTable(s, "session", () =>
        postJson(
          faultSide,
          origin,
          "/multi-session/set-active",
          { sessionToken: a.body.token },
          b.jar,
        ),
      );
      expect(setActiveLookup.status).toBe(500);
    }

    // Revoke delete failure preserves the refreshed session Set-Cookie headers.
    {
      const user = await signUpFault("fault-revoke-delete");
      await s.db.query(
        'UPDATE "public"."session" SET "expiresAt" = now() + interval \'60 seconds\' WHERE "token" = $1',
        [user.body.token],
      );
      const cleanup = await installSessionDeleteFailure(s, user.body.token);
      try {
        const revoked = await postJson(
          faultSide,
          origin,
          "/multi-session/revoke",
          { sessionToken: user.body.token },
          user.jar,
        );
        expect(revoked.status).toBe(500);
        if (faultSideIsBlood) {
          expect(findSetCookie(revoked, "better-auth.session_token")).toBeDefined();
        }
      } finally {
        await cleanup();
      }
    }

    // Revoke post-delete next-session lookup failure preserves expiry/refresh
    // Set-Cookie headers (the active delete renames the user relation).
    {
      const next = await signUpFault("fault-revoke-next-a");
      const active = await signUpFault("fault-revoke-next-b", next.jar);
      await s.db.query(
        'UPDATE "public"."session" SET "expiresAt" = now() + interval \'60 seconds\' WHERE "token" = $1',
        [active.body.token],
      );
      const cleanup = await installSessionDeleteRenameUser(s, active.body.token);
      try {
        const revoked = await postJson(
          faultSide,
          origin,
          "/multi-session/revoke",
          { sessionToken: active.body.token },
          active.jar,
        );
        expect(revoked.status).toBe(500);
        if (faultSideIsBlood) {
          expect(
            findSetCookie(
              revoked,
              `better-auth.session_token_multi-${active.body.token.toLowerCase()}`,
            ),
          ).toMatch(/Max-Age=0/i);
          expect(findSetCookie(revoked, "better-auth.session_token")).toBeDefined();
        }
      } finally {
        await cleanup();
      }
    }

    // Sign-out cleanup delete failure preserves core expiry headers and every
    // device-cookie expiry header accumulated by the after hook.
    {
      const first = await signUpFault("fault-signout-a");
      const second = await signUpFault("fault-signout-b", first.jar);
      const cleanup = await installSessionDeleteFailure(s, first.body.token);
      try {
        const signedOut = await postJson(
          faultSide,
          origin,
          "/sign-out",
          {},
          second.jar,
        );
        expect(signedOut.status).toBe(500);
        if (faultSideIsBlood) {
          expect(
            findSetCookie(
              signedOut,
              `better-auth.session_token_multi-${first.body.token.toLowerCase()}`,
            ),
          ).toMatch(/Max-Age=0/i);
          expect(
            findSetCookie(
              signedOut,
              `better-auth.session_token_multi-${second.body.token.toLowerCase()}`,
            ),
          ).toMatch(/Max-Age=0/i);
        }
      } finally {
        await cleanup();
      }
    }

    // After-hook new-session lookup failure (Blood re-queries the inserted
    // session; the reference uses its in-memory newSession). A view guard makes
    // only SELECTs on the session relation fail after the INSERT commits.
    {
      const cleanup = await installSelectFailureView(
        s,
        "session",
        `IF current_query() ILIKE 'select%' THEN RAISE EXCEPTION 'injected session select failure'; END IF;`,
      );
      try {
        const response = await postJson(faultSide, origin, "/sign-up/email", {
          name: "Fault After Session Lookup",
          email: uniqueEmail("fault-after-session"),
          password: syntheticPassword(),
          nickname: "After Session",
        });
        if (faultSideIsBlood) {
          expect(response.status).toBe(500);
          expect(findSetCookie(response, "better-auth.session_token")).toBeDefined();
        } else {
          expect(response.status).toBe(200);
        }
      } finally {
        await cleanup();
      }
    }

    // After-hook new-user lookup failure (Blood re-queries the inserted user).
    // The session insert trigger arms the failure after the INSERT commits.
    {
      const cleanup = await installUserLookupFailureAfterSessionInsert(s);
      try {
        const response = await postJson(faultSide, origin, "/sign-up/email", {
          name: "Fault After User Lookup",
          email: uniqueEmail("fault-after-user"),
          password: syntheticPassword(),
          nickname: "After User",
        });
        if (faultSideIsBlood) {
          expect(response.status).toBe(500);
          expect(findSetCookie(response, "better-auth.session_token")).toBeDefined();
        } else {
          expect(response.status).toBe(200);
        }
      } finally {
        await cleanup();
      }
    }

    // Device-cleanup after-hook delete failure preserves the new session cookie
    // and the accumulated old device-cookie expiry header.
    {
      const email = uniqueEmail("fault-after-delete");
      const password = syntheticPassword();
      const first = await postJson(faultSide, origin, "/sign-up/email", {
        name: "Fault After Delete",
        email,
        password,
        nickname: "After Delete",
      });
      expect(first.status).toBe(200);
      const firstBody = (await first.json()) as { token: string };
      const firstJar = cookieHeaderFromResponse(first);
      const cleanup = await installSessionDeleteFailure(s, firstBody.token);
      try {
        const signedIn = await postJson(
          faultSide,
          origin,
          "/sign-in/email",
          { email, password },
          firstJar,
        );
        expect(signedIn.status).toBe(500);
        if (faultSideIsBlood) {
          expect(findSetCookie(signedIn, "better-auth.session_token")).toBeDefined();
          expect(
            findSetCookie(
              signedIn,
              `better-auth.session_token_multi-${firstBody.token.toLowerCase()}`,
            ),
          ).toMatch(/Max-Age=0/i);
        }
      } finally {
        await cleanup();
      }
    }

  });

  await runPair(sessionsLimitProfile, async (s) => {
    const origin = s.profile.origin;
    const users: Array<{ email: string; token: string; response: Response }> = [];
    let jar = "";
    for (const label of ["one", "two", "three"]) {
      const email = uniqueEmail(label);
      const response = await postJson(
        s.a,
        origin,
        "/sign-up/email",
        {
          name: `Limit ${label}`,
          email,
          password: syntheticPassword(),
          nickname: label,
        },
        jar,
      );
      expect(response.status).toBe(200);
      const body = (await response.json()) as { token: string };
      users.push({ email, token: body.token, response });
      jar = applySetCookies(jar, response);
    }
    // maximumSessions=2: first two get multi cookies, third does not.
    expect(findSetCookie(users[0]!.response, `better-auth.session_token_multi-${users[0]!.token.toLowerCase()}`)).toBeDefined();
    expect(findSetCookie(users[1]!.response, `better-auth.session_token_multi-${users[1]!.token.toLowerCase()}`)).toBeDefined();
    expect(findSetCookie(users[2]!.response, `better-auth.session_token_multi-${users[2]!.token.toLowerCase()}`)).toBeUndefined();
    const list = await getWithCookie(s.a, origin, "/multi-session/list-device-sessions", jar);
    const listBody = (await list.json()) as Array<{ user: { email: string } }>;
    expect(listBody.map((entry) => entry.user.email)).toEqual([users[0]!.email, users[1]!.email]);
    // Third active session still works even though it is not a listed device.
    const active = await getWithCookie(s.a, origin, "/get-session", jar);
    const activeBody = (await active.json()) as { user: { email: string } };
    expect(activeBody.user.email).toBe(users[2]!.email);

  });
}, { timeout: 600_000 });

it("sessions multi-session same-user replacement and limit", async () => {
  await runPair(sessionsLimitProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("replace");
    const password = syntheticPassword();
    const first = await postJson(s.a, origin, "/sign-up/email", {
      name: "Replace User",
      email,
      password,
      nickname: "Replace",
    });
    expect(first.status).toBe(200);
    const firstBody = (await first.json()) as { token: string; user: { id: string } };
    const firstMultiName = `better-auth.session_token_multi-${firstBody.token.toLowerCase()}`;
    const firstJar = cookieHeaderFromResponse(first);
    const second = await postJson(s.a, origin, "/sign-in/email", {
      email,
      password,
    }, firstJar);
    expect(second.status).toBe(200);
    const secondBody = (await second.json()) as { token: string; user: { id: string } };
    expect(secondBody.token).not.toBe(firstBody.token);
    const oldExpired = findSetCookie(second, firstMultiName);
    expect(oldExpired).toMatch(/Max-Age=0/i);
    const secondMultiName = `better-auth.session_token_multi-${secondBody.token.toLowerCase()}`;
    expect(findSetCookie(second, secondMultiName)).toBeDefined();
    expect(await sessionCountForUser(s, firstBody.user.id)).toBe(1);
    const list = await getWithCookie(
      s.a,
      origin,
      "/multi-session/list-device-sessions",
      applySetCookies(firstJar, second),
    );
    const listBody = (await list.json()) as Array<{ session: { token: string }; user: { email: string } }>;
    expect(listBody).toHaveLength(1);
    expect(listBody[0]!.session.token).toBe(secondBody.token);
    expect(listBody[0]!.user.email).toBe(email);
  });

  await runPair(sessionsZeroLimitProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("zero-limit");
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Zero Limit",
      email,
      password: syntheticPassword(),
      nickname: "Zero",
    });
    expect(signup.status).toBe(200);
    const body = (await signup.json()) as { token: string };
    expect(
      findSetCookie(
        signup,
        `better-auth.session_token_multi-${body.token.toLowerCase()}`,
      ),
    ).toBeUndefined();
    expect(multiSessionSetCookies(signup)).toHaveLength(0);
    const cookie = cookieHeaderFromResponse(signup);
    const view = await getWithCookie(
      s.a,
      origin,
      "/get-session?disableCookieCache=true",
      cookie,
    );
    expect(view.status).toBe(200);
    expect(((await view.json()) as { user: { email: string } }).user.email).toBe(
      email,
    );
    const list = await getWithCookie(
      s.a,
      origin,
      "/multi-session/list-device-sessions",
      cookie,
    );
    expect(list.status).toBe(200);
    expect(await list.text()).toBe("[]");
  });

  await runPair(sessionsOriginProfile, async (s) => {
    const origin = s.profile.origin;
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Origin User",
      email: uniqueEmail("origin"),
      password: syntheticPassword(),
      nickname: "Origin",
    });
    expect(signup.status).toBe(200);
    const body = (await signup.json()) as { token: string };
    const jar = cookieHeaderFromResponse(signup);
    const evil = await s.a.request("/multi-session/set-active", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://evil.example.test",
        cookie: jar,
      },
      body: JSON.stringify({ sessionToken: body.token }),
    });
    expect(evil.status).toBe(403);
    expect(await evil.json()).toMatchObject({ code: "INVALID_ORIGIN" });
    const trusted = await s.a.request("/multi-session/set-active", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin,
        cookie: jar,
      },
      body: JSON.stringify({ sessionToken: body.token }),
    });
    expect(trusted.status).toBe(200);
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Last login method cookies, database field, policies, resolver and methods
// ---------------------------------------------------------------------------

it("sessions last login method cookie, database field and custom names", async () => {
  await runPair(sessionsLastLoginDbProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("last-login");
    const password = syntheticPassword();
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Last Login",
      email,
      password,
    });
    expect(signup.status).toBe(200);
    const cookie = findSetCookie(signup, "better-auth.last_used_login_method");
    expect(cookie).toBeDefined();
    expect(cookiePair(cookie!).value).toBe("email");
    expect(cookie).toContain("Max-Age=2592000");
    expect(cookie).toContain("Path=/");
    expect(cookie).toContain("SameSite=Lax");
    expect(cookie).not.toContain("HttpOnly");
    expect((await userRowByEmail(s, email))!.lastLoginMethod).toBe("email");

    const jar = cookieHeaderFromResponse(signup);
    const signout = await postJson(s.a, origin, "/sign-out", {}, jar);
    expect(signout.status).toBe(200);
    const signin = await postJson(s.a, origin, "/sign-in/email", { email, password }, jar);
    expect(signin.status).toBe(200);
    expect(cookieValueFromResponse(signin, "better-auth.last_used_login_method")).toBe("email");
    expect((await userRowByEmail(s, email))!.lastLoginMethod).toBe("email");

    const failed = await postJson(
      s.a,
      origin,
      "/sign-in/email",
      { email, password: "wrong-password" },
      jar,
    );
    expect(failed.status).toBe(401);
    expect(findSetCookie(failed, "better-auth.last_used_login_method")).toBeUndefined();

    const describe = (await directOp(s.a, "lastLoginMethod.describe", {})) as {
      ok: boolean;
      value: Record<string, unknown>;
    };
    expect(describe.ok).toBe(true);
    expect(describe.value).toMatchObject({
      cookieName: "better-auth.last_used_login_method",
      maxAge: 2592000,
      storeInDatabase: true,
      fieldColumn: "lastLoginMethod",
      resolverRules: [],
      beforeStoreCookie: { mode: "allow", methods: [] },
    });
  });

  await runPair(sessionsLastLoginCustomProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("last-login-custom");
    const password = syntheticPassword();
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Custom Last Login",
      email,
      password,
    });
    expect(signup.status).toBe(200);
    const customCookie = findSetCookie(signup, "custom.last_login_method");
    expect(customCookie).toBeDefined();
    expect(cookiePair(customCookie!).value).toBe("email");
    expect(customCookie).toContain("Max-Age=120");
    expect(findSetCookie(signup, "better-auth.last_used_login_method")).toBeUndefined();
    expect((await userRowByEmail(s, email))!.login_method).toBe("email");
    expect((await userRowByEmail(s, email))!.lastLoginMethod).toBeUndefined();
  });

  await runPair(sessionsLastLoginVetoProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("last-login-veto");
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Veto Last Login",
      email,
      password: syntheticPassword(),
    });
    expect(signup.status).toBe(200);
    expect(findSetCookie(signup, "better-auth.last_used_login_method")).toBeUndefined();
    expect((await userRowByEmail(s, email))!.lastLoginMethod).toBe("email");
  });

  await runPair(sessionsLastLoginFailProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("last-login-fail");
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Fail Last Login",
      email,
      password: syntheticPassword(),
    });
    expect(signup.status).toBe(200);
    expect(findSetCookie(signup, "better-auth.last_used_login_method")).toBeUndefined();
  });

  await runPair(sessionsLastLoginAllowMethodsProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("last-login-allow");
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Allow Methods",
      email,
      password: syntheticPassword(),
    });
    expect(signup.status).toBe(200);
    expect(cookieValueFromResponse(signup, "better-auth.last_used_login_method")).toBe("email");
    const magicEmail = uniqueEmail("last-login-magic");
    const sent = await postJson(s.a, origin, "/sign-in/magic-link", {
      email: magicEmail,
      callbackURL: "/done",
    });
    expect(sent.status).toBe(200);
    const token = latestMagicLinkToken(magicEmail);
    const verified = await s.a.request(
      `/magic-link/verify?token=${encodeURIComponent(token)}&callbackURL=${encodeURIComponent("/done")}`,
      { method: "GET", credentials: "omit" },
    );
    expect(verified.status).toBe(302);
    expect(findSetCookie(verified, "better-auth.last_used_login_method")).toBeUndefined();
    expect((await userRowByEmail(s, magicEmail))!.lastLoginMethod).toBe("magic-link");
  });

  await runPair(sessionsLastLoginResolverProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("resolver");
    const password = syntheticPassword();
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Resolver User",
      email,
      password,
      username: "resolver_user",
    });
    expect(signup.status).toBe(200);
    expect(cookieValueFromResponse(signup, "better-auth.last_used_login_method")).toBe("email");
    expect((await userRowByEmail(s, email))!.lastLoginMethod).toBe("email");
    const jar = cookieHeaderFromResponse(signup);
    const signout = await postJson(s.a, origin, "/sign-out", {}, jar);
    expect(signout.status).toBe(200);
    const usernameSignIn = await postJson(s.a, origin, "/sign-in/username", {
      username: "resolver_user",
      password,
    }, applySetCookies(jar, signout));
    expect(usernameSignIn.status).toBe(200);
    expect(cookieValueFromResponse(usernameSignIn, "better-auth.last_used_login_method")).toBe("username");
    expect((await userRowByEmail(s, email))!.lastLoginMethod).toBe("username");

    const anon = await postJson(s.a, origin, "/sign-in/anonymous", {});
    expect(anon.status).toBe(200);
    expect(cookieValueFromResponse(anon, "better-auth.last_used_login_method")).toBe("anonymous");
    const anonBody = (await anon.json()) as { user: { id: string } };
    const anonRow = await s.db.query('SELECT * FROM "user" WHERE "id" = $1', [anonBody.user.id]);
    expect(anonRow.rows[0]!.lastLoginMethod).toBe("anonymous");

    const encodedSignIn = await postJson(s.a, origin, "/sign-in/email", {
      email,
      password,
    });
    expect(encodedSignIn.status).toBe(200);
    expect(
      cookieValueFromResponse(encodedSignIn, "better-auth.last_used_login_method"),
    ).toBe("custom%20method%2F%25%C3%A9");
    expect((await userRowByEmail(s, email))!.lastLoginMethod).toBe(
      "custom method/%é",
    );

    // Default resolver excluded paths emit neither the last-login cookie nor
    // the database field.
    const excludedEmail = uniqueEmail("excluded-phone");
    const excludedPassword = syntheticPassword();
    const excludedPhone = uniquePhone();
    const phoneSignup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Excluded Phone",
      email: excludedEmail,
      password: excludedPassword,
      username: "excluded_phone",
    });
    expect(phoneSignup.status).toBe(200);
    const phoneUser = (await phoneSignup.json()) as {
      user: { id: string };
    };
    await s.db.query(
      `UPDATE "user" SET "phoneNumber" = $1, "phoneNumberVerified" = true, "lastLoginMethod" = NULL WHERE "id" = $2`,
      [excludedPhone, phoneUser.user.id],
    );
    const phoneSignIn = await postJson(s.a, origin, "/sign-in/phone-number", {
      phoneNumber: excludedPhone,
      password: excludedPassword,
    });
    expect(phoneSignIn.status).toBe(200);
    expect(findSetCookie(phoneSignIn, "better-auth.session_token")).toBeDefined();
    expect(
      findSetCookie(phoneSignIn, "better-auth.last_used_login_method"),
    ).toBeUndefined();
    expect(
      (await userRowByEmail(s, excludedEmail))!.lastLoginMethod,
    ).toBeNull();

    const twoFactorEmail = uniqueEmail("excluded-2fa");
    const twoFactorPassword = syntheticPassword();
    const twoFactorSignup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Excluded Two Factor",
      email: twoFactorEmail,
      password: twoFactorPassword,
      username: "excluded_twofa",
    });
    expect(twoFactorSignup.status).toBe(200);
    const twoFactorSignupCookie = cookieHeaderFromResponse(twoFactorSignup);
    const twoFactorEnable = await postJson(
      s.a,
      origin,
      "/two-factor/enable",
      { password: twoFactorPassword, method: "totp" },
      twoFactorSignupCookie,
    );
    expect(twoFactorEnable.status).toBe(200);
    const twoFactorEnrollment = (await twoFactorEnable.json()) as {
      totpURI?: string;
    };
    expect(typeof twoFactorEnrollment.totpURI).toBe("string");
    const twoFactorConfirm = await postJson(
      s.a,
      origin,
      "/two-factor/verify-totp",
      { code: totpFromUri(twoFactorEnrollment.totpURI!) },
      twoFactorSignupCookie,
    );
    expect(twoFactorConfirm.status).toBe(200);
    const twoFactorChallenge = await postJson(s.a, origin, "/sign-in/email", {
      email: twoFactorEmail,
      password: twoFactorPassword,
    });
    expect(twoFactorChallenge.status).toBe(200);
    expect(
      ((await twoFactorChallenge.json()) as { twoFactorRedirect?: boolean })
        .twoFactorRedirect,
    ).toBe(true);
    // `/sign-in/email` is an included resolver path (and the pinned reference
    // runs its after hook against the pre-challenge session); isolate the
    // excluded `/two-factor/verify-totp` completion path with a sentinel value.
    await s.db.query(
      'UPDATE "user" SET "lastLoginMethod" = $1 WHERE "email" = $2',
      ["sentinel-2fa", twoFactorEmail],
    );
    const twoFactorVerify = await postJson(
      s.a,
      origin,
      "/two-factor/verify-totp",
      { code: totpFromUri(twoFactorEnrollment.totpURI!) },
      cookieHeaderFromResponse(twoFactorChallenge),
    );
    expect(twoFactorVerify.status).toBe(200);
    expect(findSetCookie(twoFactorVerify, "better-auth.session_token")).toBeDefined();
    expect(
      findSetCookie(twoFactorVerify, "better-auth.last_used_login_method"),
    ).toBeUndefined();
    expect(
      (await userRowByEmail(s, twoFactorEmail))!.lastLoginMethod,
    ).toBe("sentinel-2fa");

    const adminEmail = uniqueEmail("excluded-admin");
    const adminPassword = syntheticPassword();
    const adminSignup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Excluded Admin",
      email: adminEmail,
      password: adminPassword,
      username: "excluded_admin",
    });
    expect(adminSignup.status).toBe(200);
    const adminUser = (await adminSignup.json()) as { user: { id: string } };
    await s.db.query(
      `UPDATE "user" SET "role" = 'admin' WHERE "id" = $1`,
      [adminUser.user.id],
    );
    const adminSignIn = await postJson(s.a, origin, "/sign-in/email", {
      email: adminEmail,
      password: adminPassword,
    });
    expect(adminSignIn.status).toBe(200);
    expect(
      cookieValueFromResponse(adminSignIn, "better-auth.last_used_login_method"),
    ).toBe("custom%20method%2F%25%C3%A9");
    const adminJar = cookieHeaderFromResponse(adminSignIn);
    const adminTargetEmail = uniqueEmail("excluded-admin-target");
    const adminTargetSignup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Excluded Admin Target",
      email: adminTargetEmail,
      password: syntheticPassword(),
      username: "excluded_target",
    });
    expect(adminTargetSignup.status).toBe(200);
    const adminTarget = (await adminTargetSignup.json()) as {
      user: { id: string };
    };
    await s.db.query(
      'UPDATE "user" SET "lastLoginMethod" = NULL WHERE "email" = $1',
      [adminTargetEmail],
    );
    const impersonate = await postJson(
      s.a,
      origin,
      "/admin/impersonate-user",
      { userId: adminTarget.user.id },
      adminJar,
    );
    expect(impersonate.status).toBe(200);
    expect(findSetCookie(impersonate, "better-auth.session_token")).toBeDefined();
    expect(
      findSetCookie(impersonate, "better-auth.last_used_login_method"),
    ).toBeUndefined();
    expect(
      (await userRowByEmail(s, adminTargetEmail))!.lastLoginMethod,
    ).toBeNull();
    expect((await userRowByEmail(s, adminEmail))!.lastLoginMethod).toBe(
      "custom method/%é",
    );
    const stopImpersonating = await postJson(
      s.a,
      origin,
      "/admin/stop-impersonating",
      {},
      applySetCookies(adminJar, impersonate),
    );
    expect(stopImpersonating.status).toBe(200);
    expect(findSetCookie(stopImpersonating, "better-auth.session_token")).toBeDefined();
    expect(
      findSetCookie(stopImpersonating, "better-auth.last_used_login_method"),
    ).toBeUndefined();
    expect(
      (await userRowByEmail(s, adminTargetEmail))!.lastLoginMethod,
    ).toBeNull();
    expect((await userRowByEmail(s, adminEmail))!.lastLoginMethod).toBe(
      "custom method/%é",
    );
  });
}, { timeout: 600_000 });

it("sessions last login method all sign-in paths", async () => {
  await runPair(sessionsLastLoginMethodsProfile, async (s) => {
    const origin = s.profile.origin;
    const peer = githubPeer;
    if (!peer) throw new Error("github peer unavailable");
    peer.reset();

    // Email sign-up / sign-in.
    const email = uniqueEmail("methods-email");
    const password = syntheticPassword();
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Methods Email",
      email,
      password,
    });
    expect(signup.status).toBe(200);
    expect(cookieValueFromResponse(signup, "better-auth.last_used_login_method")).toBe("email");
    expect((await userRowByEmail(s, email))!.lastLoginMethod).toBe("email");
    expect(multiSessionSetCookies(signup)).toHaveLength(1);
    const signupJar = cookieHeaderFromResponse(signup);
    const signout = await postJson(s.a, origin, "/sign-out", {}, signupJar);
    expect(signout.status).toBe(200);
    const signin = await postJson(s.a, origin, "/sign-in/email", { email, password }, applySetCookies(signupJar, signout));
    expect(signin.status).toBe(200);
    expect(cookieValueFromResponse(signin, "better-auth.last_used_login_method")).toBe("email");

    // Magic link verify.
    const magicEmail = uniqueEmail("methods-magic");
    const magicSent = await postJson(s.a, origin, "/sign-in/magic-link", {
      email: magicEmail,
      callbackURL: "/done",
    });
    expect(magicSent.status).toBe(200);
    const magicToken = latestMagicLinkToken(magicEmail);
    const magicVerify = await s.a.request(
      `/magic-link/verify?token=${encodeURIComponent(magicToken)}&callbackURL=${encodeURIComponent("/done")}`,
      { method: "GET", credentials: "omit" },
    );
    expect(magicVerify.status).toBe(302);
    expect(cookieValueFromResponse(magicVerify, "better-auth.last_used_login_method")).toBe("magic-link");
    expect((await userRowByEmail(s, magicEmail))!.lastLoginMethod).toBe("magic-link");
    expect(multiSessionSetCookies(magicVerify)).toHaveLength(1);

    // Email OTP sign-in.
    const otpEmail = uniqueEmail("methods-otp");
    const otpSignup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Methods OTP",
      email: otpEmail,
      password: syntheticPassword(),
    });
    expect(otpSignup.status).toBe(200);
    const otpSignupJar = cookieHeaderFromResponse(otpSignup);
    const otpSignout = await postJson(s.a, origin, "/sign-out", {}, otpSignupJar);
    expect(otpSignout.status).toBe(200);
    const sentOtp = await postJson(s.a, origin, "/email-otp/send-verification-otp", {
      email: otpEmail,
      type: "sign-in",
    });
    expect(sentOtp.status).toBe(200);
    const code = latestEmailCode(otpEmail, SESSIONS_EMAIL_OTP_TEMPLATE);
    const otpSignIn = await postJson(
      s.a,
      origin,
      "/sign-in/email-otp",
      { email: otpEmail, otp: code },
      applySetCookies(otpSignupJar, otpSignout),
    );
    expect(otpSignIn.status).toBe(200);
    expect(cookieValueFromResponse(otpSignIn, "better-auth.last_used_login_method")).toBe("email-otp");
    expect((await userRowByEmail(s, otpEmail))!.lastLoginMethod).toBe("email-otp");
    expect(multiSessionSetCookies(otpSignIn)).toHaveLength(1);

    // OAuth callback (GitHub provider id).
    const oauthEmail = uniqueEmail("methods-oauth");
    peer.setBehavior({
      profile: githubPeerProfile({ login: "methods-octocat" }),
      emails: [{ email: oauthEmail, primary: true, verified: true }],
    });
    const start = await postJson(s.a, origin, "/sign-in/social", {
      provider: "github",
      callbackURL: "/done",
    });
    expect(start.status).toBe(200);
    const startBody = (await start.json()) as { url: string };
    const state = new URL(startBody.url).searchParams.get("state") ?? "";
    const authorization = peer.authorizeFromUrl(startBody.url);
    const startJar = applySetCookies("", start);
    const callback = await s.a.request(
      `/callback/github?code=${encodeURIComponent(authorization.code)}&state=${encodeURIComponent(state)}`,
      {
        method: "GET",
        credentials: "omit",
        headers: { cookie: startJar },
      },
    );
    expect(callback.status).toBe(302);
    expect(cookieValueFromResponse(callback, "better-auth.last_used_login_method")).toBe("github");
    expect((await userRowByEmail(s, oauthEmail))!.lastLoginMethod).toBe("github");
    expect(multiSessionSetCookies(callback)).toHaveLength(1);
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Custom session projections, cache/header/null semantics and device lists
// ---------------------------------------------------------------------------

it("sessions custom session projection, cache and device lists", async () => {
  await runPair(sessionsProfile, async (s) => {
    const origin = s.profile.origin;
    const noSession = await s.a.request("/get-session", {
      method: "GET",
      credentials: "omit",
    });
    expect(noSession.status).toBe(200);
    expect(await noSession.text()).toBe("null");
    expect(noSession.headers.get("cache-control")).toBe("no-store");
    expect(noSession.headers.get("pragma")).toBe("no-cache");
    expect(noSession.headers.get("content-type")).toBe("application/json");

    const email = uniqueEmail("custom-session");
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Ada Lovelace",
      email,
      password: syntheticPassword(),
      nickname: "Ada",
    });
    expect(signup.status).toBe(200);
    const signupCookie = cookieHeaderFromResponse(signup);
    const viewResponse = await getWithCookie(
      s.a,
      origin,
      "/get-session?disableRefresh=true",
      signupCookie,
    );
    expect(viewResponse.status).toBe(200);
    expect(viewResponse.headers.get("cache-control")).toBe("no-store");
    expect(viewResponse.headers.get("pragma")).toBe("no-cache");
    const viewText = await viewResponse.text();
    const view = JSON.parse(viewText) as {
      label: string;
      user: Record<string, unknown>;
      session: Record<string, unknown>;
    };
    expect(view.label).toBe("Ada");
    expect(view.user).toMatchObject({
      name: "Ada Lovelace",
      email,
      emailVerified: false,
      nickname: "Ada",
    });
    expect(view.user).not.toHaveProperty("staffNote");
    expect(view.session).toMatchObject({ theme: "light" });
    expect(view.session).not.toHaveProperty("sessionNote");
    expect(viewText).not.toContain("staffNote");
    expect(viewText).not.toContain("staff-only-note");
    expect(viewText).not.toContain("sessionNote");
    expect(viewText).not.toContain("session-hidden-note");
    // Hidden staffNote is persisted in the database but never projected.
    const row = await userRowByEmail(s, email);
    expect(row!.staffNote).toBe("staff-only-note");
    const sessionRow = await s.db.query(
      'SELECT "sessionNote" FROM "session" WHERE "userId" = $1',
      [row!.id],
    );
    expect(sessionRow.rows[0]!.sessionNote).toBe("session-hidden-note");

    // Direct disabled query semantics remain accepted.
    const disableCache = await getWithCookie(
      s.a,
      origin,
      "/get-session?disableCookieCache=true&disableRefresh=true",
      signupCookie,
    );
    expect(disableCache.status).toBe(200);
    expect(((await disableCache.json()) as { label: string }).label).toBe("Ada");
  });

  await runPair(sessionsCustomMutateProfile, async (s) => {
    const origin = s.profile.origin;
    const emailA = uniqueEmail("mutate-a");
    const emailB = uniqueEmail("mutate-b");
    const first = await postJson(s.a, origin, "/sign-up/email", {
      name: "Mutate A",
      email: emailA,
      password: syntheticPassword(),
      nickname: "Mutate Ada",
    });
    expect(first.status).toBe(200);
    const second = await postJson(s.a, origin, "/sign-up/email", {
      name: "Mutate B",
      email: emailB,
      password: syntheticPassword(),
      nickname: "Mutate Grace",
    });
    expect(second.status).toBe(200);
    let jar = applySetCookies("", first);
    jar = applySetCookies(jar, second);
    const list = await getWithCookie(s.a, origin, "/multi-session/list-device-sessions", jar);
    expect(list.status).toBe(200);
    const listText = await list.text();
    const listBody = JSON.parse(listText) as Array<{
      label: string;
      user: Record<string, unknown>;
      session: Record<string, unknown>;
    }>;
    expect(listBody).toHaveLength(2);
    expect(listBody.map((entry) => entry.label)).toEqual(["Mutate Ada", "Mutate Grace"]);
    expect(listBody[0]!.user).not.toHaveProperty("staffNote");
    expect(listText).not.toContain("staff-only-note");
  });

  await runPair(sessionsCustomCacheProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("custom-cache");
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Cache User",
      email,
      password: syntheticPassword(),
      nickname: "Cache",
    });
    expect(signup.status).toBe(200);
    const signupBody = (await signup.json()) as { token: string };
    const cacheCookie = cookieHeaderFromResponse(signup);
    const cached = await getWithCookie(
      s.a,
      origin,
      "/get-session?disableCookieCache=true",
      cacheCookie,
    );
    expect(cached.status).toBe(200);
    const entries = cached.headers.getSetCookie();
    expect(entries.length).toBeGreaterThanOrEqual(2);
    const tokenEntry = entries.find((entry) => cookiePair(entry).name === "better-auth.session_token");
    const dataEntry = entries.find((entry) => cookiePair(entry).name === "better-auth.session_data");
    expect(tokenEntry).toBeDefined();
    expect(dataEntry).toBeDefined();
    expect(entries.every((entry) => {
      const names = entry
        .split(";")
        .map((part) => part.trim().split("=")[0]!.toLowerCase())
        .filter((name) => name.startsWith("better-auth."));
      return names.length <= 1;
    })).toBe(true);
    const tokenMaxAge = Number(/Max-Age=(\d+)/i.exec(tokenEntry!)?.[1] ?? 0);
    const dataMaxAge = Number(/Max-Age=(\d+)/i.exec(dataEntry!)?.[1] ?? 0);
    expect(tokenMaxAge).toBeGreaterThan(dataMaxAge);
    expect(dataMaxAge).toBe(300);
    const cachedBody = (await cached.json()) as { label: string };
    expect(cachedBody.label).toBe("Cache");

    // Revoke the backing session row: GET returns null and expires session cookies.
    await s.db.query('DELETE FROM "session" WHERE "token" = $1', [signupBody.token]);
    const stale = await getWithCookie(
      s.a,
      origin,
      "/get-session?disableCookieCache=true",
      cacheCookie,
    );
    expect(stale.status).toBe(200);
    expect(await stale.text()).toBe("null");
    const staleEntries = stale.headers.getSetCookie();
    const expiredToken = staleEntries.find((entry) => cookiePair(entry).name === "better-auth.session_token");
    expect(expiredToken).toBeDefined();
    expect(cookiePair(expiredToken!).value).toBe("");
    expect(expiredToken).toMatch(/Max-Age=0/i);
  });

  await runPair(sessionsCustomFlagsProfile, async (s) => {
    const origin = s.profile.origin;
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Flags User",
      email: uniqueEmail("custom-flags"),
      password: syntheticPassword(),
      nickname: "Flags",
    });
    expect(signup.status).toBe(200);
    const cookie = cookieHeaderFromResponse(signup);
    const view = await getWithCookie(s.a, origin, "/get-session", cookie);
    expect(view.status).toBe(200);
    const body = (await view.json()) as {
      label: string;
      needsRefresh?: boolean;
      user?: unknown;
      session?: unknown;
    };
    expect(body.label).toBe("Flags");
    expect(body.needsRefresh).toBe(true);
    expect(body).not.toHaveProperty("user");
    expect(body).not.toHaveProperty("session");
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Additional fields input/output policies, validation, admin and projections
// ---------------------------------------------------------------------------

it("sessions additional field uppercase transform matches JS Unicode", async () => {
  await runPair(sessionsUnicodeUpperProfile, async (s) => {
    const origin = s.profile.origin;
    const email = uniqueEmail("unicode-upper");
    const input = "straße ﬁle élan кириллица ıstanbul İstanbul ǆungla ΐ ᾀ ǰ և ŉ";
    const expected = input.toUpperCase();
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Unicode Upper",
      email,
      password: syntheticPassword(),
      upperCode: input,
    });
    expect(signup.status, await signup.clone().text()).toBe(200);
    const body = (await signup.json()) as { user: Record<string, unknown> };
    expect(body.user.upperCode).toBe(expected);
    const row = await userRowByEmail(s, email);
    expect(row!.upperCode).toBe(expected);
    const cookie = cookieHeaderFromResponse(signup);
    const updateInput = "ß ﬁ élan кириллица ı İ ǆ ΐ";
    const updated = await postJson(
      s.a,
      origin,
      "/update-user",
      { upperCode: updateInput },
      cookie,
    );
    expect(updated.status).toBe(200);
    const updatedRow = await userRowByEmail(s, email);
    expect(updatedRow!.upperCode).toBe(updateInput.toUpperCase());
  });
}, { timeout: 600_000 });

it("sessions additional fields policies, projections and admin paths", async () => {
  await runPair(sessionsAdditionalFieldsProfile, async (s) => {
    const origin = s.profile.origin;
    const baseEmail = uniqueEmail("fields");

    const missingRequired = await postJson(s.a, origin, "/sign-up/email", {
      name: "Missing",
      email: `missing-${baseEmail}`,
      password: syntheticPassword(),
    });
    expect(missingRequired.status).toBe(400);
    expect(await missingRequired.json()).toEqual({
      code: "MISSING_FIELD",
      message: "requiredNote is required",
    });

    const invalidType = await postJson(s.a, origin, "/sign-up/email", {
      name: "Bad Type",
      email: `bad-type-${baseEmail}`,
      password: syntheticPassword(),
      requiredNote: "ok",
      level: "not-number",
    });
    expect(invalidType.status).toBe(422);
    expect(await invalidType.json()).toEqual({
      code: "FAILED_TO_CREATE_USER",
      message: "Failed to create user",
    });
    expect(await userRowByEmail(s, `bad-type-${baseEmail}`)).toBeUndefined();

    const invalidValidator = await postJson(s.a, origin, "/sign-up/email", {
      name: "Bad Validator",
      email: `bad-validator-${baseEmail}`,
      password: syntheticPassword(),
      requiredNote: "ok",
      contact: "not-an-email",
    });
    expect(invalidValidator.status).toBe(400);
    expect(await invalidValidator.json()).toEqual({
      code: "VALIDATION_ERROR",
      message: "Invalid email address",
    });

    const forbiddenCreate = await postJson(s.a, origin, "/sign-up/email", {
      name: "Forbidden",
      email: `forbidden-${baseEmail}`,
      password: syntheticPassword(),
      requiredNote: "ok",
      serverOnly: "nope",
    });
    expect(forbiddenCreate.status).toBe(400);
    expect(await forbiddenCreate.json()).toEqual({
      code: "FIELD_NOT_ALLOWED",
      message: "serverOnly is not allowed to be set",
    });

    // input:false with a defaultValue ignores supplied values on create and stores default.
    const hiddenDefaultEmail = `hidden-default-${baseEmail}`;
    const hiddenDefaultSignup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Hidden Default",
      email: hiddenDefaultEmail,
      password: syntheticPassword(),
      requiredNote: "ok",
      hiddenDefault: "attempted-override",
    });
    expect(hiddenDefaultSignup.status, await hiddenDefaultSignup.clone().text()).toBe(200);
    const hiddenDefaultBody = (await hiddenDefaultSignup.json()) as {
      token: string;
      user: Record<string, unknown>;
    };
    expect(hiddenDefaultBody.user).not.toHaveProperty("hiddenDefault");
    expect(hiddenDefaultBody.user).not.toHaveProperty("hidden_default");
    expect(hiddenDefaultBody.user.serverOnly).toBeNull();
    const hiddenRow = await userRowByEmail(s, hiddenDefaultEmail);
    expect(hiddenRow!.hidden_default).toBe("hidden-default");

    // Full supported type/validator/transform/default projection.
    const email = uniqueEmail("rich-fields");
    const password = syntheticPassword();
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Rich Fields",
      email,
      password,
      requiredNote: "required-ok",
      level: 5,
      active: true,
      seenAt: "2026-01-01T00:00:00.000Z",
      meta: { nested: [1, true] },
      tags: ["a", "b"],
      scores: [1, 2],
      contact: "ADA@Example.TEST",
      prefixCode: "code",
      validatedOnly: "VALID@Example.TEST",
      validatedPrefix: "ADA@Example.TEST",
      handle: "rich-handle",
      unknownField: "ignored",
      sessionTheme: "dark",
    });
    expect(signup.status).toBe(200);
    const signupText = await signup.text();
    const signupBody = JSON.parse(signupText) as {
      token: string;
      user: Record<string, unknown>;
      session?: Record<string, unknown>;
    };
    expect(signupBody.user).toMatchObject({
      requiredNote: "required-ok",
      level: 5,
      active: true,
      seenAt: "2026-01-01T00:00:00.000Z",
      meta: { nested: [1, true] },
      tags: ["a", "b"],
      scores: [1, 2],
      contact: "ada@example.test",
      prefixCode: "X-X-code",
      validatedOnly: "VALID@Example.TEST",
      validatedPrefix: "V-ADA@Example.TEST",
      handle: "rich-handle",
      serverOnly: null,
    });
    expect(signupBody.user).not.toHaveProperty("hiddenDefault");
    expect(signupBody.user).not.toHaveProperty("unknownField");
    expect(signupText).not.toContain("hidden-default");
    const cookie = cookieHeaderFromResponse(signup);

    const defaults = await postJson(s.a, origin, "/sign-up/email", {
      name: "Defaults",
      email: `defaults-${baseEmail}`,
      password: syntheticPassword(),
      requiredNote: "ok",
    });
    expect(defaults.status).toBe(200);
    const defaultsBody = (await defaults.json()) as { user: Record<string, unknown> };
    expect(defaultsBody.user).toMatchObject({
      level: 7,
      active: false,
      seenAt: null,
      meta: null,
      tags: null,
      scores: null,
      contact: "undefined",
      prefixCode: "X-undefined",
      validatedOnly: null,
      validatedPrefix: "V-undefined",
      handle: null,
      serverOnly: null,
    });

    const duplicateHandle = await postJson(s.a, origin, "/sign-up/email", {
      name: "Duplicate Handle",
      email: `duplicate-handle-${baseEmail}`,
      password: syntheticPassword(),
      requiredNote: "ok",
      handle: "rich-handle",
    });
    expect(duplicateHandle.status).toBe(422);
    expect(await duplicateHandle.json()).toEqual({
      code: "FAILED_TO_CREATE_USER",
      message: "Failed to create user",
    });

    const view = await getWithCookie(s.a, origin, "/get-session?disableCookieCache=true", cookie);
    expect(view.status).toBe(200);
    const viewText = await view.text();
    const viewBody = JSON.parse(viewText) as {
      user: Record<string, unknown>;
      session: Record<string, unknown>;
    };
    expect(viewBody.user).toMatchObject({
      requiredNote: "required-ok",
      level: 5,
      contact: "ada@example.test",
      prefixCode: "X-X-code",
      validatedOnly: "VALID@Example.TEST",
      validatedPrefix: "V-ADA@Example.TEST",
      handle: "rich-handle",
      serverOnly: null,
    });
    expect(viewBody.user).not.toHaveProperty("hiddenDefault");
    expect(viewBody.session.sessionTheme).toBe("light");
    expect(viewBody.session.sessionHidden).toBeUndefined();
    expect(viewBody.session.serverSessionOnly).toBeNull();
    expect(viewText).not.toContain("session-secret");
    expect(viewText).not.toContain("hidden-default");

    // update-user: type failure -> empty 500; forbidden/unknown handled; valid updates persist.
    const badUpdate = await postJson(s.a, origin, "/update-user", { level: "not-number" }, cookie);
    expect(badUpdate.status).toBe(500);
    expect(await badUpdate.text()).toBe("");
    const booleanCoercion = await postJson(s.a, origin, "/update-user", { active: "yes" }, cookie);
    expect(booleanCoercion.status).toBe(200);
    expect(await booleanCoercion.json()).toEqual({ status: true });
    expect((await userRowByEmail(s, email))!.active).toBe(true);
    const forbiddenUpdate = await postJson(s.a, origin, "/update-user", { hiddenDefault: "hack" }, cookie);
    expect(forbiddenUpdate.status).toBe(400);
    expect(await forbiddenUpdate.json()).toEqual({
      code: "FIELD_NOT_ALLOWED",
      message: "hiddenDefault is not allowed to be set",
    });
    const forbiddenServerUpdate = await postJson(s.a, origin, "/update-user", { serverOnly: "hack" }, cookie);
    expect(forbiddenServerUpdate.status).toBe(400);
    expect(await forbiddenServerUpdate.json()).toEqual({
      code: "FIELD_NOT_ALLOWED",
      message: "serverOnly is not allowed to be set",
    });
    const unknownOnly = await postJson(s.a, origin, "/update-user", { unknownField: "x" }, cookie);
    expect(unknownOnly.status).toBe(400);
    expect(await unknownOnly.json()).toEqual({ message: "No fields to update" });
    const validUpdate = await postJson(
      s.a,
      origin,
      "/update-user",
      {
        level: 9,
        tags: ["x"],
        contact: "NEW@Example.TEST",
        prefixCode: "new",
        validatedOnly: "UPDATED@Example.TEST",
        validatedPrefix: "UPDATED@Example.TEST",
        handle: "rich-handle-2",
      },
      cookie,
    );
    expect(validUpdate.status).toBe(200);
    const afterUpdate = await userRowByEmail(s, email);
    expect(afterUpdate!.level).toBe(9);
    expect(afterUpdate!.contact).toBe("new@example.test");
    expect(afterUpdate!.prefixCode).toBe("X-X-new");
    expect(afterUpdate!.validatedOnly).toBe("UPDATED@Example.TEST");
    expect(afterUpdate!.validatedPrefix).toBe("V-UPDATED@Example.TEST");
    expect(afterUpdate!.handle).toBe("rich-handle-2");
    const invalidValidatedOnly = await postJson(
      s.a,
      origin,
      "/update-user",
      { validatedOnly: "not-an-email" },
      cookie,
    );
    expect(invalidValidatedOnly.status).toBe(400);
    expect(await invalidValidatedOnly.json()).toEqual({
      code: "VALIDATION_ERROR",
      message: "Invalid email address",
    });
    const invalidValidatedPrefix = await postJson(
      s.a,
      origin,
      "/update-user",
      { validatedPrefix: "not-an-email" },
      cookie,
    );
    expect(invalidValidatedPrefix.status).toBe(400);
    expect(await invalidValidatedPrefix.json()).toEqual({
      code: "VALIDATION_ERROR",
      message: "Invalid email address",
    });

    // update-session: coerces text, rejects forbidden/unknown, updates projection.
    const badSession = await postJson(s.a, origin, "/update-session", { sessionHidden: "hack" }, cookie);
    expect(badSession.status).toBe(400);
    expect(await badSession.json()).toEqual({
      code: "FIELD_NOT_ALLOWED",
      message: "sessionHidden is not allowed to be set",
    });
    const badServerSession = await postJson(
      s.a,
      origin,
      "/update-session",
      { serverSessionOnly: "hack" },
      cookie,
    );
    expect(badServerSession.status).toBe(400);
    expect(await badServerSession.json()).toEqual({
      code: "FIELD_NOT_ALLOWED",
      message: "serverSessionOnly is not allowed to be set",
    });
    const unknownSession = await postJson(s.a, origin, "/update-session", { unknown: "x" }, cookie);
    expect(unknownSession.status).toBe(400);
    expect(await unknownSession.json()).toEqual({ message: "No fields to update" });
    const coercedSession = await postJson(s.a, origin, "/update-session", { sessionTheme: 123 }, cookie);
    expect(coercedSession.status).toBe(200);
    const coercedBody = (await coercedSession.json()) as { session: Record<string, unknown> };
    expect(coercedBody.session.sessionTheme).toBe("123");
    expect(coercedBody.session.serverSessionOnly).toBeNull();
    expect(coercedBody.session).not.toHaveProperty("sessionHidden");

    // Direct façade paths enforce the same policies.
    const directForbidden = (await directOp(s.a, "user.facade.update", {
      cookie,
      additionalJson: JSON.stringify({ serverOnly: "hack" }),
    })) as { ok: boolean; status?: number; code?: string };
    expect(directForbidden.ok).toBe(false);
    expect(directForbidden.status).toBe(400);
    expect(directForbidden.code).toBe("FIELD_NOT_ALLOWED");
    const directUpdate = (await directOp(s.a, "user.facade.update", {
      cookie,
      additionalJson: JSON.stringify({ requiredNote: "direct-note", level: 11 }),
    })) as { ok: boolean; value?: { status: boolean } };
    expect(directUpdate.ok).toBe(true);
    expect(directUpdate.value?.status).toBe(true);
    expect((await userRowByEmail(s, email))!.requiredNote).toBe("direct-note");
    expect((await userRowByEmail(s, email))!.level).toBe(11);
    const directSession = (await directOp(s.a, "user.facade.updateSession", {
      cookie,
      additionalJson: JSON.stringify({ sessionTheme: "direct-dark" }),
    })) as { ok: boolean; value?: { session: { sessionTheme: string } } };
    expect(directSession.ok).toBe(true);
    expect(directSession.value?.session.sessionTheme).toBe("direct-dark");

    const declared = (await directOp(s.a, "additionalFields.declare", {})) as {
      ok: boolean;
      value: Array<Record<string, unknown>>;
    };
    expect(declared.ok).toBe(true);
    const fieldMeta = (name: string) =>
      declared.value.find(
        (entry) => entry.model === "user" && entry.name === name,
      );
    expect(fieldMeta("level")).toMatchObject({ type: "number", bigint: false });
    expect(fieldMeta("contact")).toMatchObject({
      validator: "email",
      transform: "lowercase",
    });
    expect(fieldMeta("prefixCode")).toMatchObject({ transform: "prefix" });
    expect(fieldMeta("validatedOnly")).toMatchObject({ validator: "email" });
    expect(fieldMeta("validatedOnly")).not.toHaveProperty("transform");
    expect(fieldMeta("validatedPrefix")).toMatchObject({
      validator: "email",
      transform: "prefix",
    });
    expect(fieldMeta("handle")).toMatchObject({
      unique: true,
      index: true,
    });
  });

  await runPair(sessionsAdditionalAdminProfile, async (s) => {
    const origin = s.profile.origin;
    const adminEmail = uniqueEmail("fields-admin");
    const adminSignup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Admin",
      email: adminEmail,
      password: syntheticPassword(),
      requiredNote: "admin-note",
    });
    expect(adminSignup.status).toBe(200);
    const adminBody = (await adminSignup.json()) as { user: { id: string } };
    await s.db.query('UPDATE "user" SET "role" = $1 WHERE "id" = $2', [
      "admin",
      adminBody.user.id,
    ]);
    const adminCookie = cookieHeaderFromResponse(adminSignup);

    const createdEmail = uniqueEmail("admin-created");
    const created = await postJson(
      s.a,
      origin,
      "/admin/create-user",
      {
        name: "Admin Created",
        email: createdEmail,
        data: {
          requiredNote: "admin-created-note",
          level: 4,
          serverOnly: "admin-secret",
          prefixCode: "admin-create",
          contact: "ADMIN@Example.TEST",
          validatedOnly: "Not-An-Email",
          validatedPrefix: "ADMIN@Example.TEST",
        },
      },
      adminCookie,
    );
    expect(created.status).toBe(200);
    const createdBody = (await created.json()) as { user: Record<string, unknown> };
    expect(createdBody.user).toMatchObject({
      requiredNote: "admin-created-note",
      level: 4,
      active: false,
      serverOnly: "admin-secret",
      prefixCode: "X-admin-create",
      contact: "admin@example.test",
      validatedOnly: "Not-An-Email",
      validatedPrefix: "V-ADMIN@Example.TEST",
    });
    expect(createdBody.user).not.toHaveProperty("hiddenDefault");
    const createdId = String(createdBody.user.id);

    const badAdminCreate = await postJson(
      s.a,
      origin,
      "/admin/create-user",
      {
        name: "Admin Bad",
        email: uniqueEmail("admin-bad"),
        data: { requiredNote: "ok", level: "not-number" },
      },
      adminCookie,
    );
    expect(badAdminCreate.status).toBe(500);
    expect(await badAdminCreate.text()).toBe("");
    const missingAdminCreate = await postJson(
      s.a,
      origin,
      "/admin/create-user",
      { name: "Admin Missing", email: uniqueEmail("admin-missing"), data: {} },
      adminCookie,
    );
    expect(missingAdminCreate.status).toBe(500);
    expect(await missingAdminCreate.text()).toBe("");

    const adminUpdate = await postJson(
      s.a,
      origin,
      "/admin/update-user",
      {
        userId: createdId,
        data: {
          requiredNote: "admin-updated-note",
          level: 6,
          hiddenDefault: "admin-hidden-override",
          serverOnly: "admin-updated-secret",
          unknownField: "ignored",
          prefixCode: "admin-update",
          contact: "UPDATED@Example.TEST",
          validatedOnly: "Still-Not-An-Email",
          validatedPrefix: "UPDATED@Example.TEST",
        },
      },
      adminCookie,
    );
    expect(adminUpdate.status).toBe(200);
    const adminUpdateBody = (await adminUpdate.json()) as Record<string, unknown>;
    expect(adminUpdateBody).toMatchObject({
      requiredNote: "admin-updated-note",
      level: 6,
      serverOnly: "admin-updated-secret",
      prefixCode: "X-admin-update",
      contact: "updated@example.test",
      validatedOnly: "Still-Not-An-Email",
      validatedPrefix: "V-UPDATED@Example.TEST",
    });
    expect(adminUpdateBody).not.toHaveProperty("hiddenDefault");
    expect(adminUpdateBody).not.toHaveProperty("unknownField");
    const updatedRow = await userRowByEmail(s, createdEmail);
    expect(updatedRow!.hidden_default).toBe("admin-hidden-override");
    expect(updatedRow!.prefixCode).toBe("X-admin-update");
    expect(updatedRow!.contact).toBe("updated@example.test");
    expect(updatedRow!.validatedOnly).toBe("Still-Not-An-Email");
    expect(updatedRow!.validatedPrefix).toBe("V-UPDATED@Example.TEST");
    const badAdminUpdate = await postJson(
      s.a,
      origin,
      "/admin/update-user",
      { userId: createdId, data: { level: "not-number" } },
      adminCookie,
    );
    expect(badAdminUpdate.status).toBe(500);
    expect(await badAdminUpdate.text()).toBe("");
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Additional-field layering on OAuth create/override/link updates
// ---------------------------------------------------------------------------

it("sessions additional fields OAuth override and link transforms", async () => {
  await runPair(sessionsAdditionalOAuthProfile, async (s) => {
    const origin = s.profile.origin;
    const peer = githubPeer;
    if (!peer) throw new Error("github peer unavailable");

    const oauthEmail = uniqueEmail("fields-oauth");
    peer.reset();
    peer.setBehavior({
      profile: githubPeerProfile({
        login: "fields-octo",
        id: 990001,
        name: "Fields Octo",
        company: "Octo Corp",
        blog: "VALID@Example.TEST",
        bio: "oauth-note",
        twitter_username: "OCTO@Example.TEST",
        location: "KEEP@Example.TEST",
        email: oauthEmail,
      }),
      emails: [{ email: oauthEmail, primary: true, verified: true }],
    });
    const start = await postJson(s.a, origin, "/sign-in/social", {
      provider: "github",
      callbackURL: "/done",
    });
    expect(start.status).toBe(200);
    const startBody = (await start.json()) as { url: string };
    const created = await githubCallbackFor(s.a, startBody.url, start);
    expect(created.status).toBe(302);
    expect(created.headers.get("location")).toBe("/done");
    const createdRow = await userRowByEmail(s, oauthEmail);
    expect(createdRow!.prefixCode).toBe("X-X-Octo Corp");
    expect(createdRow!.contact).toBe("octo@example.test");
    expect(createdRow!.validatedPrefix).toBe("V-VALID@Example.TEST");
    expect(createdRow!.validatedOnly).toBe("KEEP@Example.TEST");

    // overrideUserInfoOnSignIn update path: transform-only fields double
    // transform, validator+transform validates the original and transforms
    // once, validator-only fields are validated and stored unchanged.
    peer.reset();
    peer.setBehavior({
      profile: githubPeerProfile({
        login: "fields-octo",
        id: 990001,
        name: "Fields Octo Renamed",
        company: "New Corp",
        blog: "NEWVALID@Example.TEST",
        bio: "oauth-note",
        twitter_username: "NEW@Example.TEST",
        location: "NEWKEEP@Example.TEST",
        email: oauthEmail,
      }),
      emails: [{ email: oauthEmail, primary: true, verified: true }],
    });
    const overrideStart = await postJson(s.a, origin, "/sign-in/social", {
      provider: "github",
      callbackURL: "/done",
    });
    expect(overrideStart.status).toBe(200);
    const overrideBody = (await overrideStart.json()) as { url: string };
    const overridden = await githubCallbackFor(s.a, overrideBody.url, overrideStart);
    expect(overridden.status).toBe(302);
    expect(overridden.headers.get("location")).toBe("/done");
    const overriddenRow = await userRowByEmail(s, oauthEmail);
    expect(overriddenRow!.prefixCode).toBe("X-X-New Corp");
    expect(overriddenRow!.contact).toBe("new@example.test");
    expect(overriddenRow!.validatedPrefix).toBe("V-NEWVALID@Example.TEST");
    expect(overriddenRow!.validatedOnly).toBe("NEWKEEP@Example.TEST");

    // accountLinking.updateUserInfoOnLink explicit link update path.
    const localEmail = uniqueEmail("fields-link-local");
    const providerEmail = uniqueEmail("fields-link-provider");
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Link Local",
      email: localEmail,
      password: syntheticPassword(),
      requiredNote: "link-note",
    });
    expect(signup.status).toBe(200);
    const localCookie = cookieHeaderFromResponse(signup);
    peer.reset();
    peer.setBehavior({
      profile: githubPeerProfile({
        login: "fields-link",
        id: 990002,
        name: "Linked Name",
        company: "Linked Corp",
        blog: "LINKED@Example.TEST",
        bio: "oauth-note",
        twitter_username: "LINKED@Example.TEST",
        location: "LINKEDKEEP@Example.TEST",
        email: providerEmail,
      }),
      emails: [{ email: providerEmail, primary: true, verified: true }],
    });
    const linkStart = await postJson(
      s.a,
      origin,
      "/link-social",
      { provider: "github", callbackURL: "/linked" },
      localCookie,
    );
    expect(linkStart.status).toBe(200);
    const linkBody = (await linkStart.json()) as { url: string };
    const stateCookie =
      findSetCookie(linkStart, "better-auth.state") ??
      findSetCookie(linkStart, "better-auth.oauth_state");
    expect(stateCookie).toBeDefined();
    const linkAuthorization = peer.authorizeFromUrl(linkBody.url);
    const linkState = new URL(linkBody.url).searchParams.get("state") ?? "";
    const linked = await s.b.request(
      `/callback/github?code=${encodeURIComponent(linkAuthorization.code)}&state=${encodeURIComponent(linkState)}`,
      {
        method: "GET",
        headers: {
          cookie: `${localCookie}; ${cookiePair(stateCookie!).name}=${cookiePair(stateCookie!).value}`,
        },
      },
    );
    expect(linked.status).toBe(302);
    expect(linked.headers.get("location")).toBe("/linked");
    const linkedRow = await userRowByEmail(s, localEmail);
    expect(linkedRow!.prefixCode).toBe("X-X-Linked Corp");
    expect(linkedRow!.contact).toBe("linked@example.test");
    expect(linkedRow!.validatedPrefix).toBe("V-LINKED@Example.TEST");
    expect(linkedRow!.validatedOnly).toBe("LINKEDKEEP@Example.TEST");
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Disabled sibling absence, mapped/serial schema + CLI
// ---------------------------------------------------------------------------

it("sessions disabled sibling has no routes, features or columns", async () => {
  await runPair(sessionsDisabledProfile, async (s) => {
    const origin = s.profile.origin;
    for (const [method, path, body] of [
      ["GET", "/multi-session/list-device-sessions", undefined],
      ["POST", "/multi-session/set-active", { sessionToken: "x" }],
      ["POST", "/multi-session/revoke", { sessionToken: "x" }],
    ] as const) {
      const response = await s.a.request(path, {
        method,
        credentials: "omit",
        headers: body ? { "content-type": "application/json", origin } : { origin },
        ...(body ? { body: JSON.stringify(body) } : {}),
      });
      expect(response.status, path).toBe(404);
    }
    const email = uniqueEmail("disabled");
    const signup = await postJson(s.a, origin, "/sign-up/email", {
      name: "Disabled User",
      email,
      password: syntheticPassword(),
    });
    expect(signup.status).toBe(200);
    expect(findSetCookie(signup, "better-auth.last_used_login_method")).toBeUndefined();
    const columns = await userColumns(s);
    for (const absent of ["nickname", "staffNote", "lastLoginMethod"]) {
      expect(columns).not.toContain(absent);
    }
    const sessionCols = await sessionColumns(s);
    for (const absent of ["theme", "sessionNote"]) {
      expect(sessionCols).not.toContain(absent);
    }
    const disabledCookie = cookieHeaderFromResponse(signup);
    const view = await getWithCookie(s.a, origin, "/get-session", disabledCookie);
    expect(view.status).toBe(200);
    const bodyText = await view.text();
    const body = JSON.parse(bodyText) as Record<string, unknown>;
    expect(body).not.toHaveProperty("label");
    expect(body.user).not.toHaveProperty("nickname");
    expect(body.user).not.toHaveProperty("staffNote");
    expect(bodyText).not.toContain("staffNote");
    const bloodSide = s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
    if (bloodSide !== null) {
      const summary = (await directOp(bloodSide, "registry.inventory", {})) as {
        features: string[];
        operations: Array<{ method: string; path: string }>;
      };
      for (const absent of [
        "multi_session",
        "last_login_method",
        "custom_session",
        "additional_fields",
      ]) {
        expect(summary.features).not.toContain(absent);
      }
      for (const path of [
        "/multi-session/list-device-sessions",
        "/multi-session/set-active",
        "/multi-session/revoke",
      ]) {
        expect(summary.operations.some((op) => op.path === path)).toBe(false);
      }
    }
    const toml = renderBloodHostConfig(sessionsDisabledProfile);
    expect(toml).toContain("multi_session = false");
    expect(toml).toContain("last_login_method = false");
    expect(toml).toContain("custom_session = false");
    expect(toml).toContain("additional_fields = false");
    expect(toml).not.toContain("[auth.multi_session]");
    expect(toml).not.toContain("[auth.last_login_method]");
    expect(toml).not.toContain("[auth.custom_session]");
  });
}, { timeout: 600_000 });

it("sessions mapped and serial schema and CLI parity", async () => {
  await runPair(sessionsMappedProfile, async (s) => {
    const schema = s.profile.schema;
    await s.db.query(
      `ALTER TABLE "${schema}"."app_user" ADD COLUMN "legacy_extra" text DEFAULT 'keep'`,
    );
    await s.db.query(
      `ALTER TABLE "${schema}"."app_session" ADD COLUMN "session_legacy" text DEFAULT 'keep-session'`,
    );
    const email = uniqueEmail("mapped-session");
    const signup = await postJson(s.a, s.profile.origin, "/sign-up/email", {
      name: "Mapped Ada",
      email,
      password: syntheticPassword(),
      nickname: "Ada",
    });
    expect(signup.status).toBe(200);
    const body = (await signup.json()) as { token: string; user: Record<string, unknown> };
    expect(body.user.nickname).toBe("Ada");
    expect(body.user).not.toHaveProperty("staffNote");
    const mappedCookie = cookieHeaderFromResponse(signup);
    const view = await getWithCookie(
      s.a,
      s.profile.origin,
      "/get-session?disableCookieCache=true",
      mappedCookie,
    );
    const viewBody = (await view.json()) as {
      label: string;
      user: Record<string, unknown>;
      session: Record<string, unknown>;
    };
    expect(viewBody.label).toBe("Ada");
    expect(viewBody.user).not.toHaveProperty("staffNote");
    expect(viewBody.session.theme).toBe("light");
    expect(viewBody.session).not.toHaveProperty("sessionNote");
    const userRows = await s.db.query(
      `SELECT * FROM "${schema}"."app_user" WHERE "email_address" = $1`,
      [email],
    );
    expect(userRows.rows).toHaveLength(1);
    expect(userRows.rows[0]!.nickname_value).toBe("Ada");
    expect(userRows.rows[0]!.staff_note).toBe("staff-only-note");
    expect(userRows.rows[0]!.login_method).toBe("email");
    expect(userRows.rows[0]!.legacy_extra).toBe("keep");
    expect(String(userRows.rows[0]!.id)).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
    );
    const sessionRows = await s.db.query(
      `SELECT * FROM "${schema}"."app_session" WHERE "user_id" = $1`,
      [userRows.rows[0]!.id],
    );
    expect(sessionRows.rows).toHaveLength(1);
    expect(sessionRows.rows[0]!.session_theme).toBe("light");
    expect(sessionRows.rows[0]!.session_note).toBe("session-hidden-note");
    expect(sessionRows.rows[0]!.session_legacy).toBe("keep-session");
    // Multi-session cookie names follow the configured session cookie name.
    expect(
      findSetCookie(
        signup,
        `better-auth.session_token_multi-${body.token.toLowerCase()}`,
      ),
    ).toBeDefined();

    await expectSchemaToolParity(s, "mapped");
  });

  await runPair(sessionsSerialProfile, async (s) => {
    const email = uniqueEmail("serial-session");
    const signup = await postJson(s.a, s.profile.origin, "/sign-up/email", {
      name: "Serial Ada",
      email,
      password: syntheticPassword(),
      nickname: "Serial Ada",
    });
    expect(signup.status).toBe(200);
    const body = (await signup.json()) as { token: string; user: Record<string, unknown> };
    expect(body.user.nickname).toBe("Serial Ada");
    expect(body.user).not.toHaveProperty("staffNote");
    const serialCookie = cookieHeaderFromResponse(signup);
    const view = await getWithCookie(
      s.a,
      s.profile.origin,
      "/get-session?disableCookieCache=true",
      serialCookie,
    );
    const viewBody = (await view.json()) as {
      label: string;
      user: Record<string, unknown>;
      session: Record<string, unknown>;
    };
    expect(viewBody.label).toBe("Serial Ada");
    expect(viewBody.user).not.toHaveProperty("staffNote");
    expect(viewBody.session.theme).toBe("light");
    const row = await userRowByEmail(s, email);
    expect(row!.lastLoginMethod).toBe("email");
    expect(row!.staffNote).toBe("staff-only-note");
    await expectSchemaToolParity(s, "serial");
  });
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Config/TOML/profile validation and startup rejection
// ---------------------------------------------------------------------------

it("sessions config, TOML rendering and startup validation", async () => {
  const toml = renderBloodHostConfig(sessionsProfile);
  expect(toml).toContain("multi_session = true");
  expect(toml).toContain("last_login_method = true");
  expect(toml).toContain("custom_session = true");
  expect(toml).toContain("additional_fields = true");
  expect(toml).toContain("[auth.multi_session]");
  expect(toml).toContain("maximum_sessions = 5");
  expect(toml).toContain("[auth.last_login_method]");
  expect(toml).toContain('cookie_name = "better-auth.last_used_login_method"');
  expect(toml).toContain("max_age = 2592000");
  expect(toml).toContain("store_in_database = false");
  expect(toml).toContain('before_store_cookie_mode = "allow"');
  expect(toml).toContain("[auth.custom_session]");
  expect(toml).toContain("mutate_list_device_sessions = false");
  expect(toml).toContain("include_user = true");
  expect(toml).toContain("include_session = true");
  expect(toml).toContain("[[auth.custom_session.fields]]");
  expect(toml).toContain('name = "label"');
  expect(toml).toContain('source = "user.nickname"');
  expect(toml).toContain('name = "nickname"');
  expect(toml).toContain('name = "staffNote"');
  expect(toml).toContain('column = "staffNote"');
  expect(toml).toContain("returned = false");
  expect(toml).toContain('default_json = "\\"staff-only-note\\""');
  expect(toml).toContain('name = "sessionNote"');
  expect(toml).not.toContain(sessionsProfile.keys.secret);
  expect(toml).not.toContain(sessionsProfile.origin);

  const mappedToml = renderBloodHostConfig(sessionsMappedProfile);
  expect(mappedToml).toContain('field_column = "login_method"');
  expect(mappedToml).toContain('column = "nickname_value"');
  expect(mappedToml).toContain('column = "session_theme"');

  const customToml = renderBloodHostConfig(sessionsLastLoginCustomProfile);
  expect(customToml).toContain('cookie_name = "custom.last_login_method"');
  expect(customToml).toContain("max_age = 120");
  expect(customToml).toContain("store_in_database = true");
  expect(customToml).toContain('field_column = "login_method"');

  const resolverToml = renderBloodHostConfig(sessionsLastLoginResolverProfile);
  expect(resolverToml).toContain("[[auth.last_login_method.resolver_rules]]");
  expect(resolverToml).toContain('match = "exact"');
  expect(resolverToml).toContain('value = "/sign-in/username"');
  expect(resolverToml).toContain('method = "username"');

  const allowToml = renderBloodHostConfig(sessionsLastLoginAllowMethodsProfile);
  expect(allowToml).toContain('before_store_cookie_mode = "allow_methods"');
  expect(allowToml).toContain('before_store_cookie_methods = ["email"]');

  const mutateToml = renderBloodHostConfig(sessionsCustomMutateProfile);
  expect(mutateToml).toContain("mutate_list_device_sessions = true");

  const withOptions = (patch: Record<string, unknown>): Profile =>
    ({
      ...sessionsProfile,
      ...patch,
    }) as unknown as Profile;

  expect(() =>
    referenceProfile(
      withOptions({ lastLoginMethod: { customResolveMethod: () => "x" } }),
    ),
  ).toThrow(/customResolveMethod|callback|rules/i);
  expect(() =>
    referenceProfile(
      withOptions({ lastLoginMethod: { beforeStoreCookie: () => true } }),
    ),
  ).toThrow(/beforeStoreCookie|callback|policy/i);
  expect(() =>
    referenceProfile(
      withOptions({ multiSession: { maximumSessions: -1 } }),
    ),
  ).toThrow(/maximumSessions|non-negative/i);
  expect(() =>
    referenceProfile(
      withOptions({ multiSession: { maximumSessions: 1.5 } }),
    ),
  ).toThrow(/maximumSessions|integer/i);
  expect(() =>
    referenceProfile(
      withOptions({ lastLoginMethod: { cookieName: "bad;name" } }),
    ),
  ).toThrow(/cookieName|cookie/i);
  expect(() =>
    referenceProfile(
      withOptions({ lastLoginMethod: { maxAge: 999_999_999 } }),
    ),
  ).toThrow(/maxAge|cookie/i);
  expect(() =>
    referenceProfile(
      withOptions({ customSession: () => ({}) }),
    ),
  ).toThrow(/customSession|plain object|callback/i);
  expect(() =>
    referenceProfile(
      withOptions({
        customSession: {
          enabled: true,
          shouldMutateListDeviceSessionsEndpoint: false,
          includeUser: true,
          includeSession: true,
          fields: [{ name: "label", source: "nickname" }],
        },
      }),
    ),
  ).toThrow(/source|user\.|session\./i);
  expect(() =>
    referenceProfile(
      withOptions({
        customSession: {
          enabled: true,
          shouldMutateListDeviceSessionsEndpoint: false,
          includeUser: true,
          includeSession: true,
          fields: [{ name: "user", source: "user.name" }],
        },
      }),
    ),
  ).toThrow(/name|invalid/i);
  const badAdditional = {
    ...sessionsAdditionalFieldsProfile,
    id: "bad-additional",
    options: {
      ...(sessionsAdditionalFieldsProfile.options as Record<string, unknown>),
      user: {
        additionalFields: {
          bad: { type: "string", transform: () => "x" },
        },
      },
    },
  } as unknown as Profile;
  expect(() => renderBloodHostConfig(badAdditional)).toThrow(/transform|function|callback/i);

  // Startup rejects invalid/mismatched TOML without leaking secrets.
  const hosts = await ensureBloodHosts();
  const secret = "synthetic-sessions-secret-0123456789";
  const dbPassword = "synthetic-sessions-db-password";
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    BETTER_AUTH_URL: "http://127.0.0.1:4317",
    BETTER_AUTH_SECRET: secret,
    DATABASE_URL: `postgres://user:${dbPassword}@127.0.0.1:5432/db`,
  };
  delete env.BETTER_AUTH_SECRETS;
  const additionalToml = renderBloodHostConfig(sessionsAdditionalFieldsProfile);
  const invalidCases: Array<{ label: string; toml: string; code: string }> = [
    {
      label: "negative-max-sessions",
      toml: toml.replace("maximum_sessions = 5", "maximum_sessions = -1"),
      code: "invalid_config",
    },
    {
      label: "unknown-feature-key",
      toml: toml.replace("multi_session = true", "multi_session = true\nunknown_feature = true"),
      code: "unknown_config_key",
    },
    {
      label: "unknown-multi-session-key",
      toml: toml.replace("[auth.multi_session]\n", "[auth.multi_session]\nbogus = true\n"),
      code: "unknown_config_key",
    },
    {
      label: "bad-cookie-mode",
      toml: toml.replace('before_store_cookie_mode = "allow"', 'before_store_cookie_mode = "bogus"'),
      code: "invalid_config",
    },
    {
      label: "bad-cookie-max-age",
      toml: toml.replace("max_age = 2592000", "max_age = 999999999"),
      code: "invalid_config",
    },
    {
      label: "bad-last-login-column",
      toml: toml.replace('field_column = "lastLoginMethod"', 'field_column = "bad-column"'),
      code: "invalid_config",
    },
    {
      label: "bad-custom-source",
      toml: toml.replace('source = "user.nickname"', 'source = "nickname"'),
      code: "invalid_config",
    },
    {
      label: "unknown-custom-key",
      toml: toml.replace("[auth.custom_session]\n", "[auth.custom_session]\nbogus = true\n"),
      code: "unknown_config_key",
    },
    {
      label: "bad-additional-validator",
      toml: additionalToml.replace('validator = "email"', 'validator = "regex"'),
      code: "invalid_config",
    },
    {
      label: "bad-additional-transform",
      toml: additionalToml.replace('transform = "lowercase"', 'transform = "reverse"'),
      code: "invalid_config",
    },
  ];
  for (const entry of invalidCases) {
    if (entry.toml === toml || entry.toml === additionalToml) {
      throw new Error(`mutation did not apply for ${entry.label}`);
    }
    const directory = await mkdtemp("/tmp/opencode/sessions-startup-");
    const configPath = join(directory, "config.toml");
    try {
      await writeFile(configPath, entry.toml, "utf8");
      for (const binary of [hosts.probe, hosts.server]) {
        const result = spawnSync(binary, ["serve", configPath], {
          cwd: join(process.cwd(), ".."),
          env,
          encoding: "utf8",
          timeout: 30_000,
        });
        expect(result.status, `${entry.label} ${binary}: ${result.stderr}`).not.toBe(0);
        expect(result.stderr, `${entry.label} ${binary}`).toContain(entry.code);
        expect(result.stderr).not.toContain(secret);
        expect(result.stderr).not.toContain(dbPassword);
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  }
}, { timeout: 600_000 });

// ---------------------------------------------------------------------------
// Typed façades, probe isolation and registry metadata
// ---------------------------------------------------------------------------

it("sessions typed facades and probe isolation", async () => {
  await runPair(sessionsProfile, async (s) => {
    const origin = s.profile.origin;
    const adaEmail = uniqueEmail("facade-ada");
    const ada = await postJson(s.a, origin, "/sign-up/email", {
      name: "Facade Ada",
      email: adaEmail,
      password: syntheticPassword(),
      nickname: "Ada",
    });
    expect(ada.status).toBe(200);
    const adaBody = (await ada.json()) as { token: string };
    const graceEmail = uniqueEmail("facade-grace");
    const grace = await postJson(s.a, origin, "/sign-up/email", {
      name: "Facade Grace",
      email: graceEmail,
      password: syntheticPassword(),
      nickname: "Grace",
    });
    expect(grace.status).toBe(200);
    const graceBody = (await grace.json()) as { token: string };
    let jar = applySetCookies("", ada);
    jar = applySetCookies(jar, grace);

    const facadeList = (await directOp(s.a, "multiSession.facade.listDeviceSessions", {
      cookie: jar,
    })) as {
      ok: boolean;
      value: Array<{ session: { token: string }; user: Record<string, unknown> }>;
    };
    expect(facadeList.ok).toBe(true);
    expect(facadeList.value).toHaveLength(2);
    expect(facadeList.value.map((entry) => entry.user.email)).toEqual([adaEmail, graceEmail]);
    expect(facadeList.value[0]!.user.nickname).toBe("Ada");
    expect(facadeList.value[0]!.user).not.toHaveProperty("staffNote");

    const facadeSetActive = (await directOp(s.a, "multiSession.facade.setActiveSession", {
      cookie: jar,
      body: { sessionToken: adaBody.token },
    })) as {
      ok: boolean;
      value: { session: { token: string }; user: Record<string, unknown> };
    };
    expect(facadeSetActive.ok).toBe(true);
    expect(facadeSetActive.value.session.token).toBe(adaBody.token);
    expect(facadeSetActive.value.user.nickname).toBe("Ada");
    expect(facadeSetActive.value.user).not.toHaveProperty("staffNote");

    const directSetActive = (await directOp(s.a, "multiSession.direct.setActiveSession", {
      cookie: jar,
      body: { sessionToken: graceBody.token },
    })) as {
      ok: boolean;
      status: number;
      value: { session: { token: string } };
      headers: Array<[string, string]>;
    };
    expect(directSetActive.ok).toBe(true);
    expect(directSetActive.status).toBe(200);
    expect(directSetActive.value.session.token).toBe(graceBody.token);
    expect(directSetActive.headers.some(([name, value]) => name === "set-cookie" && value.startsWith("better-auth.session_token="))).toBe(true);

    const facadeSession = (await directOp(s.a, "customSession.facade.getSession", {
      cookie: jar,
    })) as { ok: boolean; value: { label: string; user: Record<string, unknown> } | null };
    expect(facadeSession.ok).toBe(true);
    expect(facadeSession.value?.label).toBe("Grace");
    expect(facadeSession.value?.user).not.toHaveProperty("staffNote");

    const directSession = (await directOp(s.a, "customSession.direct.getSession", {
      cookie: jar,
    })) as {
      ok: boolean;
      status: number;
      value: { label: string } | null;
      headers: Array<[string, string]>;
    };
    expect(directSession.ok).toBe(true);
    expect(directSession.status).toBe(200);
    expect(directSession.value?.label).toBe("Grace");
    expect(directSession.headers.some(([name, value]) => name === "cache-control" && value === "no-store")).toBe(true);

    const directRevoke = (await directOp(s.a, "multiSession.direct.revokeDeviceSession", {
      cookie: jar,
      body: { sessionToken: graceBody.token },
    })) as {
      ok: boolean;
      status: number;
      value: { status: boolean };
      headers: Array<[string, string]>;
    };
    expect(directRevoke.ok).toBe(true);
    expect(directRevoke.status).toBe(200);
    expect(directRevoke.value).toEqual({ status: true });
    expect(directRevoke.headers.some(([name, value]) => name === "set-cookie" && value.includes(`_multi-${graceBody.token.toLowerCase()}`) && /Max-Age=0/i.test(value))).toBe(true);

    const declared = (await directOp(s.a, "additionalFields.declare", {})) as {
      ok: boolean;
      value: Array<Record<string, unknown>>;
    };
    expect(declared.ok).toBe(true);
    const nickname = declared.value.find(
      (entry) => entry.model === "user" && entry.name === "nickname",
    );
    expect(nickname).toMatchObject({
      column: "nickname",
      type: "string",
      required: false,
      input: true,
      returned: true,
      hasDefault: false,
      unique: false,
      index: false,
    });
    const staffNote = declared.value.find(
      (entry) => entry.model === "user" && entry.name === "staffNote",
    );
    expect(staffNote).toMatchObject({
      required: false,
      input: false,
      returned: false,
      hasDefault: true,
      defaultJson: "\"staff-only-note\"",
    });
    const sessionTheme = declared.value.find(
      (entry) => entry.model === "session" && entry.name === "theme",
    );
    expect(sessionTheme).toMatchObject({
      input: true,
      returned: true,
      hasDefault: true,
      defaultJson: "\"light\"",
    });

    const describe = (await directOp(s.a, "lastLoginMethod.describe", {})) as {
      ok: boolean;
      value: Record<string, unknown>;
    };
    expect(describe.ok).toBe(true);
    expect(describe.value).toMatchObject({
      cookieName: "better-auth.last_used_login_method",
      maxAge: 2592000,
      storeInDatabase: false,
      fieldColumn: "lastLoginMethod",
      resolverRules: [],
      beforeStoreCookie: { mode: "allow", methods: [] },
    });

    // Probe operations are never mounted on the public HTTP listener.
    for (const operation of [
      "multiSession.facade.listDeviceSessions",
      "multiSession.direct.setActiveSession",
      "customSession.facade.getSession",
      "customSession.direct.getSession",
      "additionalFields.declare",
      "lastLoginMethod.describe",
    ]) {
      const response = await s.a.request(`/${operation}`, {
        method: "POST",
        credentials: "omit",
        headers: { "content-type": "application/json" },
        body: "{}",
      });
      expect(response.status, operation).toBe(404);
    }

    // Registry metadata: pinned public operations, no synthetic routes.
    for (const side of [s.a, s.b]) {
      const summary = (await directOp(side, "registry.inventory", {})) as {
        operations: Array<{
          id: string;
          method: string;
          path: string;
          visibility: string;
          errors: string[];
        }>;
        features: string[];
      };
      const routes = summary.operations.map((op) => `${op.method} ${op.path}`);
      expect(routes).toContain("GET /multi-session/list-device-sessions");
      expect(routes).toContain("POST /multi-session/set-active");
      expect(routes).toContain("POST /multi-session/revoke");
      expect(routes.filter((route) => route === "GET /get-session")).toHaveLength(1);
      expect(summary.operations.some((op) => op.id.startsWith("multiSession."))).toBe(false);
      expect(summary.operations.some((op) => op.id.startsWith("customSession."))).toBe(false);
      expect(summary.operations.some((op) => op.id.startsWith("lastLoginMethod."))).toBe(false);
      expect(summary.operations.some((op) => op.id.startsWith("additionalFields."))).toBe(false);
      const setActive = summary.operations.find((op) => op.id === "setActiveSession");
      expect(setActive).toMatchObject({
        method: "POST",
        path: "/multi-session/set-active",
        visibility: "public",
      });
      const revoke = summary.operations.find((op) => op.id === "revokeDeviceSession");
      expect(revoke).toMatchObject({
        method: "POST",
        path: "/multi-session/revoke",
        visibility: "public",
      });
      const list = summary.operations.find((op) => op.id === "listDeviceSessions");
      expect(list).toMatchObject({
        method: "GET",
        path: "/multi-session/list-device-sessions",
        visibility: "public",
      });
    }
    const bloodSide = s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
    if (bloodSide !== null) {
      const summary = (await directOp(bloodSide, "registry.inventory", {})) as {
        features: string[];
        public_types: string[];
        operations: Array<{ id: string; errors: string[] }>;
      };
      const bloodSetActive = summary.operations.find((op) => op.id === "setActiveSession");
      expect(bloodSetActive?.errors).toContain("INVALID_SESSION_TOKEN");
      const bloodRevoke = summary.operations.find((op) => op.id === "revokeDeviceSession");
      expect(bloodRevoke?.errors).toEqual(
        expect.arrayContaining(["INVALID_SESSION_TOKEN", "UNAUTHORIZED"]),
      );
      for (const feature of [
        "multi_session",
        "last_login_method",
        "custom_session",
        "additional_fields",
      ]) {
        expect(summary.features).toContain(feature);
      }
      for (const typeName of [
        "MultiSessionSetActiveInput",
        "MultiSessionRevokeInput",
        "MultiSessionDeviceSession",
        "LastLoginMethodDeclaration",
        "CustomSessionFieldDeclaration",
        "AdditionalFieldDeclaration",
      ]) {
        expect(summary.public_types).toContain(typeName);
      }
    }
  });
}, { timeout: 600_000 });
