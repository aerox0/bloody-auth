import { createHmac, randomBytes } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, beforeAll, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture, withDatabase } from "../harness/database.js";
import {
  githubPeerProfile,
  startGithubPeer,
  type GithubPeer,
} from "../harness/github-peer.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import { migrateReference } from "../harness/peer.js";
import { ensureBloodHosts, ensureSchemaTool } from "../harness/probes.js";
import { referenceProfile } from "../harness/profile.js";
import { record, type Trace } from "../harness/trace.js";
import { GITHUB_ENV } from "../profiles/github.js";
import {
  accountsAdminProfile,
  accountsOAuthProfile,
  accountsOriginProfile,
  accountsAnonymousDisableDeleteProfile,
  accountsAnonymousEmailProfile,
  accountsAnonymousInvalidEmailProfile,
  accountsAnonymousOnlyProfile,
  accountsAnonymousOptionsProfile,
  accountsAnonymousValidationProfile,
  accountsDisabledProfile,
  accountsMappedProfile,
  accountsProfile,
  accountsSerialProfile,
  accountsTwoFactorProfile,
  accountsUsernameImmutableProfile,
  accountsUsernameNoDisplayProfile,
  accountsUsernameOnlyProfile,
  accountsUsernameOptionsProfile,
  accountsUsernamePostProfile,
  accountsUsernamePreProfile,
} from "../profiles/accounts.js";

const GITHUB_CLIENT_ID = "synthetic-accounts-github-client-id";
const GITHUB_CLIENT_SECRET = randomBytes(24).toString("hex");
let githubPeer: GithubPeer | null = null;

beforeAll(async () => {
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
  for (const key of Object.values(GITHUB_ENV)) delete process.env[key];
  for (const close of [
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

const LINK_EFFECT = "anonymous.link";

function uniqueEmail(label: string): string {
  return `${label}-${randomBytes(6).toString("hex")}@example.test`;
}

function syntheticPassword(): string {
  return `Synthetic-Pass-${randomBytes(8).toString("hex")}`;
}

function setCookieValues(response: Response): Map<string, string> {
  const map = new Map<string, string>();
  for (const entry of response.headers.getSetCookie()) {
    const first = entry.split(";")[0] ?? "";
    const eq = first.indexOf("=");
    if (eq <= 0) continue;
    const name = first.slice(0, eq);
    const value = first.slice(eq + 1);
    if (value.length === 0 || /;\s*max-age=0\b/i.test(entry)) map.delete(name);
    else map.set(name, value);
  }
  return map;
}

function cookieHeaderFromValues(values: Map<string, string>): string {
  return [...values.entries()].map(([name, value]) => `${name}=${value}`).join("; ");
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
  return cookieHeaderFromValues(map);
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
  return await side.request(path, {
    method: "POST",
    credentials: "omit",
    headers,
    body: JSON.stringify(body),
  });
}

async function getJson(
  side: Side,
  origin: string,
  path: string,
  cookie?: string,
): Promise<Response> {
  const headers: Record<string, string> = { origin };
  if (cookie) headers.cookie = cookie;
  return await side.request(path, {
    method: "GET",
    credentials: "omit",
    headers,
  });
}

async function rowsFor(
  s: Pair,
  table: string,
  where = "",
  schema = "public",
): Promise<Array<Record<string, unknown>>> {
  const result = await s.db.query(
    `SELECT * FROM "${schema}"."${table}"${where ? ` WHERE ${where}` : ""} ORDER BY 1`,
  );
  return result.rows as Array<Record<string, unknown>>;
}

async function clearTables(s: Pair, schema = "public"): Promise<void> {
  const tables = await s.db.query(
    "SELECT table_name FROM information_schema.tables WHERE table_schema = $1 AND table_type = 'BASE TABLE' ORDER BY table_name",
    [schema],
  );
  const names = (tables.rows as Array<{ table_name: string }>).map(
    (row) => `"${schema}"."${row.table_name.replaceAll('"', '""')}"`,
  );
  if (names.length > 0) {
    await s.db.query(`TRUNCATE ${names.join(", ")} CASCADE`);
  }
}

function sideLabel(s: Pair, side: Side): "a" | "b" {
  return side === s.a ? "a" : "b";
}

function sideEmitsEffects(s: Pair, side: Side): boolean {
  const kind = side === s.a ? s.pairing.a : s.pairing.b;
  return !(kind === "blood" && s.pairing.bloodMode === "standalone");
}

async function waitForTrace(
  s: Pair,
  predicate: (trace: Trace) => boolean,
  timeoutMs = 3000,
): Promise<Trace> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const trace = await record(s);
    if (predicate(trace)) return trace;
    if (Date.now() > deadline) {
      expect(predicate(trace)).toBe(true);
      return trace;
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

function linkHookCount(trace: Trace, peer: "a" | "b"): number {
  return trace.effects.hooks.filter(
    (hook) => hook.peer === peer && hook.name === LINK_EFFECT,
  ).length;
}

async function signUp(
  s: Pair,
  side: Side,
  body: Record<string, unknown>,
  cookie?: string,
): Promise<{ response: Response; body: Record<string, unknown> }> {
  const response = await postJson(
    side,
    s.profile.origin,
    "/sign-up/email",
    {
      name: "Account User",
      email: uniqueEmail("user"),
      password: syntheticPassword(),
      ...body,
    },
    cookie,
  );
  const parsed = (await response.json()) as Record<string, unknown>;
  return { response, body: parsed };
}

async function signInEmail(
  s: Pair,
  side: Side,
  email: string,
  password: string,
  cookie?: string,
): Promise<Response> {
  return await postJson(
    side,
    s.profile.origin,
    "/sign-in/email",
    { email, password },
    cookie,
  );
}

async function anonymousSignIn(
  s: Pair,
  side: Side,
  cookie?: string,
): Promise<Response> {
  return await postJson(side, s.profile.origin, "/sign-in/anonymous", {}, cookie);
}

function base32Decode(text: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = text.toUpperCase().replace(/=+$/g, "");
  let buffer = 0;
  let bits = 0;
  const out: number[] = [];
  for (const char of clean) {
    const value = alphabet.indexOf(char);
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

function hotp(key: Buffer, counter: number, digits: number): string {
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

function totpFromUri(uri: string, timeMs: number = Date.now()): string {
  const parsed = new URL(uri);
  const secret = parsed.searchParams.get("secret");
  if (!secret) throw new Error("totp URI missing secret");
  const digits = Number(parsed.searchParams.get("digits") ?? "6");
  const period = Number(parsed.searchParams.get("period") ?? "30");
  const key = base32Decode(secret);
  const counter = Math.floor(timeMs / 1000 / period);
  return hotp(key, counter, digits);
}

scenario("accounts", async (s) => {
  await clearTables(s);
  const origin = s.profile.origin;

  // --- Required guest claims normalized username scenario ---
  const guest = (await s.a.post("/sign-in/anonymous", {})) as Response & { json(): Promise<any> };
  expect(guest.status).toBe(200);
  const guestBody = (await guest.clone().json()) as {
    token: string;
    user: Record<string, unknown>;
  };
  const guestId = String(guestBody.user.id);
  expect(typeof guestBody.token).toBe("string");
  expect(String(guestBody.user.email)).toMatch(
    /^[A-Za-z0-9]+@anonymous\.placeholder\.invalid$/,
  );
  expect(guestBody.user.name).toBe("Anonymous");
  expect(guestBody.user.emailVerified).toBe(false);
  expect(guestBody.user.username).toBeNull();
  expect(guestBody.user.displayUsername).toBeNull();
  expect(guestBody.user.isAnonymous).toBe(true);

  const adaEmail = uniqueEmail("ada");
  const adaPassword = syntheticPassword();
  const adaSignup = await s.b.post("/sign-up/email", {
    name: "Ada Lovelace",
    email: adaEmail,
    password: adaPassword,
    username: "Ada",
  });
  expect(adaSignup.status).toBe(200);
  const adaSignupBody = (await adaSignup.json()) as {
    token: string;
    user: Record<string, unknown>;
  };
  expect(adaSignupBody.user.username).toBe("ada");
  expect(adaSignupBody.user.displayUsername).toBe("Ada");
  expect(adaSignupBody.user.isAnonymous).toBe(false);
  const adaUserId = String(adaSignupBody.user.id);
  expect(adaUserId).not.toBe(guestId);

  let linkCount = 0;
  if (sideEmitsEffects(s, s.b)) {
    const peer = sideLabel(s, s.b);
    const trace = await waitForTrace(
      s,
      (candidate) => linkHookCount(candidate, peer) >= 1,
    );
    linkCount = linkHookCount(trace, peer);
    const hook = trace.effects.hooks.find(
      (entry) => entry.peer === peer && entry.name === LINK_EFFECT,
    );
    expect(hook?.data).toMatchObject({
      anonymousUser: { user: { id: guestId } },
      newUser: { user: { id: adaUserId, email: adaEmail, username: "ada" } },
    });
  } else {
    const oldGuest = await rowsFor(s, "user", `"id" = '${guestId}'`);
    linkCount = oldGuest.length === 0 ? 1 : 0;
  }

  expect(((await guest.json()) as { user: { isAnonymous: boolean } }).user.isAnonymous).toBe(true)
  expect(linkCount).toBe(1)
  expect(await (await s.a.post("/is-username-available",{username:"ada"})).json()).toEqual({available:false})

  // Old guest user and sessions are removed after linking.
  expect(await rowsFor(s, "user", `"id" = '${guestId}'`)).toHaveLength(0);
  expect(await rowsFor(s, "session", `"userId" = '${guestId}'`)).toHaveLength(0);
  expect(
    await rowsFor(s, "account", `"userId" = '${guestId}'`),
  ).toHaveLength(0);
  const adaRows = await rowsFor(s, "user", `"id" = '${adaUserId}'`);
  expect(adaRows[0]!.username).toBe("ada");
  expect(adaRows[0]!.displayUsername).toBe("Ada");
  expect(adaRows[0]!.isAnonymous).toBe(false);
  expect(adaRows[0]!.email).toBe(adaEmail);
  // Shared jar carries the new signed-in session.
  const adaSession = await s.a.get("/get-session?disableCookieCache=true");
  const adaSessionBody = (await adaSession.json()) as {
    user: Record<string, unknown>;
  };
  expect(adaSessionBody.user.id).toBe(adaUserId);
  expect(adaSessionBody.user.username).toBe("ada");
  expect(adaSessionBody.user.displayUsername).toBe("Ada");
  expect(adaSessionBody.user.isAnonymous).toBe(false);

  // Availability endpoint normalization and validation.
  expect(
    await (await postJson(s.a, origin, "/is-username-available", { username: "ADA" })).json(),
  ).toEqual({ available: false });
  expect(
    await (await postJson(s.a, origin, "/is-username-available", { username: "ada2" })).json(),
  ).toEqual({ available: true });
  for (const [username, status, code] of [
    ["invalid username!", 422, "INVALID_USERNAME"],
    ["ab", 422, "USERNAME_TOO_SHORT"],
    ["a".repeat(31), 422, "USERNAME_TOO_LONG"],
    ["", 422, "INVALID_USERNAME"],
  ] as const) {
    const res = await postJson(s.a, origin, "/is-username-available", {
      username,
    });
    expect(res.status, username).toBe(status);
    expect(((await res.json()) as { code?: string }).code, username).toBe(code);
  }
  const badAvailable = await postJson(s.a, origin, "/is-username-available", {
    username: 42,
  });
  expect(badAvailable.status).toBe(400);
  expect(((await badAvailable.json()) as { code?: string }).code).toBe(
    "VALIDATION_ERROR",
  );

  // Username sign-in parity and errors.
  const usernameSignIn = await postJson(
    s.a,
    origin,
    "/sign-in/username",
    { username: "ADA", password: adaPassword },
  );
  expect(usernameSignIn.status).toBe(200);
  const usernameSignInBody = (await usernameSignIn.json()) as {
    redirect: boolean;
    token: string;
    url?: string;
    user: Record<string, unknown>;
  };
  expect(usernameSignInBody.redirect).toBe(false);
  expect(usernameSignInBody.url).toBeUndefined();
  expect(usernameSignInBody.user.username).toBe("ada");
  expect(usernameSignInBody.user.displayUsername).toBe("Ada");
  expect(typeof usernameSignInBody.token).toBe("string");
  const usernameRedirect = await postJson(
    s.a,
    origin,
    "/sign-in/username",
    {
      username: "Ada",
      password: adaPassword,
      callbackURL: "/dashboard",
      rememberMe: false,
    },
  );
  expect(usernameRedirect.status).toBe(200);
  expect(usernameRedirect.headers.get("location")).toBe("/dashboard");
  const redirectBody = (await usernameRedirect.json()) as {
    redirect: boolean;
    url?: string;
  };
  expect(redirectBody.redirect).toBe(true);
  expect(redirectBody.url).toBe("/dashboard");
  for (const [body, status, code] of [
    [{ username: "ada", password: "wrong-password" }, 401, "INVALID_USERNAME_OR_PASSWORD"],
    [{ username: "missing_user", password: adaPassword }, 401, "INVALID_USERNAME_OR_PASSWORD"],
    [{ username: "", password: adaPassword }, 401, "INVALID_USERNAME_OR_PASSWORD"],
    [{ username: "ada", password: "" }, 401, "INVALID_USERNAME_OR_PASSWORD"],
    [{ username: "a b", password: adaPassword }, 422, "INVALID_USERNAME"],
    [{ username: "ab", password: adaPassword }, 422, "USERNAME_TOO_SHORT"],
    [{ username: "ada", password: "x".repeat(129) }, 400, "PASSWORD_TOO_LONG"],
  ] as const) {
    const res = await postJson(s.a, origin, "/sign-in/username", body);
    expect(res.status, JSON.stringify(body)).toBe(status);
    expect(((await res.json()) as { code?: string }).code, JSON.stringify(body)).toBe(
      code,
    );
  }
  const badSignIn = await postJson(s.a, origin, "/sign-in/username", {
    username: "ada",
  });
  expect(badSignIn.status).toBe(400);
  expect(((await badSignIn.json()) as { code?: string }).code).toBe(
    "VALIDATION_ERROR",
  );

  // Signup validation, display name preservation and fallback.
  const displayOnly = await signUp(s, s.a, {
    email: uniqueEmail("display-only"),
    displayUsername: "Test_Username",
    password: syntheticPassword(),
  });
  expect(displayOnly.response.status).toBe(200);
  expect((displayOnly.body.user as Record<string, unknown>).username).toBe(
    "test_username",
  );
  expect(
    (displayOnly.body.user as Record<string, unknown>).displayUsername,
  ).toBe("Test_Username");

  const invalidDisplayOnly = await signUp(s, s.a, {
    email: uniqueEmail("invalid-display-only"),
    displayUsername: "Invalid Username",
    password: syntheticPassword(),
  });
  expect(invalidDisplayOnly.response.status).toBe(200);
  expect(
    (invalidDisplayOnly.body.user as Record<string, unknown>).username,
  ).toBeNull();
  expect(
    (invalidDisplayOnly.body.user as Record<string, unknown>).displayUsername,
  ).toBe("Invalid Username");

  const bothFields = await signUp(s, s.a, {
    email: uniqueEmail("both-fields"),
    username: "Custom_User",
    displayUsername: "Fancy Display Name",
    password: syntheticPassword(),
  });
  expect(bothFields.response.status).toBe(200);
  expect((bothFields.body.user as Record<string, unknown>).username).toBe(
    "custom_user",
  );
  expect(
    (bothFields.body.user as Record<string, unknown>).displayUsername,
  ).toBe("Fancy Display Name");

  const emptyUsername = await signUp(s, s.a, {
    email: uniqueEmail("empty-username"),
    username: "",
    displayUsername: "valid_username",
    password: syntheticPassword(),
  });
  expect(emptyUsername.response.status).toBe(400);
  expect((emptyUsername.body as { code?: string }).code).toBe(
    "USERNAME_TOO_SHORT",
  );

  for (const [username, status, code] of [
    ["ADA", 400, "USERNAME_IS_ALREADY_TAKEN"],
    ["new username", 400, "INVALID_USERNAME"],
    ["ab", 400, "USERNAME_TOO_SHORT"],
    ["a".repeat(31), 400, "USERNAME_TOO_LONG"],
  ] as const) {
    const res = await signUp(s, s.a, {
      email: uniqueEmail("invalid"),
      username,
      password: syntheticPassword(),
    });
    expect(res.response.status, username).toBe(status);
    expect((res.body as { code?: string }).code, username).toBe(code);
  }

  // Concurrent colliding registrations: a BEFORE INSERT pause forces both
  // requests past the pre-insert username lookup so the database unique index
  // is the single winner/loser arbiter.
  {
    const password = syntheticPassword();
    const username = `race_${randomBytes(4).toString("hex")}`;
    await s.db.query(
      `CREATE OR REPLACE FUNCTION public.accounts_race_pause() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW."username" = '${username}' THEN PERFORM pg_sleep(0.5); END IF; RETURN NEW; END $$`,
    );
    await s.db.query(
      'DROP TRIGGER IF EXISTS accounts_race_pause_trigger ON "public"."user"',
    );
    await s.db.query(
      'CREATE TRIGGER accounts_race_pause_trigger BEFORE INSERT ON "public"."user" FOR EACH ROW EXECUTE FUNCTION public.accounts_race_pause()',
    );
    try {
      const responses = await Promise.all([
        postJson(s.a, origin, "/sign-up/email", {
          name: "Race One",
          email: uniqueEmail("race-one"),
          password,
          username,
        }),
        postJson(s.b, origin, "/sign-up/email", {
          name: "Race Two",
          email: uniqueEmail("race-two"),
          password,
          username,
        }),
      ]);
      const bodies = await Promise.all(
        responses.map(async (response) => await response.json()),
      );
      const statuses = responses.map((response) => response.status).sort();
      expect(statuses).toEqual([200, 422]);
      const loserIndex = responses.findIndex(
        (response) => response.status !== 200,
      );
      const loserBody = bodies[loserIndex] as { code?: string; message?: string };
      expect(loserBody.code).toBe("FAILED_TO_CREATE_USER");
      expect(loserBody.message).toBe("Failed to create user");
    } finally {
      await s.db.query(
        'DROP TRIGGER IF EXISTS accounts_race_pause_trigger ON "public"."user"',
      );
      await s.db.query("DROP FUNCTION IF EXISTS public.accounts_race_pause()");
    }
  }

  // Update username hooks: format before session, uniqueness, display updates.
  const updateUser = await signUp(s, s.a, {
    email: uniqueEmail("update-user"),
    username: "update_user",
    password: syntheticPassword(),
  });
  expect(updateUser.response.status).toBe(200);
  const updateUserId = String(
    (updateUser.body.user as Record<string, unknown>).id,
  );
  const updateCookie = cookieHeaderFromValues(
    setCookieValues(updateUser.response),
  );
  const updated = await postJson(
    s.a,
    origin,
    "/update-user",
    { username: "New_Username_2.1" },
    updateCookie,
  );
  expect(updated.status).toBe(200);
  expect(await updated.json()).toEqual({ status: true });
  const updatedSession = (await (
    await getJson(s.a, origin, "/get-session?disableCookieCache=true", updateCookie)
  ).json()) as { user: Record<string, unknown> };
  expect(updatedSession.user.username).toBe("new_username_2.1");
  const updatedCookie = applySetCookies(updateCookie, updated);
  const sameCase = await postJson(
    s.a,
    origin,
    "/update-user",
    { username: "NEW_USERNAME_2.1" },
    updatedCookie,
  );
  expect(sameCase.status).toBe(200);
  const duplicateUpdate = await postJson(
    s.a,
    origin,
    "/update-user",
    { username: "ada" },
    updatedCookie,
  );
  expect(duplicateUpdate.status).toBe(400);
  expect(((await duplicateUpdate.json()) as { code?: string }).code).toBe(
    "USERNAME_IS_ALREADY_TAKEN",
  );
  const displayUpdate = await postJson(
    s.a,
    origin,
    "/update-user",
    { displayUsername: "Updated Display" },
    updatedCookie,
  );
  expect(displayUpdate.status).toBe(200);
  const displaySession = (await (
    await getJson(
      s.a,
      origin,
      "/get-session?disableCookieCache=true",
      applySetCookies(updatedCookie, displayUpdate),
    )
  ).json()) as { user: Record<string, unknown> };
  expect(displaySession.user.username).toBe("new_username_2.1");
  expect(displaySession.user.displayUsername).toBe("Updated Display");
  const unauthTaken = await postJson(
    s.a,
    origin,
    "/update-user",
    { username: "ada" },
  );
  expect(unauthTaken.status).toBe(401);
  const unauthShort = await postJson(
    s.a,
    origin,
    "/update-user",
    { username: "ab" },
  );
  expect(unauthShort.status).toBe(400);
  expect(((await unauthShort.json()) as { code?: string }).code).toBe(
    "USERNAME_TOO_SHORT",
  );
  const emptyUpdate = await postJson(
    s.a,
    origin,
    "/update-user",
    { username: "" },
    updatedCookie,
  );
  expect(emptyUpdate.status).toBe(400);
  expect(((await emptyUpdate.json()) as { code?: string }).code).toBe(
    "USERNAME_TOO_SHORT",
  );

  // Non-string username/displayUsername updates are rejected fail-closed on
  // Blood without coercion or mutation. Upstream rejects truthy non-string
  // usernames with an empty 500 and coerces falsy/display values; that
  // divergence is asserted on the reference control only.
  const updateBloodSide =
    s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
  if (updateBloodSide !== null) {
    for (const field of ["username", "displayUsername"] as const) {
      for (const value of [-1, 0, true, false, ["x"], null] as const) {
        const response = await postJson(
          updateBloodSide,
          origin,
          "/update-user",
          { [field]: value },
          updatedCookie,
        );
        expect(response.status, `${field}=${JSON.stringify(value)}`).toBe(400);
        expect(
          ((await response.json()) as { code?: string }).code,
          `${field}=${JSON.stringify(value)}`,
        ).toBe(
          field === "username"
            ? "INVALID_USERNAME"
            : "INVALID_DISPLAY_USERNAME",
        );
        const rows = await rowsFor(
          s,
          "user",
          `"id" = '${updateUserId}'`,
        );
        expect(rows).toHaveLength(1);
        expect(rows[0]!.username).toBe("new_username_2.1");
        expect(rows[0]!.displayUsername).toBe("Updated Display");
      }
    }
    const directUpdate = (await updateBloodSide.direct("user.facade.update", {
      cookie: updatedCookie,
      additionalJson: JSON.stringify({ username: 123 }),
    })) as { ok?: boolean; status?: number; code?: string };
    expect(directUpdate.ok).toBe(false);
    expect(directUpdate.status).toBe(400);
    expect(directUpdate.code).toBe("INVALID_USERNAME");
    const directRows = await rowsFor(s, "user", `"id" = '${updateUserId}'`);
    expect(directRows[0]!.username).toBe("new_username_2.1");
  } else {
    for (const value of [-1, true, ["x"]] as const) {
      const response = await postJson(
        s.a,
        origin,
        "/update-user",
        { username: value },
        updatedCookie,
      );
      expect(response.status, JSON.stringify(value)).toBe(500);
      const rows = await rowsFor(s, "user", `"id" = '${updateUserId}'`);
      expect(rows[0]!.username).toBe("new_username_2.1");
    }
  }

  // Anonymous sign-in again with same cookie is rejected.
  {
    const anon = await anonymousSignIn(s, s.a);
    expect(anon.status).toBe(200);
    const anonCookie = cookieHeaderFromValues(setCookieValues(anon));
    const again = await anonymousSignIn(s, s.a, anonCookie);
    expect(again.status).toBe(400);
    expect(((await again.json()) as { code?: string }).code).toBe(
      "ANONYMOUS_USERS_CANNOT_SIGN_IN_AGAIN_ANONYMOUSLY",
    );
    const deleteAnon = await postJson(
      s.a,
      origin,
      "/delete-anonymous-user",
      {},
      anonCookie,
    );
    expect(deleteAnon.status).toBe(200);
    expect(await deleteAnon.json()).toEqual({ success: true });
    const deleteCookies = deleteAnon.headers.getSetCookie();
    expect(
      deleteCookies.some(
        (cookie) =>
          cookie.startsWith("better-auth.session_token=;") &&
          /max-age=0/i.test(cookie),
      ),
    ).toBe(true);
    expect(
      deleteCookies.some(
        (cookie) =>
          cookie.startsWith("better-auth.dont_remember=;") &&
          /max-age=0/i.test(cookie),
      ),
    ).toBe(true);
    const anonSession = await getJson(
      s.a,
      origin,
      "/get-session?disableCookieCache=true",
      anonCookie,
    );
    expect(await anonSession.json()).toBeNull();
    const deleteAgain = await postJson(
      s.a,
      origin,
      "/delete-anonymous-user",
      {},
      anonCookie,
    );
    expect(deleteAgain.status).toBe(401);
  }
  {
    const regular = await signUp(s, s.a, {
      email: uniqueEmail("not-anonymous"),
      password: syntheticPassword(),
    });
    expect(regular.response.status).toBe(200);
    const regularCookie = cookieHeaderFromValues(
      setCookieValues(regular.response),
    );
    const forbidden = await postJson(
      s.a,
      origin,
      "/delete-anonymous-user",
      {},
      regularCookie,
    );
    expect(forbidden.status).toBe(403);
    expect(((await forbidden.json()) as { code?: string }).code).toBe(
      "USER_IS_NOT_ANONYMOUS",
    );
    const unauthDelete = await postJson(
      s.a,
      origin,
      "/delete-anonymous-user",
      {},
    );
    expect(unauthDelete.status).toBe(401);
    expect(((await unauthDelete.json()) as { code?: string }).code).toBe(
      "UNAUTHORIZED",
    );
  }

  // Typed façades, direct probe operations and probe isolation.
  const facadeAvailable = (await s.a.direct("username.facade.isAvailable", {
    body: { username: "ada" },
  })) as { ok: boolean; status: number; value: { available: boolean } };
  expect(facadeAvailable.ok).toBe(true);
  expect(facadeAvailable.value).toEqual({ available: false });
  const directAvailable = (await s.a.direct("username.direct.isAvailable", {
    body: { username: "ada" },
  })) as { ok: boolean; value: { available: boolean } };
  expect(directAvailable.ok).toBe(true);
  expect(directAvailable.value).toEqual({ available: false });
  const facadeSignIn = (await s.a.direct("username.facade.signIn", {
    body: { username: "ADA", password: adaPassword },
  })) as {
    ok: boolean;
    value: { token: string; user: { username: string } };
  };
  expect(facadeSignIn.ok).toBe(true);
  expect(facadeSignIn.value.user.username).toBe("ada");
  const facadeSignInError = (await s.a.direct("username.facade.signIn", {
    body: { username: "ADA", password: "wrong-password" },
  })) as { ok: boolean; status: number; code: string };
  expect(facadeSignInError.ok).toBe(false);
  expect(facadeSignInError.status).toBe(401);
  expect(facadeSignInError.code).toBe("INVALID_USERNAME_OR_PASSWORD");
  const facadeAnon = (await s.a.direct("anonymous.facade.signIn", {})) as {
    ok: boolean;
    value: { token: string; user: { isAnonymous: boolean } };
  };
  expect(facadeAnon.ok).toBe(true);
  expect(facadeAnon.value.user.isAnonymous).toBe(true);
  const directAnon = (await s.a.direct("anonymous.direct.signIn", {})) as {
    ok: boolean;
    value: { token: string; user: { id: string; isAnonymous: boolean } };
    headers: Array<[string, string]>;
  };
  expect(directAnon.ok).toBe(true);
  expect(directAnon.value.user.isAnonymous).toBe(true);
  const anonDirectCookie = directAnon.headers
    .filter(([name]) => name === "set-cookie")
    .map(([, value]) => value.split(";")[0])
    .join("; ");
  expect(anonDirectCookie).toContain("better-auth.session_token=");
  const facadeDelete = (await s.a.direct("anonymous.facade.delete", {
    cookie: anonDirectCookie,
  })) as { ok: boolean; value: { success: boolean } };
  expect(facadeDelete.ok).toBe(true);
  expect(facadeDelete.value).toEqual({ success: true });
  expect(
    await rowsFor(s, "user", `"id" = '${String(directAnon.value.user.id)}'`),
  ).toHaveLength(0);
  expect(
    (
      await postJson(s.a, origin, "/username.facade.isAvailable", {
        username: "ada",
      })
    ).status,
  ).toBe(404);
  expect(
    (await postJson(s.a, origin, "/anonymous.facade.signIn", {})).status,
  ).toBe(404);
});

it("accounts anonymous options, placeholders and validation", async () => {
  await runPair(accountsAnonymousOptionsProfile, async (s) => {
    await clearTables(s);
    const signIn = await anonymousSignIn(s, s.a);
    expect(signIn.status).toBe(200);
    const body = (await signIn.json()) as { user: Record<string, unknown> };
    expect(body.user.name).toBe("i-am-anonymous");
    expect(String(body.user.email)).toMatch(
      /^temp-[A-Za-z0-9]+@temp\.example\.test$/,
    );
    expect(body.user.isAnonymous).toBe(true);
  });

  await runPair(accountsAnonymousEmailProfile, async (s) => {
    await clearTables(s);
    const signIn = await anonymousSignIn(s, s.a);
    expect(signIn.status).toBe(200);
    const body = (await signIn.json()) as { user: Record<string, unknown> };
    expect(body.user.email).toBe("custom-123@example.test");
    expect(String(body.user.name)).toMatch(/^Guest-[A-Za-z0-9]{32}$/);
    expect(body.user.isAnonymous).toBe(true);
  });

  await runPair(accountsAnonymousInvalidEmailProfile, async (s) => {
    await clearTables(s);
    const signIn = await anonymousSignIn(s, s.a);
    expect(signIn.status).toBe(400);
    const body = (await signIn.json()) as { code?: string; message?: string };
    expect(body.code).toBe("INVALID_EMAIL_FORMAT");
    expect(body.message).toBe("Email was not generated in a valid format");
    expect(await rowsFor(s, "user")).toHaveLength(0);
  });

  await runPair(accountsAnonymousValidationProfile, async (s) => {
    await clearTables(s);
    const signIn = await anonymousSignIn(s, s.a);
    expect(signIn.status).toBe(403);
    const body = (await signIn.json()) as { code?: string; message?: string };
    expect(body.code).toBe("anonymous_blocked");
    expect(body.message).toBe("Anonymous users are not allowed");
    expect(await rowsFor(s, "user")).toHaveLength(0);
  });

  await runPair(accountsAnonymousDisableDeleteProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const guest = await anonymousSignIn(s, s.a);
    expect(guest.status).toBe(200);
    const guestBody = (await guest.json()) as {
      token: string;
      user: Record<string, unknown>;
    };
    const guestId = String(guestBody.user.id);
    const guestCookie = cookieHeaderFromValues(setCookieValues(guest));
    const disabledDelete = await postJson(
      s.a,
      origin,
      "/delete-anonymous-user",
      {},
      guestCookie,
    );
    expect(disabledDelete.status).toBe(400);
    expect(((await disabledDelete.json()) as { code?: string }).code).toBe(
      "DELETE_ANONYMOUS_USER_DISABLED",
    );
    const email = uniqueEmail("disable-delete");
    const password = syntheticPassword();
    const signup = await postJson(
      s.b,
      origin,
      "/sign-up/email",
      { name: "Kept Guest", email, password, username: "Kept_Guest" },
      guestCookie,
    );
    expect(signup.status).toBe(200);
    const signupBody = (await signup.json()) as {
      user: Record<string, unknown>;
    };
    expect(signupBody.user.username).toBe("kept_guest");
    // Guest remains when deletion is disabled.
    expect(await rowsFor(s, "user", `"id" = '${guestId}'`)).toHaveLength(1);
    if (sideEmitsEffects(s, s.b)) {
      const peer = sideLabel(s, s.b);
      const trace = await waitForTrace(
        s,
        (candidate) => linkHookCount(candidate, peer) >= 1,
      );
      expect(linkHookCount(trace, peer)).toBe(1);
    }
  });

  await runPair(accountsOriginProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const raw = async (
      headers: Record<string, string>,
      body?: string,
    ): Promise<Response> =>
      await s.a.request("/sign-in/anonymous", {
        method: "POST",
        credentials: "omit",
        headers,
        ...(body !== undefined ? { body } : {}),
      });

    const valid = await raw(
      { "content-type": "application/json", origin },
      "{}",
    );
    expect(valid.status).toBe(200);
    expect(
      ((await valid.json()) as { user: { isAnonymous: boolean } }).user
        .isAnonymous,
    ).toBe(true);

    const missingOrigin = await raw({ "content-type": "application/json" }, "{}");
    expect(missingOrigin.status).toBe(403);
    expect(((await missingOrigin.json()) as { code?: string }).code).toBe(
      "MISSING_OR_NULL_ORIGIN",
    );

    const invalidOrigin = await raw(
      {
        "content-type": "application/json",
        origin: "https://evil.example.test",
      },
      "{}",
    );
    expect(invalidOrigin.status).toBe(403);
    expect(((await invalidOrigin.json()) as { code?: string }).code).toBe(
      "INVALID_ORIGIN",
    );

    const inferredOrigin = await raw(
      {
        "content-type": "application/json",
        origin: "null",
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
      },
      "{}",
    );
    expect(inferredOrigin.status).toBe(200);

    for (const body of ["[]", '"x"', "123", "null", '{"unexpected":true}', ""]) {
      const response = await raw(
        { "content-type": "application/json", origin },
        body,
      );
      expect(response.status, body).toBe(200);
      expect(
        ((await response.json()) as { user: { isAnonymous: boolean } }).user
          .isAnonymous,
        body,
      ).toBe(true);
    }

    const malformed = await raw(
      { "content-type": "application/json", origin },
      "{",
    );
    expect(malformed.status).toBe(400);
    const malformedBody = (await malformed.json()) as {
      code?: string;
      message?: string;
    };
    expect(malformedBody.code).toBe("BAD_REQUEST");
    expect(malformedBody.message).toBe("Invalid JSON in request body");

    const unsupported = await raw({ origin }, "{}");
    expect(unsupported.status).toBe(415);
    expect(((await unsupported.json()) as { code?: string }).code).toBe(
      "UNSUPPORTED_MEDIA_TYPE",
    );
  });
}, { timeout: 600_000 });

it("accounts disabled siblings omit routes and schema", async () => {
  await runPair(accountsDisabledProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    for (const [method, path, body] of [
      ["POST", "/sign-in/anonymous", {}],
      ["POST", "/delete-anonymous-user", {}],
      ["POST", "/sign-in/username", { username: "ada", password: "password" }],
      ["POST", "/is-username-available", { username: "ada" }],
    ] as const) {
      const response = await s.a.request(path, {
        method,
        credentials: "omit",
        headers: { "content-type": "application/json", origin },
        body: JSON.stringify(body),
      });
      expect(response.status, `${method} ${path}`).toBe(404);
    }
    const signup = await signUp(s, s.a, {
      email: uniqueEmail("disabled"),
      password: syntheticPassword(),
    });
    expect(signup.response.status).toBe(200);
    const user = signup.body.user as Record<string, unknown>;
    expect(user.isAnonymous).toBeUndefined();
    expect(user.username).toBeUndefined();
    expect(user.displayUsername).toBeUndefined();
    const columns = await s.db.query(
      "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'user'",
    );
    const names = (columns.rows as Array<{ column_name: string }>).map(
      (row) => row.column_name,
    );
    for (const absent of ["isAnonymous", "username", "displayUsername"]) {
      expect(names).not.toContain(absent);
    }
    expect(await s.a.direct("fixture.tables", {})).toEqual([
      "account",
      "session",
      "user",
      "verification",
    ]);
    const bloodSide =
      s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
    if (bloodSide !== null) {
      const summary = (await bloodSide.direct("registry.inventory", {})) as {
        features: string[];
        operations: Array<{ id: string }>;
        public_types: string[];
      };
      expect(summary.features).not.toContain("anonymous");
      expect(summary.features).not.toContain("username");
      expect(summary.operations.some((op) => op.id === "signInAnonymous")).toBe(false);
      expect(summary.operations.some((op) => op.id === "signInUsername")).toBe(false);
      expect(summary.public_types).not.toContain("AnonymousSignInOutput");
      expect(summary.public_types).not.toContain("SignInUsernameOutput");
    }
  });

  await runPair(accountsAnonymousOnlyProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    for (const path of ["/sign-in/username", "/is-username-available"]) {
      const response = await postJson(s.a, origin, path, {
        username: "ada",
        password: "password",
      });
      expect(response.status, path).toBe(404);
    }
    const guest = await anonymousSignIn(s, s.a);
    expect(guest.status).toBe(200);
    const body = (await guest.json()) as { user: Record<string, unknown> };
    expect(body.user.isAnonymous).toBe(true);
    expect(body.user.username).toBeUndefined();
    expect(body.user.displayUsername).toBeUndefined();
    const columns = await s.db.query(
      "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'user'",
    );
    const names = (columns.rows as Array<{ column_name: string }>).map(
      (row) => row.column_name,
    );
    expect(names).toContain("isAnonymous");
    expect(names).not.toContain("username");
    expect(names).not.toContain("displayUsername");
    const bloodSide =
      s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
    if (bloodSide !== null) {
      const summary = (await bloodSide.direct("registry.inventory", {})) as {
        features: string[];
        operations: Array<{ id: string }>;
      };
      expect(summary.features).toContain("anonymous");
      expect(summary.features).not.toContain("username");
      expect(summary.operations.some((op) => op.id === "signInAnonymous")).toBe(true);
      expect(summary.operations.some((op) => op.id === "signInUsername")).toBe(false);
    }
  });

  await runPair(accountsUsernameOnlyProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    for (const path of ["/sign-in/anonymous", "/delete-anonymous-user"]) {
      const response = await postJson(s.a, origin, path, {});
      expect(response.status, path).toBe(404);
    }
    const signup = await signUp(s, s.a, {
      email: uniqueEmail("username-only"),
      username: "Ada",
      password: syntheticPassword(),
    });
    expect(signup.response.status).toBe(200);
    const user = signup.body.user as Record<string, unknown>;
    expect(user.username).toBe("ada");
    expect(user.displayUsername).toBe("Ada");
    expect(user.isAnonymous).toBeUndefined();
    const columns = await s.db.query(
      "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'user'",
    );
    const names = (columns.rows as Array<{ column_name: string }>).map(
      (row) => row.column_name,
    );
    expect(names).not.toContain("isAnonymous");
    expect(names).toContain("username");
    expect(names).toContain("displayUsername");
    const bloodSide =
      s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
    if (bloodSide !== null) {
      const summary = (await bloodSide.direct("registry.inventory", {})) as {
        features: string[];
        operations: Array<{ id: string }>;
      };
      expect(summary.features).toContain("username");
      expect(summary.features).not.toContain("anonymous");
      expect(summary.operations.some((op) => op.id === "signInUsername")).toBe(true);
      expect(summary.operations.some((op) => op.id === "signInAnonymous")).toBe(false);
    }
  });
}, { timeout: 600_000 });

it("accounts username options, normalization order, display names and immutability", async () => {
  await runPair(accountsUsernameOptionsProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const password = syntheticPassword();
    const first = await signUp(s, s.a, {
      email: uniqueEmail("options-one"),
      username: "USER_0",
      password,
    });
    expect(first.response.status).toBe(200);
    const firstUser = first.body.user as Record<string, unknown>;
    expect(firstUser.username).toBe("user_o");
    expect(firstUser.displayUsername).toBe("user_0");
    const duplicate = await signUp(s, s.a, {
      email: uniqueEmail("options-dup"),
      username: "user_o",
      password,
    });
    expect(duplicate.response.status).toBe(400);
    expect((duplicate.body as { code?: string }).code).toBe(
      "USERNAME_IS_ALREADY_TAKEN",
    );
    for (const [username, status, code] of [
      ["bad_name", 400, "INVALID_USERNAME"],
      ["u", 400, "USERNAME_TOO_SHORT"],
      ["user_12345678", 400, "USERNAME_TOO_LONG"],
    ] as const) {
      const res = await signUp(s, s.a, {
        email: uniqueEmail("options-invalid"),
        username,
        password,
      });
      expect(res.response.status, username).toBe(status);
      expect((res.body as { code?: string }).code, username).toBe(code);
    }
    const badDisplay = await signUp(s, s.a, {
      email: uniqueEmail("options-display-bad"),
      username: "user_ok",
      displayUsername: "Bad Display!",
      password,
    });
    expect(badDisplay.response.status).toBe(400);
    expect((badDisplay.body as { code?: string }).code).toBe(
      "INVALID_DISPLAY_USERNAME",
    );
    const displayOk = await signUp(s, s.a, {
      email: uniqueEmail("options-display-ok"),
      username: "user_ok2",
      displayUsername: "DISPLAY_OK",
      password,
    });
    expect(displayOk.response.status).toBe(200);
    expect((displayOk.body.user as Record<string, unknown>).displayUsername).toBe(
      "display_ok",
    );
    expect(
      await (
        await postJson(s.a, origin, "/is-username-available", {
          username: "USER_0",
        })
      ).json(),
    ).toEqual({ available: false });
    expect(
      await (
        await postJson(s.a, origin, "/is-username-available", {
          username: "USER_9",
        })
      ).json(),
    ).toEqual({ available: true });
    for (const [username, code] of [
      ["bad_x", "INVALID_USERNAME"],
      ["u", "USERNAME_TOO_SHORT"],
      ["user_12345678", "USERNAME_TOO_LONG"],
    ] as const) {
      const res = await postJson(s.a, origin, "/is-username-available", {
        username,
      });
      expect(res.status, username).toBe(422);
      expect(((await res.json()) as { code?: string }).code, username).toBe(code);
    }
    const signIn = await postJson(s.a, origin, "/sign-in/username", {
      username: "USER_0",
      password,
    });
    expect(signIn.status).toBe(200);
    const signInBody = (await signIn.json()) as {
      user: Record<string, unknown>;
    };
    expect(signInBody.user.username).toBe("user_o");
    expect(signInBody.user.displayUsername).toBe("user_0");
    const signupCookie = cookieHeaderFromValues(setCookieValues(first.response));
    const update = await postJson(
      s.a,
      origin,
      "/update-user",
      { username: "USER_NEW" },
      signupCookie,
    );
    expect(update.status).toBe(200);
    const updatedSession = (await (
      await getJson(
        s.a,
        origin,
        "/get-session?disableCookieCache=true",
        applySetCookies(signupCookie, update),
      )
    ).json()) as { user: Record<string, unknown> };
    expect(updatedSession.user.username).toBe("user_new");
    const badDisplayUpdate = await postJson(
      s.a,
      origin,
      "/update-user",
      { displayUsername: "Bad Display!" },
      applySetCookies(signupCookie, update),
    );
    expect(badDisplayUpdate.status).toBe(400);
    expect(
      ((await badDisplayUpdate.json()) as { code?: string }).code,
    ).toBe("INVALID_DISPLAY_USERNAME");
  });

  await runPair(accountsUsernamePreProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const password = syntheticPassword();
    const ok = await signUp(s, s.a, {
      email: uniqueEmail("pre-ok"),
      username: "TestUser",
      password,
    });
    expect(ok.response.status).toBe(200);
    expect((ok.body.user as Record<string, unknown>).username).toBe("testuser");
    const invalid = await signUp(s, s.a, {
      email: uniqueEmail("pre-invalid"),
      username: "Test User",
      password,
    });
    expect(invalid.response.status).toBe(400);
    expect((invalid.body as { code?: string }).code).toBe("INVALID_USERNAME");
    const available = await postJson(s.a, origin, "/is-username-available", {
      username: "Test User",
    });
    expect(available.status).toBe(422);
    expect(((await available.json()) as { code?: string }).code).toBe(
      "INVALID_USERNAME",
    );
  });

  await runPair(accountsUsernamePostProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const password = syntheticPassword();
    const ok = await signUp(s, s.a, {
      email: uniqueEmail("post-ok"),
      username: "Test User",
      password,
    });
    expect(ok.response.status).toBe(200);
    const user = ok.body.user as Record<string, unknown>;
    expect(user.username).toBe("testuser");
    expect(user.displayUsername).toBe("Test User");
    const short = await signUp(s, s.a, {
      email: uniqueEmail("post-short"),
      username: "a b",
      password,
    });
    expect(short.response.status).toBe(400);
    expect((short.body as { code?: string }).code).toBe("USERNAME_TOO_SHORT");
    expect(
      await (
        await postJson(s.a, origin, "/is-username-available", {
          username: "Test User",
        })
      ).json(),
    ).toEqual({ available: false });
    expect(
      await (
        await postJson(s.a, origin, "/is-username-available", {
          username: "New User",
        })
      ).json(),
    ).toEqual({ available: true });
    const signIn = await postJson(s.a, origin, "/sign-in/username", {
      username: "Test User",
      password,
    });
    expect(signIn.status).toBe(200);
    expect(
      ((await signIn.json()) as { user: Record<string, unknown> }).user
        .username,
    ).toBe("testuser");
  });

  await runPair(accountsUsernameImmutableProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const password = syntheticPassword();
    const signup = await signUp(s, s.a, {
      email: uniqueEmail("immutable"),
      username: "immutable_user",
      password,
    });
    expect(signup.response.status).toBe(200);
    const cookie = cookieHeaderFromValues(setCookieValues(signup.response));
    const blocked = await postJson(
      s.a,
      origin,
      "/update-user",
      { username: "new_username_attempt" },
      cookie,
    );
    expect(blocked.status).toBe(400);
    expect(((await blocked.json()) as { code?: string }).code).toBe(
      "USERNAME_IS_IMMUTABLE",
    );
    const same = await postJson(
      s.a,
      origin,
      "/update-user",
      { username: "immutable_user" },
      cookie,
    );
    expect(same.status).toBe(200);
    const display = await postJson(
      s.a,
      origin,
      "/update-user",
      { displayUsername: "Updated Display" },
      cookie,
    );
    expect(display.status).toBe(200);
    const unset = await signUp(s, s.a, {
      email: uniqueEmail("immutable-unset"),
      password,
    });
    expect(unset.response.status).toBe(200);
    const unsetCookie = cookieHeaderFromValues(
      setCookieValues(unset.response),
    );
    const setOnce = await postJson(
      s.a,
      origin,
      "/update-user",
      { username: "new_username_previously_unset" },
      unsetCookie,
    );
    expect(setOnce.status).toBe(200);
    const setTwice = await postJson(
      s.a,
      origin,
      "/update-user",
      { username: "another_name" },
      applySetCookies(unsetCookie, setOnce),
    );
    expect(setTwice.status).toBe(400);
    expect(((await setTwice.json()) as { code?: string }).code).toBe(
      "USERNAME_IS_IMMUTABLE",
    );
  });

  await runPair(accountsUsernameNoDisplayProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const password = syntheticPassword();
    const signup = await signUp(s, s.a, {
      email: uniqueEmail("no-display"),
      username: "No_Display_User",
      displayUsername: "Invalid Display!",
      password,
    });
    expect(signup.response.status).toBe(200);
    const user = signup.body.user as Record<string, unknown>;
    expect(user.username).toBe("no_display_user");
    expect("displayUsername" in user).toBe(false);
    const cookie = cookieHeaderFromValues(setCookieValues(signup.response));
    const session = (await (
      await getJson(s.a, origin, "/get-session?disableCookieCache=true", cookie)
    ).json()) as { user: Record<string, unknown> };
    expect(session.user.username).toBe("no_display_user");
    expect("displayUsername" in session.user).toBe(false);
    const update = await postJson(
      s.a,
      origin,
      "/update-user",
      { username: "Updated_No_Display" },
      cookie,
    );
    expect(update.status).toBe(200);
    const columns = await s.db.query(
      "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'user'",
    );
    const names = (columns.rows as Array<{ column_name: string }>).map(
      (row) => row.column_name,
    );
    expect(names).toContain("username");
    expect(names).not.toContain("displayUsername");
    const bloodSide =
      s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
    if (bloodSide !== null) {
      const summary = (await bloodSide.direct("registry.inventory", {})) as {
        features: string[];
        public_types: string[];
      };
      expect(summary.features).toContain("username");
      expect(summary.public_types).toContain("SignInUsernameOutput");
    }
  });
}, { timeout: 600_000 });

it("accounts mapped schema, migrations and schema CLI parity", async () => {
  await runPair(accountsMappedProfile, async (s) => {
    await clearTables(s, "auth_alt");
    const origin = s.profile.origin;
    await s.db.query(
      'ALTER TABLE "auth_alt"."app_user" ADD COLUMN IF NOT EXISTS "app_unknown" text DEFAULT \'keep\'',
    );
    const password = syntheticPassword();
    const signup = await signUp(s, s.a, {
      email: uniqueEmail("mapped"),
      username: "Ada",
      password,
    });
    expect(signup.response.status).toBe(200);
    const mappedUser = signup.body.user as Record<string, unknown>;
    expect(mappedUser.username).toBe("ada");
    expect(mappedUser.displayUsername).toBe("Ada");
    expect(mappedUser.isAnonymous).toBe(false);
    expect(String(mappedUser.id)).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    );
    const mappedRows = await rowsFor(
      s,
      "app_user",
      `"user_name" = 'ada'`,
      "auth_alt",
    );
    expect(mappedRows).toHaveLength(1);
    expect(mappedRows[0]!.display_name).toBe("Ada");
    expect(mappedRows[0]!.is_anon).toBe(false);
    expect(mappedRows[0]!.app_unknown).toBe("keep");

    const guest = await anonymousSignIn(s, s.a);
    expect(guest.status).toBe(200);
    const guestBody = (await guest.json()) as {
      user: Record<string, unknown>;
    };
    expect(guestBody.user.isAnonymous).toBe(true);
    expect(guestBody.user.username).toBeNull();
    const guestRows = await rowsFor(
      s,
      "app_user",
      `"is_anon" = true`,
      "auth_alt",
    );
    expect(guestRows).toHaveLength(1);
    expect(guestRows[0]!.app_unknown).toBe("keep");
    const guestId = String(guestBody.user.id);
    const guestCookie = cookieHeaderFromValues(setCookieValues(guest));
    const upgradePassword = syntheticPassword();
    const upgraded = await signUp(
      s,
      s.a,
      {
        email: uniqueEmail("mapped-upgrade"),
        username: "Grace",
        password: upgradePassword,
      },
      guestCookie,
    );
    expect(upgraded.response.status).toBe(200);
    const upgradedUser = upgraded.body.user as Record<string, unknown>;
    expect(upgradedUser.username).toBe("grace");
    expect(upgradedUser.displayUsername).toBe("Grace");
    expect(upgradedUser.isAnonymous).toBe(false);
    expect(await rowsFor(s, "app_user", `"id" = '${guestId}'`, "auth_alt")).toHaveLength(0);
    expect(await rowsFor(s, "app_user", `"is_anon" = true`, "auth_alt")).toHaveLength(0);
    const upgradedRows = await rowsFor(
      s,
      "app_user",
      `"user_name" = 'grace'`,
      "auth_alt",
    );
    expect(upgradedRows).toHaveLength(1);
    expect(upgradedRows[0]!.display_name).toBe("Grace");
    expect(upgradedRows[0]!.is_anon).toBe(false);
    expect(upgradedRows[0]!.app_unknown).toBe("keep");
    const mappedSignIn = await postJson(s.a, origin, "/sign-in/username", {
      username: "GRACE",
      password: upgradePassword,
    });
    expect(mappedSignIn.status).toBe(200);
    const mappedSignInBody = (await mappedSignIn.json()) as {
      user: Record<string, unknown>;
    };
    expect(mappedSignInBody.user.username).toBe("grace");
    expect(mappedSignInBody.user.displayUsername).toBe("Grace");
    expect(String(mappedSignInBody.user.id)).toBe(String(upgradedUser.id));
    const uniqueIndex = await s.db.query(
      "SELECT indexdef FROM pg_indexes WHERE schemaname = 'auth_alt' AND tablename = 'app_user'",
    );
    expect(
      indexUniqueIndexRows(uniqueIndex.rows).some((def) =>
        /UNIQUE.*user_name/i.test(def),
      ),
    ).toBe(true);

    const schemaTool = await ensureSchemaTool();
    const configPath = join(
      "/tmp/opencode",
      `accounts-schema-${randomBytes(6).toString("hex")}.toml`,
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
      expect(preview.stdout.trim()).toBe("");
      const apply = spawnSync(schemaTool, ["apply", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(apply.status, apply.stderr).toBe(0);
      const recheck = spawnSync(schemaTool, ["check", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(recheck.status, recheck.stderr).toBe(0);
    } finally {
      await rm(configPath, { force: true });
    }
  });

  await runPair(accountsSerialProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const password = syntheticPassword();
    const signup = await signUp(s, s.a, {
      email: uniqueEmail("serial"),
      username: "Serial_User",
      password,
    });
    expect(signup.response.status).toBe(200);
    const user = signup.body.user as Record<string, unknown>;
    expect(user.username).toBe("serial_user");
    expect(String(user.id)).toMatch(/^\d+$/);
    const signIn = await postJson(s.a, origin, "/sign-in/username", {
      username: "serial_user",
      password,
    });
    expect(signIn.status).toBe(200);
    const guest = await anonymousSignIn(s, s.a);
    expect(guest.status).toBe(200);
    const guestBody = (await guest.json()) as {
      user: Record<string, unknown>;
    };
    expect(String(guestBody.user.id)).toMatch(/^\d+$/);
    const schemaTool = await ensureSchemaTool();
    const configPath = join(
      "/tmp/opencode",
      `accounts-serial-schema-${randomBytes(6).toString("hex")}.toml`,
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
      expect(preview.stdout.trim()).toBe("");
      const apply = spawnSync(schemaTool, ["apply", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(apply.status, apply.stderr).toBe(0);
      const recheck = spawnSync(schemaTool, ["check", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(recheck.status, recheck.stderr).toBe(0);
    } finally {
      await rm(configPath, { force: true });
    }
  });
}, { timeout: 600_000 });

it("accounts pending two-factor sign-in and username upgrade", async () => {
  await runPair(accountsTwoFactorProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const email = uniqueEmail("two-factor");
    const password = syntheticPassword();
    const signup = await signUp(s, s.a, {
      email,
      username: "two_factor_user",
      password,
      name: "Two Factor User",
    });
    expect(signup.response.status).toBe(200);
    const userCookie = cookieHeaderFromValues(
      setCookieValues(signup.response),
    );
    const enable = await postJson(
      s.a,
      origin,
      "/two-factor/enable",
      { password, method: "totp" },
      userCookie,
    );
    expect(enable.status).toBe(200);
    const enrollment = (await enable.json()) as { totpURI?: string };
    expect(typeof enrollment.totpURI).toBe("string");
    const totpURI = enrollment.totpURI!;

    // Obtain a trusted device cookie by completing a 2FA challenge.
    const challenge = await signInEmail(s, s.a, email, password);
    expect(challenge.status).toBe(200);
    expect(
      ((await challenge.json()) as { twoFactorRedirect?: boolean })
        .twoFactorRedirect,
    ).toBe(true);
    const challengeCookie = cookieHeaderFromValues(
      setCookieValues(challenge),
    );
    const code = totpFromUri(totpURI);
    const verify = await postJson(
      s.a,
      origin,
      "/two-factor/verify-totp",
      { code, trustDevice: true },
      challengeCookie,
    );
    expect(verify.status).toBe(200);
    let trustCookie = verify.headers
      .getSetCookie()
      .find((cookie) => cookie.startsWith("better-auth.trust_device="))!
      .split(";")[0]!;

    // Guest signs in with email while 2FA challenge is pending: no link.
    {
      const guest = await anonymousSignIn(s, s.a);
      expect(guest.status).toBe(200);
      const guestBody = (await guest.json()) as {
        user: Record<string, unknown>;
      };
      const guestId = String(guestBody.user.id);
      const guestCookie = cookieHeaderFromValues(setCookieValues(guest));
      const pending = await postJson(
        s.a,
        origin,
        "/sign-in/email",
        { email, password },
        guestCookie,
      );
      expect(pending.status).toBe(200);
      expect(
        ((await pending.json()) as { twoFactorRedirect?: boolean })
          .twoFactorRedirect,
      ).toBe(true);
      expect(await rowsFor(s, "user", `"id" = '${guestId}'`)).toHaveLength(1);
      if (sideEmitsEffects(s, s.a)) {
        const trace = await record(s);
        expect(linkHookCount(trace, sideLabel(s, s.a))).toBe(0);
      }
    }

    // Guest signs in with email on a trusted device: completed login links.
    {
      const guest = await anonymousSignIn(s, s.a);
      expect(guest.status).toBe(200);
      const guestBody = (await guest.json()) as {
        user: Record<string, unknown>;
      };
      const guestId = String(guestBody.user.id);
      const guestCookie = cookieHeaderFromValues(setCookieValues(guest));
      const emailPeer = sideLabel(s, s.a);
      const emailBaseline = sideEmitsEffects(s, s.a)
        ? linkHookCount(await record(s), emailPeer)
        : 0;
      const completed = await postJson(
        s.a,
        origin,
        "/sign-in/email",
        { email, password },
        `${guestCookie}; ${trustCookie}`,
      );
      expect(completed.status).toBe(200);
      const completedBody = (await completed.json()) as {
        twoFactorRedirect?: boolean;
        user?: Record<string, unknown>;
      };
      expect(completedBody.twoFactorRedirect).toBeUndefined();
      expect(completedBody.user?.email).toBe(email);
      const rotatedTrust = completed.headers
        .getSetCookie()
        .find((cookie) => cookie.startsWith("better-auth.trust_device="));
      if (rotatedTrust) trustCookie = rotatedTrust.split(";")[0]!;
      let linkCount = 0;
      if (sideEmitsEffects(s, s.a)) {
        const trace = await waitForTrace(
          s,
          (candidate) =>
            linkHookCount(candidate, emailPeer) >= emailBaseline + 1,
        );
        linkCount = linkHookCount(trace, emailPeer) - emailBaseline;
      } else {
        linkCount =
          (await rowsFor(s, "user", `"id" = '${guestId}'`)).length === 0
            ? 1
            : 0;
      }
      expect(linkCount).toBe(1);
      expect(await rowsFor(s, "user", `"id" = '${guestId}'`)).toHaveLength(0);
    }

    // Guest signs in with username while 2FA challenge is pending: no link.
    {
      const guest = await anonymousSignIn(s, s.a);
      expect(guest.status).toBe(200);
      const guestBody = (await guest.json()) as {
        user: Record<string, unknown>;
      };
      const guestId = String(guestBody.user.id);
      const guestCookie = cookieHeaderFromValues(setCookieValues(guest));
      const pending = await postJson(
        s.a,
        origin,
        "/sign-in/username",
        { username: "two_factor_user", password },
        guestCookie,
      );
      expect(pending.status).toBe(200);
      expect(
        ((await pending.json()) as { twoFactorRedirect?: boolean })
          .twoFactorRedirect,
      ).toBe(true);
      expect(await rowsFor(s, "user", `"id" = '${guestId}'`)).toHaveLength(1);
    }

    // Guest signs in with username on a trusted device: completed login links.
    {
      const guest = await anonymousSignIn(s, s.a);
      expect(guest.status).toBe(200);
      const guestBody = (await guest.json()) as {
        user: Record<string, unknown>;
      };
      const guestId = String(guestBody.user.id);
      const guestCookie = cookieHeaderFromValues(setCookieValues(guest));
      const usernamePeer = sideLabel(s, s.a);
      const usernameBaseline = sideEmitsEffects(s, s.a)
        ? linkHookCount(await record(s), usernamePeer)
        : 0;
      const completed = await postJson(
        s.a,
        origin,
        "/sign-in/username",
        { username: "two_factor_user", password },
        `${guestCookie}; ${trustCookie}`,
      );
      expect(completed.status).toBe(200);
      const completedBody = (await completed.json()) as {
        twoFactorRedirect?: boolean;
        user?: Record<string, unknown>;
      };
      expect(completedBody.twoFactorRedirect).toBeUndefined();
      expect(completedBody.user?.username).toBe("two_factor_user");
      let linkCount = 0;
      if (sideEmitsEffects(s, s.a)) {
        const trace = await waitForTrace(
          s,
          (candidate) =>
            linkHookCount(candidate, usernamePeer) >= usernameBaseline + 1,
        );
        linkCount = linkHookCount(trace, usernamePeer) - usernameBaseline;
      } else {
        linkCount =
          (await rowsFor(s, "user", `"id" = '${guestId}'`)).length === 0
            ? 1
            : 0;
      }
      expect(linkCount).toBe(1);
      expect(await rowsFor(s, "user", `"id" = '${guestId}'`)).toHaveLength(0);
    }
  });
}, { timeout: 600_000 });

it("accounts admin interactions and schema additive migration", async () => {
  await runPair(accountsAdminProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const admin = await signUp(s, s.a, {
      email: uniqueEmail("admin"),
      username: "admin_user",
      password: syntheticPassword(),
    });
    expect(admin.response.status).toBe(200);
    const adminId = String((admin.body.user as Record<string, unknown>).id);
    await s.db.query(
      'UPDATE "public"."user" SET "role" = $1 WHERE "id" = $2',
      ["admin", adminId],
    );
    const adminCookie = cookieHeaderFromValues(
      setCookieValues(admin.response),
    );
    const guest = await anonymousSignIn(s, s.a);
    expect(guest.status).toBe(200);
    const guestBody = (await guest.json()) as {
      user: Record<string, unknown>;
    };
    const guestId = String(guestBody.user.id);
    const guestCookie = cookieHeaderFromValues(setCookieValues(guest));
    const list = await getJson(s.a, origin, "/admin/list-users?limit=10", adminCookie);
    expect(list.status).toBe(200);
    const listBody = (await list.json()) as {
      users: Array<Record<string, unknown>>;
    };
    const listedGuest = listBody.users.find((user) => user.id === guestId);
    expect(listedGuest?.isAnonymous).toBe(true);
    expect(listedGuest?.role).toBe("user");
    expect(listedGuest?.username).toBeNull();
    const listedAdmin = listBody.users.find((user) => user.id === adminId);
    expect(listedAdmin?.username).toBe("admin_user");
    expect(listedAdmin?.isAnonymous).toBe(false);

    // Admin create-user preserves username plugin validation errors instead
    // of collapsing them to 500 FAILED_TO_CREATE_USER.
    const adminCreateCases: Array<{
      data: Record<string, unknown>;
      code: string;
      message: string;
    }> = [
      {
        data: { username: "bad name!" },
        code: "INVALID_USERNAME",
        message: "Username is invalid",
      },
      {
        data: { username: "ab" },
        code: "USERNAME_TOO_SHORT",
        message: "Username is too short",
      },
      {
        data: { username: "a".repeat(31) },
        code: "USERNAME_TOO_LONG",
        message: "Username is too long",
      },
      {
        data: { username: "admin_user" },
        code: "USERNAME_IS_ALREADY_TAKEN",
        message: "Username is already taken. Please try another.",
      },
      {
        data: {
          username: "valid_created_display",
          displayUsername: "Bad Display!",
        },
        code: "INVALID_DISPLAY_USERNAME",
        message: "Display username is invalid",
      },
    ];
    for (const entry of adminCreateCases) {
      const email = uniqueEmail("admin-create-invalid");
      const response = await postJson(
        s.a,
        origin,
        "/admin/create-user",
        {
          name: "Admin Create Invalid",
          email,
          password: syntheticPassword(),
          data: entry.data,
        },
        adminCookie,
      );
      expect(response.status, entry.code).toBe(400);
      const body = (await response.json()) as { code?: string; message?: string };
      expect(body.code, entry.code).toBe(entry.code);
      expect(body.message, entry.code).toBe(entry.message);
      expect(
        await rowsFor(s, "user", `"email" = '${email}'`),
        entry.code,
      ).toHaveLength(0);
    }

    const adminCreatedEmail = uniqueEmail("admin-created");
    const adminCreated = await postJson(
      s.a,
      origin,
      "/admin/create-user",
      {
        name: "Admin Created",
        email: adminCreatedEmail,
        password: syntheticPassword(),
        data: { username: "Admin_Created" },
      },
      adminCookie,
    );
    expect(adminCreated.status).toBe(200);
    const adminCreatedBody = (await adminCreated.json()) as {
      user: Record<string, unknown>;
    };
    expect(adminCreatedBody.user.username).toBe("admin_created");
    expect(adminCreatedBody.user.displayUsername).toBe("Admin_Created");
    expect(adminCreatedBody.user.isAnonymous).toBe(false);
    const adminCreatedId = String(adminCreatedBody.user.id);

    const adminCreatedDisplayEmail = uniqueEmail("admin-created-display");
    const adminCreatedDisplay = await postJson(
      s.a,
      origin,
      "/admin/create-user",
      {
        name: "Admin Created Display",
        email: adminCreatedDisplayEmail,
        password: syntheticPassword(),
        data: {
          username: "Admin_Created2",
          displayUsername: "Custom Display",
        },
      },
      adminCookie,
    );
    expect(adminCreatedDisplay.status).toBe(200);
    const adminCreatedDisplayBody = (await adminCreatedDisplay.json()) as {
      user: Record<string, unknown>;
    };
    expect(adminCreatedDisplayBody.user.username).toBe("admin_created2");
    expect(adminCreatedDisplayBody.user.displayUsername).toBe("Custom Display");

    const adminUpdated = await postJson(
      s.a,
      origin,
      "/admin/update-user",
      {
        userId: adminCreatedId,
        data: {
          username: "Admin_Updated",
          displayUsername: "Updated Admin",
        },
      },
      adminCookie,
    );
    const adminUpdatedText = await adminUpdated.clone().text();
    expect(adminUpdated.status, adminUpdatedText).toBe(200);
    const adminUpdatedBody = JSON.parse(adminUpdatedText) as Record<
      string,
      unknown
    >;
    expect(adminUpdatedBody.username).toBe("admin_updated");
    expect(adminUpdatedBody.displayUsername).toBe("Updated Admin");

    const adminUpdateCases: Array<{
      data: Record<string, unknown>;
      code: string;
      message: string;
    }> = [
      {
        data: { username: "bad name!" },
        code: "INVALID_USERNAME",
        message: "Username is invalid",
      },
      {
        data: { username: "ab" },
        code: "USERNAME_TOO_SHORT",
        message: "Username is too short",
      },
      {
        data: { username: "a".repeat(31) },
        code: "USERNAME_TOO_LONG",
        message: "Username is too long",
      },
      {
        data: { username: "admin_user" },
        code: "USERNAME_IS_ALREADY_TAKEN",
        message: "Username is already taken. Please try another.",
      },
      {
        data: {
          username: "Admin_Updated",
          displayUsername: "Bad Display!",
        },
        code: "INVALID_DISPLAY_USERNAME",
        message: "Display username is invalid",
      },
      {
        data: {
          username: "bad name!",
          displayUsername: "Bad Display!",
        },
        code: "INVALID_USERNAME",
        message: "Username is invalid",
      },
    ];
    for (const entry of adminUpdateCases) {
      const response = await postJson(
        s.a,
        origin,
        "/admin/update-user",
        { userId: adminCreatedId, data: entry.data },
        adminCookie,
      );
      expect(response.status, entry.code).toBe(400);
      const body = (await response.json()) as { code?: string; message?: string };
      expect(body.code, entry.code).toBe(entry.code);
      expect(body.message, entry.code).toBe(entry.message);
      const rows = await rowsFor(
        s,
        "user",
        `"id" = '${adminCreatedId}'`,
      );
      expect(rows).toHaveLength(1);
      expect(rows[0]!.username).toBe("admin_updated");
      expect(rows[0]!.displayUsername).toBe("Updated Admin");
    }
    // Upstream validates displayUsername only when username is truthy, so a
    // display-only invalid value is persisted unvalidated on admin updates.
    const displayOnlyAdmin = await postJson(
      s.a,
      origin,
      "/admin/update-user",
      {
        userId: adminCreatedId,
        data: { displayUsername: "Bad Display!" },
      },
      adminCookie,
    );
    expect(displayOnlyAdmin.status, await displayOnlyAdmin.clone().text()).toBe(200);
    expect(
      ((await displayOnlyAdmin.json()) as { displayUsername?: string })
        .displayUsername,
    ).toBe("Bad Display!");

    const adminBloodSide =
      s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
    if (adminBloodSide !== null) {
      const numericUpdate = await postJson(
        adminBloodSide,
        origin,
        "/admin/update-user",
        { userId: adminCreatedId, data: { username: 123 } },
        adminCookie,
      );
      expect(numericUpdate.status).toBe(400);
      expect(((await numericUpdate.json()) as { code?: string }).code).toBe(
        "INVALID_USERNAME",
      );
      const rows = await rowsFor(s, "user", `"id" = '${adminCreatedId}'`);
      expect(rows[0]!.username).toBe("admin_updated");
    }

    const ban = await postJson(
      s.a,
      origin,
      "/admin/ban-user",
      { userId: guestId },
      adminCookie,
    );
    expect(ban.status).toBe(200);
    const bannedSession = await getJson(
      s.a,
      origin,
      "/get-session?disableCookieCache=true",
      guestCookie,
    );
    expect(await bannedSession.json()).toBeNull();
    const bannedDelete = await postJson(
      s.a,
      origin,
      "/delete-anonymous-user",
      {},
      guestCookie,
    );
    expect(bannedDelete.status).toBe(401);
  });

  // Profile/TOML validation, startup rejection and additive migration.
  expect(() =>
    referenceProfile({
      ...accountsProfile,
      anonymous: { ...accountsProfile.anonymous!, unknown: true },
    } as never),
  ).toThrow(/anonymous/i);
  expect(() =>
    referenceProfile({
      ...accountsProfile,
      username: { ...accountsProfile.username!, unknown: true },
    } as never),
  ).toThrow(/username/i);
  expect(() =>
    renderBloodHostConfig({
      ...accountsProfile,
      anonymous: {
        ...accountsProfile.anonymous!,
        onLinkAccount: async () => "callback",
      },
    } as never),
  ).toThrow(/callback|Unsupported|function/i);
  expect(() =>
    renderBloodHostConfig({
      ...accountsProfile,
      username: {
        ...accountsProfile.username!,
        usernameValidator: async () => true,
      },
    } as never),
  ).toThrow(/callback|Unsupported|function/i);
  expect(() =>
    renderBloodHostConfig({
      ...accountsProfile,
      anonymous: {
        ...accountsProfile.anonymous!,
        schema: { user: { fields: { unknown: "x" } } },
      },
    } as never),
  ).toThrow(/anonymous/i);
  expect(() =>
    renderBloodHostConfig({
      ...accountsProfile,
      username: {
        ...accountsProfile.username!,
        schema: { user: { fields: { unknown: "x" } } },
      },
    } as never),
  ).toThrow(/username/i);

  const rendered = renderBloodHostConfig(accountsProfile);
  expect(rendered).toContain("[auth.anonymous]");
  expect(rendered).toContain("[auth.username]");
  expect(rendered).toContain('on_link_account_effects = ["anonymous.link"]');
  expect(rendered).not.toContain(accountsProfile.keys.secret);
  const standaloneRendered = renderBloodHostConfig(accountsProfile, {
    includeProbeFixtures: false,
  });
  expect(standaloneRendered).toContain("on_link_account_effects = []");
  const optionsRendered = renderBloodHostConfig(accountsUsernameOptionsProfile);
  expect(optionsRendered).toContain("min_username_length = 4");
  expect(optionsRendered).toContain("max_username_length = 12");
  expect(optionsRendered).toContain('username_validator_kind = "prefix"');
  expect(optionsRendered).toContain('username_validator_value = "user_"');
  expect(optionsRendered).toContain('display_username_validator_kind = "chars"');
  expect(optionsRendered).toContain(
    "username_validation_order = \"post-normalization\"",
  );
  expect(optionsRendered).toContain(
    "[[auth.username.username_normalization_replacements]]",
  );
  expect(optionsRendered).toContain(
    'display_username_normalization_kind = "rule"',
  );
  expect(optionsRendered).toContain(
    "display_username_normalization_lowercase = true",
  );
  expect(optionsRendered).not.toContain(
    "[[auth.username.display_username_normalization_replacements]]",
  );
  expect(optionsRendered).toContain('from = "0"');
  expect(optionsRendered).toContain('to = "o"');

  const hosts = await ensureBloodHosts();
  const startupSecret = "synthetic-accounts-startup-secret-0123456789";
  const startupDbPassword = "synthetic-accounts-db-password";
  const startupDbUrl = `postgresql://postgres:${startupDbPassword}@127.0.0.1:1/unused`;
  const startupToml = (extra: string[]): string =>
    [
      "[server]",
      'host = "127.0.0.1"',
      "port = 0",
      'ready_host = "127.0.0.1"',
      "ready_port = 0",
      "",
      "[auth]",
      'origin_env = "BETTER_AUTH_URL"',
      'secret_env = "BETTER_AUTH_SECRET"',
      'secrets_env = "BETTER_AUTH_SECRETS"',
      'database_url_env = "DATABASE_URL"',
      'base_path = "/api/auth"',
      'schema = "public"',
      'authority = "postgres"',
      'id_generation = "text"',
      "session_expires_in = 604800",
      "max_body_bytes = 1048576",
      "max_header_bytes = 8192",
      "plugins = []",
      "",
      "[auth.features]",
      "email_and_password = true",
      "email_verification = false",
      "session_cache = false",
      ...extra,
      "",
    ].join("\n");
  const runStartup = async (
    text: string,
  ): Promise<{ exitCode: number | null; stderr: string }> => {
    const directory = await mkdtemp("/tmp/opencode/accounts-startup-");
    try {
      const configPath = join(directory, "config.toml");
      await writeFile(configPath, text, "utf8");
      return await new Promise((resolve) => {
        const child = spawn(hosts.server, ["serve", configPath], {
          cwd: join(process.cwd(), ".."),
          env: {
            ...process.env,
            BETTER_AUTH_URL: "http://127.0.0.1:4317",
            BETTER_AUTH_SECRET: startupSecret,
            DATABASE_URL: startupDbUrl,
            BETTER_AUTH_SECRETS: "",
          },
          stdio: ["ignore", "pipe", "pipe"],
        });
        let stderr = "";
        let settled = false;
        const finish = (exitCode: number | null) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve({ exitCode, stderr });
        };
        const timer = setTimeout(() => {
          child.kill("SIGKILL");
          finish(null);
        }, 15_000);
        child.stderr?.on("data", (chunk: Buffer) => {
          stderr += chunk.toString("utf8");
        });
        child.once("exit", (code) => finish(code));
        child.once("error", () => finish(null));
      });
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  };
  const invalidCases: Array<{ label: string; text: string; code: string }> = [
    {
      label: "anonymous disabled with table",
      text: startupToml([
        "anonymous = false",
        "",
        "[auth.anonymous]",
        "enabled = true",
      ]),
      code: "invalid_config",
    },
    {
      label: "username disabled with table",
      text: startupToml([
        "username = false",
        "",
        "[auth.username]",
        "enabled = true",
      ]),
      code: "invalid_config",
    },
    {
      label: "unknown anonymous key",
      text: startupToml([
        "anonymous = true",
        "",
        "[auth.anonymous]",
        'generateName = "callback"',
      ]),
      code: "unknown_config_key",
    },
    {
      label: "unknown username key",
      text: startupToml([
        "username = true",
        "",
        "[auth.username]",
        "usernameValidator = \"callback\"",
      ]),
      code: "unknown_config_key",
    },
    {
      label: "unknown anonymous generator kind",
      text: startupToml([
        "anonymous = true",
        "",
        "[auth.anonymous]",
        'generate_name_kind = "callback"',
      ]),
      code: "invalid_config",
    },
    {
      label: "unknown username normalization kind",
      text: startupToml([
        "username = true",
        "",
        "[auth.username]",
        'username_normalization_kind = "callback"',
      ]),
      code: "invalid_config",
    },
    {
      label: "empty username replacement source",
      text: startupToml([
        "username = true",
        "",
        "[auth.username]",
        "",
        "[[auth.username.username_normalization_replacements]]",
        'from = ""',
        'to = "x"',
      ]),
      code: "invalid_config",
    },
    {
      label: "username validation order wrong value",
      text: startupToml([
        "username = true",
        "",
        "[auth.username]",
        'username_validation_order = "during"',
      ]),
      code: "invalid_config",
    },
  ];
  for (const { label, text, code } of invalidCases) {
    const result = await runStartup(text);
    expect(result.exitCode, label).not.toBe(0);
    expect(result.stderr, label).toContain(`bloody_auth_server: ${code}`);
    expect(result.stderr, label).not.toContain(startupSecret);
    expect(result.stderr, label).not.toContain(startupDbUrl);
    expect(result.stderr, label).not.toContain(startupDbPassword);
  }
  const probeOnlyStandalone = standaloneRendered.replace(
    "on_link_account_effects = []",
    'on_link_account_effects = ["anonymous.link"]',
  );
  expect(probeOnlyStandalone).not.toBe(standaloneRendered);
  const standaloneRejected = await runStartup(probeOnlyStandalone);
  expect(standaloneRejected.exitCode).not.toBe(0);
  expect(standaloneRejected.stderr).toContain(
    "bloody_auth_server: probe_only_config",
  );
  expect(standaloneRejected.stderr).not.toContain(startupSecret);
  expect(standaloneRejected.stderr).not.toContain(startupDbUrl);
  expect(standaloneRejected.stderr).not.toContain(startupDbPassword);

  const schemaTool = await ensureSchemaTool();
  const disabledRendered = renderBloodHostConfig(accountsDisabledProfile);
  expect(disabledRendered).not.toContain("[auth.anonymous]");
  expect(disabledRendered).not.toContain("[auth.username]");
  await withDatabase(async (url) => {
    await migrateReference(accountsDisabledProfile, url);
    const configPath = join(
      "/tmp/opencode",
      `accounts-additive-${randomBytes(6).toString("hex")}.toml`,
    );
    await writeFile(configPath, renderBloodHostConfig(accountsProfile), "utf8");
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      BETTER_AUTH_URL: accountsProfile.origin,
      BETTER_AUTH_SECRET: accountsProfile.keys.secret,
      DATABASE_URL: url,
    };
    delete env.BETTER_AUTH_SECRETS;
    try {
      const preview = spawnSync(schemaTool, ["preview", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(preview.status, preview.stderr).toBe(0);
      expect(preview.stdout.trim().length).toBeGreaterThan(0);
      const apply = spawnSync(schemaTool, ["apply", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(apply.status, apply.stderr).toBe(0);
      const check = spawnSync(schemaTool, ["check", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(check.status, check.stderr).toBe(0);
    } finally {
      await rm(configPath, { force: true });
    }
  });
  await withDatabase(async (url) => {
    const configPath = join(
      "/tmp/opencode",
      `accounts-empty-${randomBytes(6).toString("hex")}.toml`,
    );
    await writeFile(configPath, renderBloodHostConfig(accountsProfile), "utf8");
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      BETTER_AUTH_URL: accountsProfile.origin,
      BETTER_AUTH_SECRET: accountsProfile.keys.secret,
      DATABASE_URL: url,
    };
    delete env.BETTER_AUTH_SECRETS;
    try {
      const apply = spawnSync(schemaTool, ["apply", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(apply.status, apply.stderr).toBe(0);
      const check = spawnSync(schemaTool, ["check", configPath], {
        cwd: join(process.cwd(), ".."),
        env,
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(check.status, check.stderr).toBe(0);
    } finally {
      await rm(configPath, { force: true });
    }
  });
}, { timeout: 600_000 });

it("accounts interrupted OAuth upgrade and cookie-less callback link", async () => {
  await runPair(accountsOAuthProfile, async (s) => {
    await clearTables(s);
    const origin = s.profile.origin;
    const peer = githubPeer;
    if (!peer) throw new Error("github peer unavailable");
    peer.reset();

    const startOAuth = async (
      guestCookie: string,
    ): Promise<{ state: string; stateCookie: string; url: string }> => {
      const response = await postJson(
        s.a,
        origin,
        "/sign-in/social",
        { provider: "github", callbackURL: "/done" },
        guestCookie,
      );
      expect(response.status).toBe(200);
      const body = (await response.json()) as { url: string };
      const state = new URL(body.url).searchParams.get("state") ?? "";
      expect(state.length).toBe(32);
      const stateCookie = response.headers
        .getSetCookie()
        .find((cookie) => cookie.startsWith("better-auth.state="))!
        .split(";")[0]!;
      return { state, stateCookie, url: body.url };
    };

    const callback = async (
      code: string,
      state: string,
      cookie: string,
    ): Promise<Response> => {
      return await s.a.request(
        `/callback/github?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`,
        {
          method: "GET",
          credentials: "omit",
          headers: { cookie },
        },
      );
    };

    // OAuth creation preserves username hook validation errors in the
    // callback redirect instead of collapsing to unable_to_create_user.
    {
      peer.reset();
      peer.setBehavior({
        profile: githubPeerProfile({ login: "bad name!" }),
      });
      const guest = await anonymousSignIn(s, s.a);
      expect(guest.status).toBe(200);
      const guestBody = (await guest.json()) as {
        user: Record<string, unknown>;
      };
      const guestId = String(guestBody.user.id);
      const guestCookie = cookieHeaderFromValues(setCookieValues(guest));
      const peerLabel = sideLabel(s, s.a);
      const baseline = sideEmitsEffects(s, s.a)
        ? linkHookCount(await record(s), peerLabel)
        : 0;
      const start = await startOAuth(guestCookie);
      const authorization = peer.authorizeFromUrl(start.url);
      const failed = await callback(
        authorization.code,
        start.state,
        `${guestCookie}; ${start.stateCookie}`,
      );
      expect(failed.status).toBe(302);
      const location = new URL(
        String(failed.headers.get("location")),
        origin,
      );
      expect(location.searchParams.get("error")).toBe("INVALID_USERNAME");
      expect(location.searchParams.get("error_description")).toBe(
        "Username is invalid",
      );
      expect(
        await rowsFor(s, "user", `"email" = 'octocat@example.test'`),
      ).toHaveLength(0);
      expect(await rowsFor(s, "user", `"id" = '${guestId}'`)).toHaveLength(1);
      if (sideEmitsEffects(s, s.a)) {
        const trace = await record(s);
        expect(linkHookCount(trace, peerLabel)).toBe(baseline);
      }
    }

    {
      peer.reset();
      const taken = await signUp(s, s.a, {
        email: uniqueEmail("taken-oauth"),
        username: "taken_oauth",
        password: syntheticPassword(),
      });
      expect(taken.response.status).toBe(200);
      peer.setBehavior({
        profile: githubPeerProfile({ login: "Taken_OAuth" }),
      });
      const guest = await anonymousSignIn(s, s.a);
      expect(guest.status).toBe(200);
      const guestBody = (await guest.json()) as {
        user: Record<string, unknown>;
      };
      const guestId = String(guestBody.user.id);
      const guestCookie = cookieHeaderFromValues(setCookieValues(guest));
      const start = await startOAuth(guestCookie);
      const authorization = peer.authorizeFromUrl(start.url);
      const failed = await callback(
        authorization.code,
        start.state,
        `${guestCookie}; ${start.stateCookie}`,
      );
      expect(failed.status).toBe(302);
      const location = new URL(
        String(failed.headers.get("location")),
        origin,
      );
      expect(location.searchParams.get("error")).toBe(
        "USERNAME_IS_ALREADY_TAKEN",
      );
      expect(location.searchParams.get("error_description")).toBe(
        "Username is already taken. Please try another.",
      );
      expect(
        await rowsFor(s, "user", `"email" = 'octocat@example.test'`),
      ).toHaveLength(0);
      expect(await rowsFor(s, "user", `"id" = '${guestId}'`)).toHaveLength(1);
      peer.reset();
    }

    // Interrupted OAuth upgrade: provider token failure leaves guest intact.
    {
      const guest = await anonymousSignIn(s, s.a);
      expect(guest.status).toBe(200);
      const guestBody = (await guest.json()) as {
        user: Record<string, unknown>;
      };
      const guestId = String(guestBody.user.id);
      const guestCookie = cookieHeaderFromValues(setCookieValues(guest));
      const start = await startOAuth(guestCookie);
      const authorization = peer.authorizeFromUrl(start.url);
      peer.setBehavior({ tokenBehavior: "status400" });
      const failed = await callback(
        authorization.code,
        start.state,
        `${guestCookie}; ${start.stateCookie}`,
      );
      expect(failed.status).toBe(302);
      expect(String(failed.headers.get("location"))).toContain("error=");
      expect(await rowsFor(s, "user", `"id" = '${guestId}'`)).toHaveLength(1);
      expect(
        await rowsFor(s, "user", `"email" = 'octocat@example.test'`),
      ).toHaveLength(0);
      const stillSignedIn = await getJson(
        s.a,
        origin,
        "/get-session?disableCookieCache=true",
        guestCookie,
      );
      const stillBody = (await stillSignedIn.json()) as {
        user?: { id?: string };
      };
      expect(stillBody.user?.id).toBe(guestId);
      if (sideEmitsEffects(s, s.a)) {
        const trace = await record(s);
        expect(linkHookCount(trace, sideLabel(s, s.a))).toBe(0);
      }
      peer.reset();

      // Retry succeeds and links the guest exactly once.
      const retryStart = await startOAuth(guestCookie);
      const retryAuth = peer.authorizeFromUrl(retryStart.url);
      const peerLabel = sideLabel(s, s.a);
      const baseline = sideEmitsEffects(s, s.a)
        ? linkHookCount(await record(s), peerLabel)
        : 0;
      const retried = await callback(
        retryAuth.code,
        retryStart.state,
        `${guestCookie}; ${retryStart.stateCookie}`,
      );
      expect(retried.status).toBe(302);
      expect(retried.headers.get("location")).toBe("/done");
      const retriedCookies = retried.headers.getSetCookie();
      expect(
        retriedCookies.some((cookie) =>
          cookie.startsWith("better-auth.session_token="),
        ),
      ).toBe(true);
      let linkCount = 0;
      if (sideEmitsEffects(s, s.a)) {
        const trace = await waitForTrace(
          s,
          (candidate) =>
            linkHookCount(candidate, peerLabel) >= baseline + 1,
        );
        linkCount = linkHookCount(trace, peerLabel) - baseline;
      } else {
        linkCount =
          (await rowsFor(s, "user", `"id" = '${guestId}'`)).length === 0
            ? 1
            : 0;
      }
      expect(linkCount).toBe(1);
      expect(await rowsFor(s, "user", `"id" = '${guestId}'`)).toHaveLength(0);
      const oauthUsers = await rowsFor(
        s,
        "user",
        `"email" = 'octocat@example.test'`,
      );
      expect(oauthUsers).toHaveLength(1);
      expect(oauthUsers[0]!.emailVerified).toBe(true);
      expect(oauthUsers[0]!.isAnonymous).toBe(false);
      expect(oauthUsers[0]!.username).toBe("octocat");
      expect(oauthUsers[0]!.displayUsername).toBe("octocat");
      expect(
        await rowsFor(s, "account", `"providerId" = 'github'`),
      ).toHaveLength(1);
    }

    // Cookie-less callback (Expo): link via server-only OAuth state context.
    {
      const guest = await anonymousSignIn(s, s.a);
      expect(guest.status).toBe(200);
      const guestBody = (await guest.json()) as {
        user: Record<string, unknown>;
      };
      const guestId = String(guestBody.user.id);
      const guestCookie = cookieHeaderFromValues(setCookieValues(guest));
      const start = await startOAuth(guestCookie);
      const authorization = peer.authorizeFromUrl(start.url);
      const peerLabel = sideLabel(s, s.a);
      const baseline = sideEmitsEffects(s, s.a)
        ? linkHookCount(await record(s), peerLabel)
        : 0;
      // Callback carries only the OAuth state cookie, not the session cookie.
      const linked = await callback(
        authorization.code,
        start.state,
        start.stateCookie,
      );
      expect(linked.status).toBe(302);
      expect(linked.headers.get("location")).toBe("/done");
      let linkCount = 0;
      if (sideEmitsEffects(s, s.a)) {
        const trace = await waitForTrace(
          s,
          (candidate) =>
            linkHookCount(candidate, peerLabel) >= baseline + 1,
        );
        linkCount = linkHookCount(trace, peerLabel) - baseline;
        const hook = trace.effects.hooks.find(
          (entry) =>
            entry.peer === peerLabel &&
            entry.name === LINK_EFFECT &&
            (entry.data as { anonymousUser?: { user?: { id?: string } } })
              ?.anonymousUser?.user?.id === guestId,
        );
        expect(hook).toBeDefined();
      } else {
        linkCount =
          (await rowsFor(s, "user", `"id" = '${guestId}'`)).length === 0
            ? 1
            : 0;
      }
      expect(linkCount).toBe(1);
      expect(await rowsFor(s, "user", `"id" = '${guestId}'`)).toHaveLength(0);
    }
  });
}, { timeout: 600_000 });

function indexUniqueIndexRows(rows: unknown[]): string[] {
  return rows
    .map((row) => (row as { indexdef?: string }).indexdef ?? "")
    .filter((entry) => entry.length > 0);
}
