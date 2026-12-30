import { request as httpRequest } from "node:http";
import type { Pool } from "pg";
import { afterAll, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import { runPair, scenario, type Side } from "../harness/pair.js";
import type { Profile } from "../harness/profile.js";
import { signinProfile } from "../profiles/signin.js";

afterAll(async () => {
  await closeDatabaseFixture();
});

const PUBLIC_USER_KEYS = [
  "createdAt",
  "email",
  "emailVerified",
  "id",
  "image",
  "name",
  "updatedAt",
];

type Sent = {
  status: number;
  body: Record<string, unknown> | unknown[] | string | null;
  cookies: string[];
  contentType: string | null;
  location: string | null;
};

async function send(
  side: Side,
  path: string,
  init: RequestInit,
): Promise<Sent> {
  const response = await side.request(path, {
    credentials: "omit",
    ...init,
  });
  const text = await response.text();
  let body: Sent["body"] = null;
  if (text.length > 0) {
    try {
      body = JSON.parse(text) as Sent["body"];
    } catch {
      body = text;
    }
  }
  return {
    status: response.status,
    body,
    cookies: response.headers.getSetCookie(),
    contentType: response.headers.get("content-type"),
    location: response.headers.get("location"),
  };
}

function jsonSignup(
  origin: string,
  side: Side,
  payload: unknown,
  headers: Record<string, string> = {},
): Promise<Sent> {
  return send(side, "/sign-up/email", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin,
      ...headers,
    },
    body: JSON.stringify(payload),
  });
}

function jsonSignin(
  origin: string,
  side: Side,
  payload: unknown,
  headers: Record<string, string> = {},
): Promise<Sent> {
  return send(side, "/sign-in/email", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin,
      ...headers,
    },
    body: JSON.stringify(payload),
  });
}

function formSignin(
  origin: string,
  side: Side,
  fields: Record<string, string>,
  headers: Record<string, string> = {},
): Promise<Sent> {
  return send(side, "/sign-in/email", {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      origin,
      ...headers,
    },
    body: new URLSearchParams(fields).toString(),
  });
}

function rawPost(
  profile: Profile,
  side: "a" | "b",
  path: string,
  headers: Record<string, string>,
  body: string,
): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: string }> {
  const origin = new URL(profile.origin);
  return new Promise((resolve, reject) => {
    const request = httpRequest(
      {
        hostname: origin.hostname,
        port: Number(origin.port),
        method: "POST",
        path: `${profile.basePath}${path}?__bloody_test_peer=${side}`,
        headers: {
          ...headers,
          "content-length": String(Buffer.byteLength(body)),
        },
      },
      (response) => {
        const chunks: Buffer[] = [];
        response.on("data", (chunk: Buffer) => chunks.push(chunk));
        response.on("end", () => {
          resolve({
            status: response.statusCode ?? 0,
            headers: response.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    request.on("error", reject);
    request.end(body);
  });
}

async function latestSessionRemainingSeconds(db: Pool): Promise<number> {
  const result = await db.query<{ seconds: number | string }>(
    `SELECT EXTRACT(EPOCH FROM ("expiresAt" - now()))::float8 AS seconds
       FROM "session"
       ORDER BY "createdAt" DESC, "id" DESC
       LIMIT 1`,
  );
  return Number(result.rows[0]?.seconds);
}

function expectRemainingNear(seconds: number, expected: number): void {
  expect(Math.abs(seconds - expected)).toBeLessThanOrEqual(120);
}

async function rowCounts(db: Pool): Promise<{
  users: number;
  accounts: number;
  sessions: number;
}> {
  const result = await db.query<{
    users: number;
    accounts: number;
    sessions: number;
  }>(
    `SELECT
       (SELECT COUNT(*)::int FROM "user") AS users,
       (SELECT COUNT(*)::int FROM "account") AS accounts,
       (SELECT COUNT(*)::int FROM "session") AS sessions`,
  );
  return result.rows[0]!;
}

function cookieParts(cookie: string): {
  name: string;
  hasValue: boolean;
  attributes: string[];
  firstPair: string;
} {
  const parts = cookie.split(";").map((part) => part.trim());
  const first = parts[0] ?? "";
  const equals = first.indexOf("=");
  return {
    name: equals >= 0 ? first.slice(0, equals) : first,
    hasValue: equals >= 0 && first.slice(equals + 1).length > 0,
    attributes: parts.slice(1).map((part) => part.toLowerCase()),
    firstPair: first,
  };
}

function hasAttribute(cookie: string, attribute: string): boolean {
  return cookieParts(cookie).attributes.includes(attribute.toLowerCase());
}

function assertPublicUser(
  user: Record<string, unknown>,
  expectedEmail: string,
  expectedName: string,
): void {
  expect(Object.keys(user).sort()).toEqual(PUBLIC_USER_KEYS);
  expect(user.email).toBe(expectedEmail);
  expect(user.name).toBe(expectedName);
  expect(user.emailVerified).toBe(false);
  expect(user.image).toBeNull();
  expect(typeof user.id).toBe("string");
  expect(String(user.id)).toMatch(/^[A-Za-z0-9]{32}$/);
  expect(String(user.createdAt)).toMatch(
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/,
  );
  expect(String(user.updatedAt)).toMatch(
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/,
  );
}

function expectLoginSuccess(
  sent: Sent,
  expectedEmail: string,
  expectedName: string,
  options: {
    redirect: boolean;
    url?: string;
    expectedId?: string;
  },
): Record<string, unknown> {
  expect(sent.status).toBe(200);
  expect(sent.contentType).toBe("application/json");
  expect(Array.isArray(sent.body)).toBe(false);
  expect(sent.body).not.toBeNull();
  const body = sent.body as Record<string, unknown>;
  const expectedKeys =
    options.url === undefined
      ? ["redirect", "token", "user"]
      : ["redirect", "token", "url", "user"];
  expect(Object.keys(body).sort()).toEqual(expectedKeys);
  expect(body.redirect).toBe(options.redirect);
  if (options.url === undefined) {
    expect("url" in body).toBe(false);
    expect(sent.location).toBeNull();
  } else {
    expect(body.url).toBe(options.url);
    expect(sent.location).toBe(options.redirect ? options.url : null);
  }
  expect(typeof body.token).toBe("string");
  expect(/^[A-Za-z0-9]{32}$/.test(String(body.token))).toBe(true);
  expect(JSON.stringify(body).includes("password")).toBe(false);
  const user = body.user as Record<string, unknown>;
  assertPublicUser(user, expectedEmail, expectedName);
  if (options.expectedId !== undefined) {
    expect(user.id).toBe(options.expectedId);
  }
  return user;
}

function expectErrorBody(
  sent: Sent,
  status: number,
  code: string,
  message: string,
): void {
  expect(sent.status).toBe(status);
  expect(sent.contentType).toBe("application/json");
  expect(sent.cookies).toEqual([]);
  expect(sent.location).toBeNull();
  expect(sent.body).toEqual({ message, code });
}

scenario("either credential writer", async (s) => {
  // Compatibility character (fullwidth A) written by signup, plain A supplied
  // to sign-in. NFKC verification must match regardless of which peer wrote.
  const password = "Ａbc12345";
  const equivalent = "Abc12345";
  const email = "either-writer@example.test";

  const registeredReply = await jsonSignup(s.profile.origin, s.a, {
    name: "Either Writer",
    email: "Either-Writer@Example.TEST",
    password,
  });
  expect(registeredReply.status).toBe(200);
  expect(registeredReply.contentType).toBe("application/json");
  expect(registeredReply.cookies).toEqual([]);
  const registeredBody = registeredReply.body as {
    token: unknown;
    user: { id?: unknown; email?: unknown };
  };
  expect(registeredBody.token).toBeNull();
  expect(registeredBody.user.email).toBe(email);
  expect(typeof registeredBody.user.id).toBe("string");
  const registeredId = String(registeredBody.user.id);

  const login = await jsonSignin(s.profile.origin, s.b, {
    email,
    password: equivalent,
  });
  const loginUser = expectLoginSuccess(login, email, "Either Writer", {
    redirect: false,
    expectedId: registeredId,
  });
  expect(loginUser.id).toBe(registeredId);
  expect(login.cookies).toHaveLength(1);
  const sessionCookie = cookieParts(login.cookies[0]!);
  expect(sessionCookie.name).toBe("better-auth.session_token");
  expect(sessionCookie.hasValue).toBe(true);
  expect(hasAttribute(login.cookies[0]!, "Max-Age=604800")).toBe(true);
  expect(hasAttribute(login.cookies[0]!, "Path=/")).toBe(true);
  expect(hasAttribute(login.cookies[0]!, "HttpOnly")).toBe(true);
  expect(hasAttribute(login.cookies[0]!, "SameSite=Lax")).toBe(true);

  // Reverse writer/verifier direction with a decomposed combining sequence.
  const reversePassword = "cafe\u03011234";
  const reverseEquivalent = "café1234";
  const reverseEmail = "reverse-writer@example.test";
  const reverseRegistered = await jsonSignup(s.profile.origin, s.b, {
    name: "Reverse Writer",
    email: reverseEmail,
    password: reversePassword,
  });
  expect(reverseRegistered.status).toBe(200);
  expect(reverseRegistered.cookies).toEqual([]);
  const reverseId = String(
    (reverseRegistered.body as { user: { id: unknown } }).user.id,
  );
  const reverseLogin = await jsonSignin(s.profile.origin, s.a, {
    email: reverseEmail,
    password: reverseEquivalent,
  });
  expectLoginSuccess(reverseLogin, reverseEmail, "Reverse Writer", {
    redirect: false,
    expectedId: reverseId,
  });
  expect(reverseLogin.cookies).toHaveLength(1);

  const unknown = await jsonSignin(s.profile.origin, s.b, {
    email: "unknown-account@example.test",
    password: equivalent,
  });
  const wrong = await jsonSignin(s.profile.origin, s.a, {
    email,
    password: "WrongPass1",
  });
  expect([unknown.status, wrong.status]).toEqual([401, 401]);
  expect(wrong.body).toMatchObject({ code: "INVALID_EMAIL_OR_PASSWORD" });
  expect(unknown.body).toEqual(wrong.body);
  expect(unknown.cookies).toEqual([]);
  expect(wrong.cookies).toEqual([]);
  expect(unknown.location).toBeNull();
  expect(wrong.location).toBeNull();

  const counts = await rowCounts(s.db);
  expect([counts.users, counts.accounts, counts.sessions]).toEqual([2, 2, 2]);
});

scenario("ignores mismatched credential account rows", async (s) => {
  const email = "mismatch@example.test";
  const password = "SyntheticPass1";
  const registered = await jsonSignup(s.profile.origin, s.a, {
    name: "Mismatch",
    email,
    password,
  });
  expect(registered.status).toBe(200);
  expect(registered.cookies).toEqual([]);
  const userId = String(
    (registered.body as { user: { id: unknown } }).user.id,
  );

  await s.db.query(
    `INSERT INTO "account" ("id", "accountId", "providerId", "userId", "password", "createdAt", "updatedAt")
     SELECT $2, $3, 'credential', "userId", "password", "createdAt" - interval '1 day', "updatedAt" - interval '1 day'
     FROM "account" WHERE "userId" = $1 AND "providerId" = 'credential' LIMIT 1`,
    [userId, "wrong-credential-row", "wrong-account-id"],
  );

  for (const side of [s.a, s.b]) {
    const login = await jsonSignin(s.profile.origin, side, {
      email,
      password,
    });
    expectLoginSuccess(login, email, "Mismatch", {
      redirect: false,
      expectedId: userId,
    });
    expect(login.cookies).toHaveLength(1);
  }

  const counts = await rowCounts(s.db);
  expect([counts.users, counts.accounts, counts.sessions]).toEqual([1, 2, 2]);
});

scenario("matches validation and rejection responses", async (s) => {
  const email = "validation@example.test";
  const password = "SyntheticPass1";
  const registered = await jsonSignup(s.profile.origin, s.a, {
    name: "Validation",
    email,
    password,
  });
  expect(registered.status).toBe(200);
  expect(registered.cookies).toEqual([]);

  const denials: Sent[] = [];
  denials.push(
    await jsonSignin(s.profile.origin, s.a, {
      email: "not-an-email",
      password,
    }),
  );
  denials.push(
    await jsonSignin(s.profile.origin, s.a, { password }),
  );
  denials.push(
    await jsonSignin(s.profile.origin, s.a, { email }),
  );
  denials.push(
    await jsonSignin(s.profile.origin, s.a, { email: null, password }),
  );
  denials.push(
    await jsonSignin(s.profile.origin, s.a, { email, password: 123 }),
  );
  denials.push(
    await jsonSignin(s.profile.origin, s.a, {
      email,
      password,
      rememberMe: "false",
    }),
  );
  denials.push(
    await jsonSignin(s.profile.origin, s.a, {
      email,
      password,
      callbackURL: { target: "/welcome" },
    }),
  );
  denials.push(
    await send(s.a, "/sign-in/email", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: s.profile.origin,
      },
      body: "[]",
    }),
  );
  denials.push(
    await send(s.a, "/sign-in/email", {
      method: "POST",
      headers: { origin: s.profile.origin },
    }),
  );
  denials.push(
    await send(s.a, "/sign-in/email", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: s.profile.origin,
      },
      body: "{",
    }),
  );
  denials.push(
    await send(s.a, "/sign-in/email", {
      method: "POST",
      headers: {
        "content-type": "text/plain",
        origin: s.profile.origin,
      },
      body: JSON.stringify({ email, password }),
    }),
  );
  denials.push(
    await jsonSignin(s.profile.origin, s.a, {
      email,
      password: "a".repeat(129),
    }),
  );
  const shortPassword = await jsonSignin(s.profile.origin, s.a, {
    email,
    password: "x",
  });
  denials.push(shortPassword);
  const emptyPassword = await jsonSignin(s.profile.origin, s.a, {
    email,
    password: "",
  });
  denials.push(emptyPassword);
  const unknown = await jsonSignin(s.profile.origin, s.a, {
    email: "missing@example.test",
    password,
  });
  denials.push(unknown);
  const wrong = await jsonSignin(s.profile.origin, s.a, {
    email,
    password: "WrongPass1",
  });
  denials.push(wrong);

  expectErrorBody(
    denials[0]!,
    400,
    "INVALID_EMAIL",
    "Invalid email",
  );
  expectErrorBody(
    denials[1]!,
    400,
    "VALIDATION_ERROR",
    "[body.email] Invalid input: expected string, received undefined",
  );
  expectErrorBody(
    denials[2]!,
    400,
    "VALIDATION_ERROR",
    "[body.password] Invalid input: expected string, received undefined",
  );
  expectErrorBody(
    denials[3]!,
    400,
    "VALIDATION_ERROR",
    "[body.email] Invalid input: expected string, received null",
  );
  expectErrorBody(
    denials[4]!,
    400,
    "VALIDATION_ERROR",
    "[body.password] Invalid input: expected string, received number",
  );
  expectErrorBody(
    denials[5]!,
    400,
    "VALIDATION_ERROR",
    "[body.rememberMe] Invalid input: expected boolean, received string",
  );
  expect(denials[6]!.status).toBe(400);
  expect(denials[6]!.cookies).toEqual([]);
  expect(denials[6]!.body).toMatchObject({
    message: "Invalid callbackURL: expected a string",
  });
  expectErrorBody(
    denials[7]!,
    400,
    "VALIDATION_ERROR",
    "[body] Invalid input: expected object, received array",
  );
  expectErrorBody(
    denials[8]!,
    400,
    "VALIDATION_ERROR",
    "[body] Invalid input: expected object, received undefined",
  );
  expectErrorBody(
    denials[9]!,
    400,
    "BAD_REQUEST",
    "Invalid JSON in request body",
  );
  expectErrorBody(
    denials[10]!,
    415,
    "UNSUPPORTED_MEDIA_TYPE",
    'Content-Type "text/plain" is not allowed. Allowed types: application/x-www-form-urlencoded, application/json',
  );
  expectErrorBody(
    denials[11]!,
    400,
    "PASSWORD_TOO_LONG",
    "Password too long",
  );
  expectErrorBody(
    shortPassword,
    401,
    "INVALID_EMAIL_OR_PASSWORD",
    "Invalid email or password",
  );
  expectErrorBody(
    emptyPassword,
    401,
    "INVALID_EMAIL_OR_PASSWORD",
    "Invalid email or password",
  );
  expectErrorBody(
    unknown,
    401,
    "INVALID_EMAIL_OR_PASSWORD",
    "Invalid email or password",
  );
  expectErrorBody(
    wrong,
    401,
    "INVALID_EMAIL_OR_PASSWORD",
    "Invalid email or password",
  );
  expect(unknown.body).toEqual(wrong.body);
  expect(shortPassword.body).toEqual(wrong.body);
  expect(emptyPassword.body).toEqual(wrong.body);

  let counts = await rowCounts(s.db);
  expect([counts.users, counts.accounts, counts.sessions]).toEqual([1, 1, 0]);

  const form = await formSignin(s.profile.origin, s.a, {
    email: "Validation@Example.TEST",
    password,
  });
  expectLoginSuccess(form, email, "Validation", { redirect: false });
  expect(form.cookies).toHaveLength(1);

  const extra = await jsonSignin(s.profile.origin, s.b, {
    email,
    password,
    role: "ignored",
    emailVerified: true,
  });
  expectLoginSuccess(extra, email, "Validation", { redirect: false });
  expect(extra.cookies).toHaveLength(1);

  counts = await rowCounts(s.db);
  expect([counts.users, counts.accounts, counts.sessions]).toEqual([1, 1, 2]);
});

scenario("manages signin cookies and callback redirects", async (s) => {
  const email = "cookies@example.test";
  const password = "CookiePass1";
  const registered = await jsonSignup(s.profile.origin, s.a, {
    name: "Cookies",
    email,
    password,
  });
  expect(registered.status).toBe(200);
  expect(registered.cookies).toEqual([]);

  let sessions = 0;
  const remembered = await jsonSignin(s.profile.origin, s.b, {
    email,
    password,
  });
  expectLoginSuccess(remembered, email, "Cookies", { redirect: false });
  expect(remembered.cookies).toHaveLength(1);
  const rememberedCookie = cookieParts(remembered.cookies[0]!);
  expect(rememberedCookie.name).toBe("better-auth.session_token");
  expect(rememberedCookie.hasValue).toBe(true);
  expect(hasAttribute(remembered.cookies[0]!, "Max-Age=604800")).toBe(true);
  expect(hasAttribute(remembered.cookies[0]!, "Path=/")).toBe(true);
  expect(hasAttribute(remembered.cookies[0]!, "HttpOnly")).toBe(true);
  expect(hasAttribute(remembered.cookies[0]!, "SameSite=Lax")).toBe(true);
  expectRemainingNear(await latestSessionRemainingSeconds(s.db), 604800);
  sessions += 1;

  const sessionOnly = await jsonSignin(s.profile.origin, s.a, {
    email,
    password,
    rememberMe: false,
  });
  expectLoginSuccess(sessionOnly, email, "Cookies", { redirect: false });
  expect(sessionOnly.cookies).toHaveLength(2);
  const sessionOnlySession = cookieParts(sessionOnly.cookies[0]!);
  expect(sessionOnlySession.name).toBe("better-auth.session_token");
  expect(sessionOnlySession.hasValue).toBe(true);
  expect(hasAttribute(sessionOnly.cookies[0]!, "Max-Age")).toBe(false);
  expect(hasAttribute(sessionOnly.cookies[0]!, "Path=/")).toBe(true);
  const marker = cookieParts(sessionOnly.cookies[1]!);
  expect(marker.name).toBe("better-auth.dont_remember");
  expect(marker.hasValue).toBe(true);
  expect(hasAttribute(sessionOnly.cookies[1]!, "Max-Age")).toBe(false);
  expect(hasAttribute(sessionOnly.cookies[1]!, "Path=/")).toBe(true);
  expectRemainingNear(await latestSessionRemainingSeconds(s.db), 86400);
  sessions += 1;

  const cleared = await jsonSignin(
    s.profile.origin,
    s.b,
    { email, password, rememberMe: true },
    { cookie: marker.firstPair },
  );
  expectLoginSuccess(cleared, email, "Cookies", { redirect: false });
  expect(cleared.cookies).toHaveLength(2);
  expect(cookieParts(cleared.cookies[0]!).name).toBe(
    "better-auth.session_token",
  );
  expect(hasAttribute(cleared.cookies[0]!, "Max-Age=604800")).toBe(true);
  expect(cookieParts(cleared.cookies[1]!).name).toBe(
    "better-auth.dont_remember",
  );
  expect(cookieParts(cleared.cookies[1]!).hasValue).toBe(false);
  expect(hasAttribute(cleared.cookies[1]!, "Max-Age=0")).toBe(true);
  expectRemainingNear(await latestSessionRemainingSeconds(s.db), 604800);
  sessions += 1;

  const invalidMarker = await jsonSignin(
    s.profile.origin,
    s.a,
    { email, password, rememberMe: true },
    { cookie: "better-auth.dont_remember=not-a-valid-marker" },
  );
  expectLoginSuccess(invalidMarker, email, "Cookies", { redirect: false });
  expect(invalidMarker.cookies).toHaveLength(1);
  expect(hasAttribute(invalidMarker.cookies[0]!, "Max-Age=604800")).toBe(true);
  sessions += 1;

  const relative = await jsonSignin(s.profile.origin, s.a, {
    email,
    password,
    callbackURL: "/welcome",
  });
  expectLoginSuccess(relative, email, "Cookies", {
    redirect: true,
    url: "/welcome",
  });
  expect(relative.cookies).toHaveLength(1);
  sessions += 1;

  const trusted = await jsonSignin(s.profile.origin, s.b, {
    email,
    password,
    callbackURL: "https://trusted.example.test/welcome",
  });
  expectLoginSuccess(trusted, email, "Cookies", {
    redirect: true,
    url: "https://trusted.example.test/welcome",
  });
  expect(trusted.cookies).toHaveLength(1);
  sessions += 1;

  const withQuery = await jsonSignin(s.profile.origin, s.a, {
    email,
    password,
    callbackURL: "/welcome?next=1",
  });
  expectLoginSuccess(withQuery, email, "Cookies", {
    redirect: true,
    url: "/welcome?next=1",
  });
  expect(withQuery.cookies).toHaveLength(1);
  sessions += 1;

  const countsBeforeBadCallback = await rowCounts(s.db);
  expectErrorBody(
    await jsonSignin(s.profile.origin, s.a, {
      email,
      password,
      callbackURL: "https://evil.example.test/after",
    }),
    403,
    "INVALID_CALLBACK_URL",
    "Invalid callbackURL",
  );
  const countsAfterBadCallback = await rowCounts(s.db);
  expect(countsAfterBadCallback).toEqual(countsBeforeBadCallback);

  const counts = await rowCounts(s.db);
  expect([counts.users, counts.accounts, counts.sessions]).toEqual([
    1,
    1,
    sessions,
  ]);
});

scenario("enforces signin origin and media policy", async (s) => {
  const email = "policy@example.test";
  const password = "PolicyPass1";
  const registered = await jsonSignup(s.profile.origin, s.a, {
    name: "Policy",
    email,
    password,
  });
  expect(registered.status).toBe(200);
  expect(registered.cookies).toEqual([]);

  expectErrorBody(
    await jsonSignin(
      s.profile.origin,
      s.a,
      { email, password },
      { origin: "https://evil.example.test" },
    ),
    403,
    "INVALID_ORIGIN",
    "Invalid origin",
  );
  expectErrorBody(
    await formSignin(
      s.profile.origin,
      s.a,
      { email, password },
      { origin: "https://evil.example.test" },
    ),
    403,
    "INVALID_ORIGIN",
    "Invalid origin",
  );

  const trustedJson = await jsonSignin(
    s.profile.origin,
    s.b,
    { email, password },
    { origin: "https://trusted.example.test" },
  );
  expectLoginSuccess(trustedJson, email, "Policy", { redirect: false });
  expect(trustedJson.cookies).toHaveLength(1);

  const trustedForm = await formSignin(
    s.profile.origin,
    s.b,
    { email, password },
    { origin: "https://trusted.example.test" },
  );
  expectLoginSuccess(trustedForm, email, "Policy", { redirect: false });
  expect(trustedForm.cookies).toHaveLength(1);

  const form = new URLSearchParams({ email, password }).toString();
  for (const side of ["a", "b"] as const) {
    const response = await rawPost(
      s.profile,
      side,
      "/sign-in/email",
      {
        "content-type": "application/x-www-form-urlencoded",
        "sec-fetch-site": "cross-site",
        "sec-fetch-mode": "navigate",
        "sec-fetch-dest": "document",
      },
      form,
    );
    expect(response.status).toBe(403);
    expect(response.headers["set-cookie"]).toBeUndefined();
    expect(response.headers.location).toBeUndefined();
    expect(JSON.parse(response.body)).toEqual({
      message:
        "Cross-site navigation login blocked. This request appears to be a CSRF attack.",
      code: "CROSS_SITE_NAVIGATION_LOGIN_BLOCKED",
    });
  }

  expectErrorBody(
    await send(s.a, "/sign-in/email", {
      method: "POST",
      headers: {
        "content-type": "text/plain",
        origin: s.profile.origin,
      },
      body: JSON.stringify({ email, password }),
    }),
    415,
    "UNSUPPORTED_MEDIA_TYPE",
    'Content-Type "text/plain" is not allowed. Allowed types: application/x-www-form-urlencoded, application/json',
  );
  expectErrorBody(
    await send(s.a, "/sign-in/email", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: s.profile.origin,
      },
      body: "{",
    }),
    400,
    "BAD_REQUEST",
    "Invalid JSON in request body",
  );

  const counts = await rowCounts(s.db);
  expect([counts.users, counts.accounts, counts.sessions]).toEqual([1, 1, 2]);

  const bloodSide =
    s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
  if (bloodSide) {
    const oversized = await send(bloodSide, "/sign-in/email", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: s.profile.origin,
      },
      body: JSON.stringify({
        email,
        password,
        padding: "x".repeat(1_048_600),
      }),
    });
    expect(oversized.status).toBe(413);
    expect(oversized.cookies).toEqual([]);
    expect(oversized.location).toBeNull();
  }
});

it(
  "matches disabled and unverified sign-in responses",
  async () => {
    const variants: Array<{
      id: string;
      emailAndPassword: Record<string, unknown>;
      expectUnverified: boolean;
    }> = [
      {
        id: "signin-disabled",
        emailAndPassword: {
          enabled: false,
          autoSignIn: false,
          minPasswordLength: 8,
          maxPasswordLength: 128,
          disableSignUp: false,
          requireEmailVerification: false,
        },
        expectUnverified: false,
      },
      {
        id: "signin-require-verification",
        emailAndPassword: {
          enabled: true,
          autoSignIn: false,
          minPasswordLength: 8,
          maxPasswordLength: 128,
          disableSignUp: false,
          requireEmailVerification: true,
        },
        expectUnverified: true,
      },
    ];
    for (const variant of variants) {
      const profile: Profile = {
        ...signinProfile,
        id: variant.id,
        options: {
          ...signinProfile.options,
          emailAndPassword: variant.emailAndPassword as never,
        },
      };
      await runPair(profile, async (s) => {
        if (!variant.expectUnverified) {
          const reply = await jsonSignin(s.profile.origin, s.a, {
            email: "disabled@example.test",
            password: "SyntheticPass1",
          });
          expectErrorBody(
            reply,
            400,
            "EMAIL_PASSWORD_DISABLED",
            "Email and password is not enabled",
          );
          const counts = await rowCounts(s.db);
          expect([counts.users, counts.accounts, counts.sessions]).toEqual([
            0, 0, 0,
          ]);
          return;
        }

        const email = "unverified@example.test";
        const password = "SyntheticPass1";
        const registered = await jsonSignup(s.profile.origin, s.a, {
          name: "Unverified",
          email,
          password,
        });
        expect(registered.status).toBe(200);
        expect(registered.cookies).toEqual([]);
        expect((registered.body as { token: unknown }).token).toBeNull();

        const wrong = await jsonSignin(s.profile.origin, s.a, {
          email,
          password: "WrongPass1",
        });
        expectErrorBody(
          wrong,
          401,
          "INVALID_EMAIL_OR_PASSWORD",
          "Invalid email or password",
        );

        const blocked = await jsonSignin(s.profile.origin, s.b, {
          email,
          password,
        });
        expectErrorBody(
          blocked,
          403,
          "EMAIL_NOT_VERIFIED",
          "Email not verified",
        );

        const counts = await rowCounts(s.db);
        expect([counts.users, counts.accounts, counts.sessions]).toEqual([
          1, 1, 0,
        ]);
      });
    }
  },
  { timeout: 240_000 },
);

it("maps matched signin profile options into Blood host TOML", () => {
  const toml = renderBloodHostConfig(signinProfile);
  expect(toml).toContain("email_and_password = true");
  expect(toml).toContain("auto_sign_in = false");
  expect(toml).toContain("min_password_length = 8");
  expect(toml).toContain("max_password_length = 128");
  expect(toml).toContain("disable_sign_up = false");
  expect(toml).toContain("require_email_verification = false");
  expect(toml).toContain("disable_origin_check = false");
  expect(toml).toContain("disable_csrf_check = false");
  expect(toml).toContain("rate_limit_enabled = false");
  expect(toml).toContain('trusted_origins = ["https://trusted.example.test"]');
});
