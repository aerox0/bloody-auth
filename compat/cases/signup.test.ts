import { randomBytes } from "node:crypto";
import { request as httpRequest } from "node:http";
import type { Pool } from "pg";
import { afterAll, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import { runPair, scenario, type Side } from "../harness/pair.js";
import type { Profile } from "../harness/profile.js";
import { signupProfile } from "../profiles/signup.js";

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
  };
}

function jsonSignup(
  side: Side,
  profile: Profile,
  payload: unknown,
  headers: Record<string, string> = {},
): Promise<Sent> {
  return send(side, "/sign-up/email", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: profile.origin,
      ...headers,
    },
    body: JSON.stringify(payload),
  });
}

function formSignup(
  side: Side,
  profile: Profile,
  fields: Record<string, string>,
  headers: Record<string, string> = {},
): Promise<Sent> {
  return send(side, "/sign-up/email", {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      origin: profile.origin,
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

function expectSuccessBody(
  sent: Sent,
  expectedEmail: string,
  expectedName: string,
): { token: string; user: Record<string, unknown> } {
  expect(sent.status).toBe(200);
  expect(sent.contentType).toBe("application/json");
  expect(Array.isArray(sent.body)).toBe(false);
  expect(sent.body).not.toBeNull();
  const body = sent.body as Record<string, unknown>;
  expect(Object.keys(body).sort()).toEqual(["token", "user"]);
  expect(typeof body.token).toBe("string");
  expect(String(body.token)).toMatch(/^[A-Za-z0-9]{32}$/);
  expect(JSON.stringify(body).includes("password")).toBe(false);
  const user = body.user as Record<string, unknown>;
  assertPublicUser(user, expectedEmail, expectedName);
  return { token: String(body.token), user };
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
  expect(sent.body).toEqual({ message, code });
}

scenario("one normalized owner", async (s) => {
  const fixture = s.profile.fixture();
  const make = (email: string) =>
    jsonSignup(s.a, s.profile, {
      name: "Ada",
      email,
      password: fixture.user.password,
    });

  const responses = await Promise.all([
    make("Ada@example.test"),
    make("ada@example.test"),
  ]);
  const created = responses.filter((response) => response.status === 200);
  expect(created).toHaveLength(1);

  const success = responses.find((response) => response.status === 200)!;
  const { user } = expectSuccessBody(success, "ada@example.test", "Ada");
  expect(success.cookies).toHaveLength(1);
  const sessionCookie = cookieParts(success.cookies[0]!);
  expect(sessionCookie.name).toBe("better-auth.session_token");
  expect(sessionCookie.hasValue).toBe(true);
  expect(hasAttribute(success.cookies[0]!, "Max-Age=604800")).toBe(true);
  expect(hasAttribute(success.cookies[0]!, "Path=/")).toBe(true);
  expect(hasAttribute(success.cookies[0]!, "HttpOnly")).toBe(true);
  expect(hasAttribute(success.cookies[0]!, "SameSite=Lax")).toBe(true);

  const loser = responses.find((response) => response.status !== 200)!;
  expect(loser.status).toBe(422);
  expect(loser.contentType).toBe("application/json");
  expect(loser.cookies).toEqual([]);
  const loserBody = loser.body as { code?: string; message?: string };
  const duplicateCodes: Record<string, string> = {
    FAILED_TO_CREATE_USER: "Failed to create user",
    USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL:
      "User already exists. Use another email.",
  };
  expect(Object.keys(duplicateCodes)).toContain(loserBody.code ?? "");
  expect<unknown>(loserBody).toEqual({
    message: duplicateCodes[loserBody.code!],
    code: loserBody.code,
  });

  const counts = await rowCounts(s.db);
  expect([counts.users, counts.accounts, counts.sessions]).toEqual([1, 1, 1]);
  const storedUser = await s.db.query<{ email: string }>(
    'SELECT "email" FROM "user"',
  );
  expect(storedUser.rows).toEqual([{ email: "ada@example.test" }]);
  const storedSession = await s.db.query<{ token: string }>(
    'SELECT "token" FROM "session"',
  );
  expect(storedSession.rows).toHaveLength(1);
  expect(storedSession.rows[0]!.token.length).toBe(32);
  expect(
    (success.body as { token: string }).token === storedSession.rows[0]!.token,
  ).toBe(true);
  expect(user.email).toBe("ada@example.test");
});

scenario("blocks first-login cross-site form submission", async (s) => {
  const form = new URLSearchParams({
    name: "Cross Site",
    email: "cross-site@example.test",
    password: "synthetic-cross-site-password",
  }).toString();
  for (const side of ["a", "b"] as const) {
    const response = await rawPost(
      s.profile,
      side,
      "/sign-up/email",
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
    expect(JSON.parse(response.body)).toEqual({
      message:
        "Cross-site navigation login blocked. This request appears to be a CSRF attack.",
      code: "CROSS_SITE_NAVIGATION_LOGIN_BLOCKED",
    });
  }
  const counts = await rowCounts(s.db);
  expect([counts.users, counts.accounts, counts.sessions]).toEqual([0, 0, 0]);
});

scenario("matches validation and duplicate responses", async (s) => {
  const fixture = s.profile.fixture();
  const password = fixture.user.password;
  const email = "validation@example.test";

  expectErrorBody(
    await jsonSignup(s.a, s.profile, {
      name: "Ada",
      email: "not-an-email",
      password,
    }),
    400,
    "VALIDATION_ERROR",
    "[body.email] Invalid email address",
  );
  expectErrorBody(
    await jsonSignup(s.a, s.profile, { email, password }),
    400,
    "VALIDATION_ERROR",
    "[body.name] Invalid input: expected string, received undefined",
  );
  expectErrorBody(
    await jsonSignup(s.a, s.profile, { name: "Ada", email }),
    400,
    "VALIDATION_ERROR",
    "[body.password] Invalid input: expected string, received undefined",
  );
  expectErrorBody(
    await jsonSignup(s.a, s.profile, {
      name: "Ada",
      email,
      password: "",
    }),
    400,
    "VALIDATION_ERROR",
    "[body.password] Too small: expected string to have >=1 characters",
  );
  expectErrorBody(
    await jsonSignup(s.a, s.profile, {
      name: "Ada",
      email,
      password: "1234567",
    }),
    400,
    "PASSWORD_TOO_SHORT",
    "Password too short",
  );
  expectErrorBody(
    await jsonSignup(s.a, s.profile, {
      name: "Ada",
      email,
      password: "a".repeat(129),
    }),
    400,
    "PASSWORD_TOO_LONG",
    "Password too long",
  );
  expectErrorBody(
    await jsonSignup(s.a, s.profile, {
      name: "Ada",
      email,
      password,
      image: null,
    }),
    400,
    "VALIDATION_ERROR",
    "[body.image] Invalid input: expected string, received null",
  );
  expectErrorBody(
    await jsonSignup(s.a, s.profile, {
      name: "Ada",
      email,
      password,
      rememberMe: "false",
    }),
    400,
    "VALIDATION_ERROR",
    "[body.rememberMe] Invalid input: expected boolean, received string",
  );
  expectErrorBody(
    await jsonSignup(s.a, s.profile, {
      name: null,
      email,
      password,
    }),
    400,
    "VALIDATION_ERROR",
    "[body.name] Invalid input: expected string, received null",
  );
  expectErrorBody(
    await send(s.a, "/sign-up/email", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: s.profile.origin,
      },
      body: "[]",
    }),
    400,
    "VALIDATION_ERROR",
    "[body] Invalid input: expected object, received array; [body] Invalid input: expected record, received array",
  );
  expectErrorBody(
    await send(s.a, "/sign-up/email", {
      method: "POST",
      headers: { origin: s.profile.origin },
    }),
    400,
    "VALIDATION_ERROR",
    "[body] Invalid input: expected object, received undefined; [body] Invalid input: expected record, received undefined",
  );
  expectErrorBody(
    await send(s.a, "/sign-up/email", {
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
  expectErrorBody(
    await send(s.a, "/sign-up/email", {
      method: "POST",
      headers: {
        "content-type": "text/plain",
        origin: s.profile.origin,
      },
      body: JSON.stringify({ name: "Ada", email, password }),
    }),
    415,
    "UNSUPPORTED_MEDIA_TYPE",
    'Content-Type "text/plain" is not allowed. Allowed types: application/x-www-form-urlencoded, application/json',
  );

  let counts = await rowCounts(s.db);
  expect([counts.users, counts.accounts, counts.sessions]).toEqual([0, 0, 0]);

  // Password length is counted in UTF-16 code units: three emoji plus one
  // ASCII character is seven units (too short); plus two is eight (accepted).
  expectErrorBody(
    await jsonSignup(s.a, s.profile, {
      name: "Emoji",
      email: "emoji-short@example.test",
      password: "😀😀😀a",
    }),
    400,
    "PASSWORD_TOO_SHORT",
    "Password too short",
  );
  counts = await rowCounts(s.db);
  expect([counts.users, counts.accounts, counts.sessions]).toEqual([0, 0, 0]);

  const emojiShortOk = await jsonSignup(s.a, s.profile, {
    name: "Emoji",
    email: "emoji-ok@example.test",
    password: "😀😀😀ab",
  });
  expectSuccessBody(emojiShortOk, "emoji-ok@example.test", "Emoji");
  expect(emojiShortOk.cookies).toHaveLength(1);

  const emojiLongOk = await jsonSignup(s.a, s.profile, {
    name: "Emoji",
    email: "emoji-long@example.test",
    password: "😀".repeat(64),
  });
  expectSuccessBody(emojiLongOk, "emoji-long@example.test", "Emoji");

  expectErrorBody(
    await jsonSignup(s.a, s.profile, {
      name: "Emoji",
      email: "emoji-too-long@example.test",
      password: `${"😀".repeat(64)}a`,
    }),
    400,
    "PASSWORD_TOO_LONG",
    "Password too long",
  );
  counts = await rowCounts(s.db);
  expect([counts.users, counts.accounts, counts.sessions]).toEqual([2, 2, 2]);

  const withImage = await jsonSignup(s.a, s.profile, {
    name: "Image User",
    email: "image@example.test",
    password,
    image: "https://example.test/avatar.png",
  });
  expect(withImage.status).toBe(200);
  expect(withImage.cookies).toHaveLength(1);
  const imageUser = (withImage.body as { user: Record<string, unknown> }).user;
  expect(Object.keys(imageUser).sort()).toEqual(PUBLIC_USER_KEYS);
  expect(imageUser.image).toBe("https://example.test/avatar.png");

  const extra = await jsonSignup(s.a, s.profile, {
    name: "Extra",
    email: "Mixed.Case+Tag@Example.TEST",
    password,
    nickname: "ignored",
    emailVerified: true,
    role: "admin",
  });
  const extraBody = expectSuccessBody(
    extra,
    "mixed.case+tag@example.test",
    "Extra",
  );
  expect(extraBody.user.emailVerified).toBe(false);
  expect(extraBody.user.image).toBeNull();
  expect(JSON.stringify(extraBody.user)).not.toContain("nickname");
  expect(JSON.stringify(extraBody.user)).not.toContain("role");
  expect(extra.cookies).toHaveLength(1);

  const emptyName = await jsonSignup(s.a, s.profile, {
    name: "",
    email: "empty-name@example.test",
    password,
  });
  expectSuccessBody(emptyName, "empty-name@example.test", "");
  expect(emptyName.cookies).toHaveLength(1);

  const form = await formSignup(s.a, s.profile, {
    name: "Form First",
    email: "form@example.test",
    password,
  });
  expectSuccessBody(form, "form@example.test", "Form First");
  expect(form.cookies).toHaveLength(1);

  const formDuplicateKeys = await send(s.a, "/sign-up/email", {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      origin: s.profile.origin,
    },
    body: `name=First&name=Second&email=form-last@example.test&password=${encodeURIComponent(password)}`,
  });
  expectSuccessBody(formDuplicateKeys, "form-last@example.test", "Second");

  const duplicateFirst = await jsonSignup(s.a, s.profile, {
    name: "Duplicate",
    email: "duplicate@example.test",
    password,
  });
  expectSuccessBody(duplicateFirst, "duplicate@example.test", "Duplicate");
  const beforeDuplicate = await rowCounts(s.db);
  expectErrorBody(
    await jsonSignup(s.a, s.profile, {
      name: "Duplicate",
      email: "duplicate@example.test",
      password,
    }),
    422,
    "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL",
    "User already exists. Use another email.",
  );
  expectErrorBody(
    await jsonSignup(s.a, s.profile, {
      name: "Duplicate",
      email: "DUPLICATE@EXAMPLE.TEST",
      password,
    }),
    422,
    "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL",
    "User already exists. Use another email.",
  );
  const afterDuplicate = await rowCounts(s.db);
  expect(afterDuplicate).toEqual(beforeDuplicate);

  expectErrorBody(
    await jsonSignup(s.a, s.profile, {
      name: "Callback",
      email: "callback-bad@example.test",
      password,
      callbackURL: "https://evil.example.test/after",
    }),
    403,
    "INVALID_CALLBACK_URL",
    "Invalid callbackURL",
  );
  const callbackRelative = await jsonSignup(s.a, s.profile, {
    name: "Callback",
    email: "callback-ok@example.test",
    password,
    callbackURL: "/welcome",
  });
  expectSuccessBody(callbackRelative, "callback-ok@example.test", "Callback");
  const callbackTrusted = await jsonSignup(s.a, s.profile, {
    name: "Callback",
    email: "callback-trusted@example.test",
    password,
    callbackURL: "https://trusted.example.test/welcome",
  });
  expectSuccessBody(
    callbackTrusted,
    "callback-trusted@example.test",
    "Callback",
  );

  const callbackNonString = await jsonSignup(s.a, s.profile, {
    name: "Callback",
    email: "callback-object@example.test",
    password,
    callbackURL: { target: "/welcome" },
  });
  expect(callbackNonString.status).toBe(400);
  expect(callbackNonString.cookies).toEqual([]);
  expect(callbackNonString.body).toMatchObject({
    message: "Invalid callbackURL: expected a string",
  });
});

scenario("matches existing user rows without credential accounts", async (s) => {
  const fixture = s.profile.fixture();
  const password = fixture.user.password;
  const email = "user-only@example.test";
  await s.db.query(
    `INSERT INTO "user" ("id", "name", "email", "emailVerified", "image", "createdAt", "updatedAt")
     VALUES ($1, $2, $3, false, NULL, now(), now())`,
    ["user-only-existing-id", "Existing Social", email],
  );
  const before = await rowCounts(s.db);
  expect([before.users, before.accounts, before.sessions]).toEqual([1, 0, 0]);

  for (const side of [s.a, s.b]) {
    expectErrorBody(
      await jsonSignup(side, s.profile, {
        name: "Duplicate",
        email: "USER-ONLY@example.test",
        password,
      }),
      422,
      "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL",
      "User already exists. Use another email.",
    );
  }
  const after = await rowCounts(s.db);
  expect([after.users, after.accounts, after.sessions]).toEqual([1, 0, 0]);
});

scenario("enforces signup origin and media policy", async (s) => {
  const fixture = s.profile.fixture();
  const password = fixture.user.password;
  const payload = (email: string) => ({
    name: "Policy",
    email,
    password,
  });

  expectErrorBody(
    await jsonSignup(
      s.a,
      s.profile,
      payload("origin-bad-json@example.test"),
      { origin: "https://evil.example.test" },
    ),
    403,
    "INVALID_ORIGIN",
    "Invalid origin",
  );
  expectErrorBody(
    await formSignup(
      s.a,
      s.profile,
      {
        name: "Policy",
        email: "origin-bad-form@example.test",
        password,
      },
      { origin: "https://evil.example.test" },
    ),
    403,
    "INVALID_ORIGIN",
    "Invalid origin",
  );
  let counts = await rowCounts(s.db);
  expect([counts.users, counts.accounts, counts.sessions]).toEqual([0, 0, 0]);

  const trustedJson = await jsonSignup(
    s.b,
    s.profile,
    payload("origin-trusted-json@example.test"),
    { origin: "https://trusted.example.test" },
  );
  expectSuccessBody(
    trustedJson,
    "origin-trusted-json@example.test",
    "Policy",
  );
  expect(trustedJson.cookies).toHaveLength(1);

  const trustedForm = await formSignup(
    s.b,
    s.profile,
    {
      name: "Policy",
      email: "origin-trusted-form@example.test",
      password,
    },
    { origin: "https://trusted.example.test" },
  );
  expectSuccessBody(
    trustedForm,
    "origin-trusted-form@example.test",
    "Policy",
  );
  expect(trustedForm.cookies).toHaveLength(1);

  const crossSite = await send(s.a, "/sign-up/email", {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      "sec-fetch-site": "cross-site",
    },
    body: new URLSearchParams({
      name: "Policy",
      email: "cross-site-fetch@example.test",
      password,
    }).toString(),
  });
  expect(crossSite.status).toBe(403);
  expect(crossSite.cookies).toEqual([]);
  expect(["MISSING_OR_NULL_ORIGIN", "CROSS_SITE_NAVIGATION_LOGIN_BLOCKED"]).toContain(
    (crossSite.body as { code?: string }).code ?? "",
  );

  counts = await rowCounts(s.db);
  expect([counts.users, counts.accounts, counts.sessions]).toEqual([2, 2, 2]);

  const bloodSide =
    s.pairing.a === "blood" ? s.a : s.pairing.b === "blood" ? s.b : null;
  if (bloodSide) {
    const oversized = await send(bloodSide, "/sign-up/email", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: s.profile.origin,
      },
      body: JSON.stringify({
        name: "Oversized",
        email: "oversized@example.test",
        password,
        padding: "x".repeat(1_048_600),
      }),
    });
    // The Blood host enforces the configured 1 MiB body cap; upstream
    // better-auth does not cap request bodies, so this is asserted only for
    // the Blood side of the pairing.
    expect(oversized.status).toBe(413);
    expect(oversized.cookies).toEqual([]);
  }
});

scenario("manages signup cookies and header lifecycle", async (s) => {
  const fixture = s.profile.fixture();
  const password = fixture.user.password;

  const remembered = await jsonSignup(s.a, s.profile, {
    name: "Remember",
    email: "remember-default@example.test",
    password,
  });
  expectSuccessBody(remembered, "remember-default@example.test", "Remember");
  expect(remembered.cookies).toHaveLength(1);
  expect(cookieParts(remembered.cookies[0]!).name).toBe(
    "better-auth.session_token",
  );
  expect(hasAttribute(remembered.cookies[0]!, "Max-Age=604800")).toBe(true);
  expect(hasAttribute(remembered.cookies[0]!, "Path=/")).toBe(true);
  expect(hasAttribute(remembered.cookies[0]!, "HttpOnly")).toBe(true);
  expect(hasAttribute(remembered.cookies[0]!, "SameSite=Lax")).toBe(true);
  expectRemainingNear(await latestSessionRemainingSeconds(s.db), 604800);

  const sessionOnly = await jsonSignup(s.a, s.profile, {
    name: "Remember",
    email: "remember-false@example.test",
    password,
    rememberMe: false,
  });
  expectSuccessBody(sessionOnly, "remember-false@example.test", "Remember");
  expect(sessionOnly.cookies).toHaveLength(2);
  expect(cookieParts(sessionOnly.cookies[0]!).name).toBe(
    "better-auth.session_token",
  );
  expect(cookieParts(sessionOnly.cookies[0]!).hasValue).toBe(true);
  expect(hasAttribute(sessionOnly.cookies[0]!, "Max-Age")).toBe(false);
  expect(hasAttribute(sessionOnly.cookies[0]!, "Path=/")).toBe(true);
  expect(cookieParts(sessionOnly.cookies[1]!).name).toBe(
    "better-auth.dont_remember",
  );
  expect(cookieParts(sessionOnly.cookies[1]!).hasValue).toBe(true);
  expect(hasAttribute(sessionOnly.cookies[1]!, "Max-Age")).toBe(false);
  expect(hasAttribute(sessionOnly.cookies[1]!, "Path=/")).toBe(true);
  expectRemainingNear(await latestSessionRemainingSeconds(s.db), 86400);

  const markerPair = cookieParts(sessionOnly.cookies[1]!).firstPair;
  const cleared = await jsonSignup(
    s.a,
    s.profile,
    {
      name: "Remember",
      email: "remember-clear@example.test",
      password,
      rememberMe: true,
    },
    { cookie: markerPair },
  );
  expectSuccessBody(cleared, "remember-clear@example.test", "Remember");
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

  const counts = await rowCounts(s.db);
  expect([counts.users, counts.accounts, counts.sessions]).toEqual([3, 3, 3]);
});

it(
  "matches no-auto-sign-in and generic duplicate responses",
  async () => {
    const profile: Profile = {
      ...signupProfile,
      id: "signup-no-auto",
      options: {
        ...signupProfile.options,
        emailAndPassword: {
          enabled: true,
          autoSignIn: false,
          minPasswordLength: 8,
          maxPasswordLength: 128,
          disableSignUp: false,
          requireEmailVerification: false,
        },
      },
    };
    await runPair(profile, async (s) => {
      const fixture = s.profile.fixture();
      const password = fixture.user.password;

      const first = await jsonSignup(s.a, s.profile, {
        name: "No Auto",
        email: "No.Auto@Example.Test",
        password,
      });
      expect(first.status).toBe(200);
      expect(first.contentType).toBe("application/json");
      expect(first.cookies).toEqual([]);
      const firstBody = first.body as {
        token: unknown;
        user: Record<string, unknown>;
      };
      expect(firstBody.token).toBeNull();
      assertPublicUser(firstBody.user, "no.auto@example.test", "No Auto");
      let counts = await rowCounts(s.db);
      expect([counts.users, counts.accounts, counts.sessions]).toEqual([1, 1, 0]);

      const duplicate = await jsonSignup(s.a, s.profile, {
        name: "Synthetic",
        email: "no.auto@example.test",
        password,
      });
      expect(duplicate.status).toBe(200);
      expect(duplicate.cookies).toEqual([]);
      const duplicateBody = duplicate.body as {
        token: unknown;
        user: Record<string, unknown>;
      };
      expect(duplicateBody.token).toBeNull();
      assertPublicUser(
        duplicateBody.user,
        "no.auto@example.test",
        "Synthetic",
      );
      expect(duplicateBody.user.id).not.toBe(firstBody.user.id);
      counts = await rowCounts(s.db);
      expect([counts.users, counts.accounts, counts.sessions]).toEqual([1, 1, 0]);

      const second = await jsonSignup(s.a, s.profile, {
        name: "Second",
        email: "second@example.test",
        password,
      });
      expect(second.status).toBe(200);
      expect(second.cookies).toEqual([]);
      expect((second.body as { token: unknown }).token).toBeNull();
      counts = await rowCounts(s.db);
      expect([counts.users, counts.accounts, counts.sessions]).toEqual([2, 2, 0]);

      const userOnlyEmail = "user.only@example.test";
      await s.db.query(
        `INSERT INTO "user" ("id", "name", "email", "emailVerified", "image", "createdAt", "updatedAt")
         VALUES ($1, $2, $3, false, NULL, now(), now())`,
        ["user-only-existing-id", "Existing Social", userOnlyEmail],
      );
      counts = await rowCounts(s.db);
      expect([counts.users, counts.accounts, counts.sessions]).toEqual([3, 2, 0]);
      for (const side of [s.a, s.b]) {
        const duplicateUserOnly = await jsonSignup(side, s.profile, {
          name: "Synthetic",
          email: userOnlyEmail,
          password,
        });
        expect(duplicateUserOnly.status).toBe(200);
        expect(duplicateUserOnly.cookies).toEqual([]);
        const duplicateUserOnlyBody = duplicateUserOnly.body as {
          token: unknown;
          user: Record<string, unknown>;
        };
        expect(duplicateUserOnlyBody.token).toBeNull();
        assertPublicUser(
          duplicateUserOnlyBody.user,
          userOnlyEmail,
          "Synthetic",
        );
        expect(duplicateUserOnlyBody.user.id === "user-only-existing-id").toBe(
          false,
        );
      }
      counts = await rowCounts(s.db);
      expect([counts.users, counts.accounts, counts.sessions]).toEqual([3, 2, 0]);
    });
  },
  { timeout: 240_000 },
);

it(
  "matches disabled sign-up responses",
  async () => {
    const variants: Array<{
      id: string;
      emailAndPassword: Record<string, unknown>;
    }> = [
      {
        id: "signup-disabled",
        emailAndPassword: {
          enabled: false,
          autoSignIn: true,
          minPasswordLength: 8,
          maxPasswordLength: 128,
          disableSignUp: false,
          requireEmailVerification: false,
        },
      },
      {
        id: "signup-disable-signup",
        emailAndPassword: {
          enabled: true,
          autoSignIn: true,
          minPasswordLength: 8,
          maxPasswordLength: 128,
          disableSignUp: true,
          requireEmailVerification: false,
        },
      },
    ];
    for (const variant of variants) {
      const profile: Profile = {
        ...signupProfile,
        id: variant.id,
        options: {
          ...signupProfile.options,
          emailAndPassword: variant.emailAndPassword as never,
        },
      };
      await runPair(profile, async (s) => {
        const fixture = s.profile.fixture();
        const reply = await jsonSignup(s.a, s.profile, {
          name: "Disabled",
          email: "disabled@example.test",
          password: fixture.user.password,
        });
        expectErrorBody(
          reply,
          400,
          "EMAIL_PASSWORD_SIGN_UP_DISABLED",
          "Email and password sign up is not enabled",
        );
        const counts = await rowCounts(s.db);
        expect([counts.users, counts.accounts, counts.sessions]).toEqual([
          0, 0, 0,
        ]);
      });
    }
  },
  { timeout: 240_000 },
);

it(
  "maps session creation failures to FAILED_TO_CREATE_SESSION and storage errors to empty 500",
  async () => {
    await runPair(signupProfile, async (s) => {
      const password = "Session-Failure-Pass-1";
      const suffix = randomBytes(6).toString("hex");
      const sessionTable = '"session"';
      const createNullFn = `signup_null_session_${suffix}`;
      const createNullTrg = `${createNullFn}_trg`;
      const createThrowFn = `signup_throw_session_${suffix}`;
      const createThrowTrg = `${createThrowFn}_trg`;
      try {
        await s.db.query(
          `CREATE OR REPLACE FUNCTION "${createNullFn}"() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN
             RETURN NULL;
           END
           $$`,
        );
        await s.db.query(
          `CREATE TRIGGER "${createNullTrg}" BEFORE INSERT ON ${sessionTable}
           FOR EACH ROW EXECUTE FUNCTION "${createNullFn}"()`,
        );
        for (const side of [s.a, s.b]) {
          const email = `null-session-${randomBytes(4).toString("hex")}@example.test`;
          const reply = await jsonSignup(side, s.profile, {
            name: "No Session",
            email,
            password,
          });
          expect(reply.status, JSON.stringify(reply.body)).toBe(400);
          expect(reply.contentType).toBe("application/json");
          expect(reply.cookies).toEqual([]);
          expect(reply.body).toEqual({
            message: "Failed to create session",
            code: "FAILED_TO_CREATE_SESSION",
          });
        }
        let counts = await rowCounts(s.db);
        expect([counts.users, counts.accounts, counts.sessions]).toEqual([0, 0, 0]);
        await s.db.query(
          `DROP TRIGGER IF EXISTS "${createNullTrg}" ON ${sessionTable}`,
        );
        await s.db.query(`DROP FUNCTION IF EXISTS public."${createNullFn}"()`);

        await s.db.query(
          `CREATE OR REPLACE FUNCTION "${createThrowFn}"() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN
             RAISE EXCEPTION 'synthetic session failure';
           END
           $$`,
        );
        await s.db.query(
          `CREATE TRIGGER "${createThrowTrg}" BEFORE INSERT ON ${sessionTable}
           FOR EACH ROW EXECUTE FUNCTION "${createThrowFn}"()`,
        );
        for (const side of [s.a, s.b]) {
          const email = `throw-session-${randomBytes(4).toString("hex")}@example.test`;
          const reply = await jsonSignup(side, s.profile, {
            name: "Throw Session",
            email,
            password,
          });
          expect(reply.status).toBe(500);
          expect(reply.body).toBeNull();
          expect(reply.contentType).toBeNull();
          expect(reply.cookies).toEqual([]);
        }
        counts = await rowCounts(s.db);
        expect([counts.users, counts.accounts, counts.sessions]).toEqual([0, 0, 0]);
      } finally {
        await s.db.query(`DROP TRIGGER IF EXISTS "${createNullTrg}" ON ${sessionTable}`);
        await s.db.query(`DROP TRIGGER IF EXISTS "${createThrowTrg}" ON ${sessionTable}`);
        await s.db.query(`DROP FUNCTION IF EXISTS public."${createNullFn}"()`);
        await s.db.query(`DROP FUNCTION IF EXISTS public."${createThrowFn}"()`);
      }
    });
  },
  { timeout: 240_000 },
);

it("maps matched signup profile options into Blood host TOML", () => {
  const toml = renderBloodHostConfig(signupProfile);
  expect(toml).toContain("email_and_password = true");
  expect(toml).toContain("auto_sign_in = true");
  expect(toml).toContain("min_password_length = 8");
  expect(toml).toContain("max_password_length = 128");
  expect(toml).toContain("disable_sign_up = false");
  expect(toml).toContain("require_email_verification = false");
  expect(toml).toContain("disable_origin_check = false");
  expect(toml).toContain("disable_csrf_check = false");
  expect(toml).toContain("rate_limit_enabled = false");
  expect(toml).toContain('trusted_origins = ["https://trusted.example.test"]');
});
