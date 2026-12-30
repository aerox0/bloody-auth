import { afterAll, expect, it } from "bun:test";
import { runSdk } from "../harness/browser.js";
import { closeDatabaseFixture } from "../harness/database.js";
import { runPair, scenario } from "../harness/pair.js";
import { defaultProfile } from "../profiles/default.js";

afterAll(async () => {
  await closeDatabaseFixture();
});

scenario("keeps a browser session across peer switches", async (s) => {
  expect(s.profile.id).toBe("default");
  expect(new URL(s.page.url()).origin).toBe(s.profile.origin);
  expect((await s.page.context().cookies()).length).toBe(0);
  const fixture = s.profile.fixture();

  const beforeSignUp = s.requests.length;
  await s.route(s.a);
  const registered = await runSdk(s.page, "signUp", {
    origin: s.profile.origin,
    basePath: s.profile.basePath,
    user: fixture.user,
  });
  expect(registered).toMatchObject({
    error: null,
    email: fixture.user.email,
  });
  expect(s.requests.slice(beforeSignUp)).toEqual([
    expect.objectContaining({
      side: "a",
      method: "POST",
      path: "/api/auth/sign-up/email",
    }),
  ]);

  const cookies = await s.page.context().cookies(s.profile.origin);
  expect(
    cookies.some(
      (cookie) => cookie.name.includes("session_token") && cookie.value.length > 0,
    ),
  ).toBe(true);
  const sessions = await s.db.query<{ count: number }>(
    'SELECT count(*)::int AS count FROM "session"',
  );
  expect(sessions.rows).toEqual([{ count: 1 }]);

  const beforeRead = s.requests.length;
  await s.route(s.b);
  const session = await runSdk(s.page, "getSession", {
    origin: s.profile.origin,
    basePath: s.profile.basePath,
  });
  expect(session).toEqual({
    error: null,
    email: fixture.user.email,
    hasSession: true,
    success: null,
  });
  expect(s.requests.slice(beforeRead)).toEqual([
    expect.objectContaining({
      side: "b",
      method: "GET",
      path: "/api/auth/get-session",
    }),
  ]);

  const beforeSignOut = s.requests.length;
  await s.route(s.a);
  const signedOut = await runSdk(s.page, "signOut", {
    origin: s.profile.origin,
    basePath: s.profile.basePath,
  });
  expect(signedOut).toEqual({
    error: null,
    email: null,
    hasSession: false,
    success: true,
  });
  expect(s.requests.slice(beforeSignOut)).toEqual([
    expect.objectContaining({
      side: "a",
      method: "POST",
      path: "/api/auth/sign-out",
    }),
  ]);

  const beforeFinalRead = s.requests.length;
  await s.route(s.b);
  const after = await runSdk(s.page, "getSession", {
    origin: s.profile.origin,
    basePath: s.profile.basePath,
  });
  expect(after).toEqual({
    error: null,
    email: null,
    hasSession: false,
    success: null,
  });
  expect(s.requests.slice(beforeFinalRead)).toEqual([
    expect.objectContaining({
      side: "b",
      method: "GET",
      path: "/api/auth/get-session",
    }),
  ]);
});

scenario("starts each browser scenario with a fresh context", async (s) => {
  expect(new URL(s.page.url()).origin).toBe(s.profile.origin);
  expect((await s.page.context().cookies()).length).toBe(0);
  expect(s.requests).toEqual([]);
});

scenario("routes HTTP sides to named peers with one cookie jar", async (s) => {
  const fixture = s.profile.fixture();
  expect(await s.a.direct("fixture.tables", {})).toEqual([
    "account",
    "session",
    "user",
    "verification",
  ]);

  const beforeSignUp = s.requests.length;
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
  expect(signUp.headers.getSetCookie().length).toBeGreaterThan(0);
  const signUpBody = (await signUp.json()) as { user?: { email?: string } };
  expect(signUpBody.user?.email).toBe(fixture.user.email);
  expect(s.requests.slice(beforeSignUp)).toEqual([
    expect.objectContaining({
      side: "a",
      method: "POST",
      path: "/api/auth/sign-up/email",
    }),
  ]);

  const beforeRead = s.requests.length;
  const sessionResponse = await s.b.get("/get-session");
  expect(sessionResponse.status).toBe(200);
  const sessionBody = (await sessionResponse.json()) as {
    user?: { email?: string };
  } | null;
  expect(sessionBody?.user?.email).toBe(fixture.user.email);
  expect(s.requests.slice(beforeRead)).toEqual([
    expect.objectContaining({
      side: "b",
      method: "GET",
      path: "/api/auth/get-session",
    }),
  ]);

  const beforeSignOut = s.requests.length;
  const signOut = await s.a.request("/sign-out", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: s.profile.origin,
    },
    body: "{}",
  });
  expect(signOut.status).toBe(200);
  expect(s.requests.slice(beforeSignOut)).toEqual([
    expect.objectContaining({
      side: "a",
      method: "POST",
      path: "/api/auth/sign-out",
    }),
  ]);

  const beforeFinalRead = s.requests.length;
  const after = await s.b.get("/get-session");
  expect(after.status).toBe(200);
  expect(await after.json()).toBeNull();
  expect(s.requests.slice(beforeFinalRead)).toEqual([
    expect.objectContaining({
      side: "b",
      method: "GET",
      path: "/api/auth/get-session",
    }),
  ]);
});

it(
  "runs concurrent pairs with the same profile on isolated ephemeral origins",
  async () => {
    const origins: string[] = [];
    const run = async (label: string) => {
      await runPair(defaultProfile, async (s) => {
        origins.push(s.profile.origin);
        expect(new URL(s.page.url()).origin).toBe(s.profile.origin);
        expect(s.profile.origin).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);
        expect(s.profile.origin).not.toBe(defaultProfile.origin);
        const fixture = s.profile.fixture();
        const before = s.requests.length;
        const response = await s.a.request("/sign-up/email", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: s.profile.origin,
          },
          body: JSON.stringify({
            name: `${fixture.user.name} ${label}`,
            email: fixture.user.email,
            password: fixture.user.password,
          }),
        });
        expect(response.status).toBe(200);
        expect(s.requests.slice(before)).toEqual([
          expect.objectContaining({
            side: "a",
            method: "POST",
            path: "/api/auth/sign-up/email",
          }),
        ]);
        const tables = await s.b.direct("fixture.tables", {});
        expect(tables).toEqual([
          "account",
          "session",
          "user",
          "verification",
        ]);
      });
    };
    await Promise.all([run("one"), run("two")]);
    const expectedOrigins =
      process.env.BLOODY_PAIR_MODE === "control" ? 2 : 2 * 7;
    expect(origins).toHaveLength(expectedOrigins);
    expect(new Set(origins).size).toBe(expectedOrigins);
  },
  { timeout: 120_000 },
);

it(
  "runs the browser SDK against a non-default mount",
  async () => {
    const profile = {
      ...defaultProfile,
      id: "control-custom-mount",
      basePath: "/custom/auth",
    };
    await runPair(profile, async (s) => {
      expect(s.profile.basePath).toBe("/custom/auth");
      expect(s.profile.origin).not.toBe(defaultProfile.origin);
      const fixture = s.profile.fixture();
      const beforeSignUp = s.requests.length;
      await s.route(s.a);
      const registered = await runSdk(s.page, "signUp", {
        origin: s.profile.origin,
        basePath: s.profile.basePath,
        user: fixture.user,
      });
      expect(registered).toMatchObject({
        error: null,
        email: fixture.user.email,
      });
      expect(s.requests.slice(beforeSignUp)).toEqual([
        expect.objectContaining({
          side: "a",
          method: "POST",
          path: "/custom/auth/sign-up/email",
        }),
      ]);

      const beforeRead = s.requests.length;
      await s.route(s.b);
      const session = await runSdk(s.page, "getSession", {
        origin: s.profile.origin,
        basePath: s.profile.basePath,
      });
      expect(session).toEqual({
        error: null,
        email: fixture.user.email,
        hasSession: true,
        success: null,
      });
      expect(s.requests.slice(beforeRead)).toEqual([
        expect.objectContaining({
          side: "b",
          method: "GET",
          path: "/custom/auth/get-session",
        }),
      ]);
    });
  },
  { timeout: 120_000 },
);

it(
  "preserves configured additional trusted origins in the reference worker",
  async () => {
    const extraOrigin = "https://extra-origin.example.test";
    const profile = {
      ...defaultProfile,
      id: "control-trusted-origins",
      options: {
        ...defaultProfile.options,
        trustedOrigins: [extraOrigin, defaultProfile.origin, extraOrigin],
      },
    };
    await runPair(profile, async (s) => {
      const fixture = s.profile.fixture();
      const response = await s.a.request("/sign-up/email", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: extraOrigin,
        },
        body: JSON.stringify({
          name: fixture.user.name,
          email: fixture.user.email,
          password: fixture.user.password,
        }),
      });
      expect(response.status).toBe(200);
      const body = (await response.json()) as {
        user?: { email?: string };
      };
      expect(body.user?.email).toBe(fixture.user.email);
    });
  },
  { timeout: 120_000 },
);
