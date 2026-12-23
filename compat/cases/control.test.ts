import { afterAll, expect } from "vitest";
import { closeDatabaseFixture } from "../harness/database.js";
import { scenario } from "../harness/pair.js";

afterAll(async () => {
  await closeDatabaseFixture();
});

type BrowserResult =
  | { error: string | null; email: string | null }
  | { error: string | null; email: string | null; hasSession: boolean }
  | { error: string | null; success: boolean | null };

async function runSdk(
  page: import("playwright").Page,
  operation: "signUp" | "getSession" | "signOut",
  input: { origin: string; user?: { name: string; email: string; password: string } },
): Promise<BrowserResult> {
  return await page.evaluate(
    async ({ operation, origin, user }) => {
      const sdk = (
        globalThis as unknown as {
          BetterAuthCompat: {
            createAuthClient(options: { baseURL: string }): {
              signUp: { email(input: object): Promise<{ data?: any; error?: any }> };
              signOut(): Promise<{ data?: any; error?: any }>;
              getSession(): Promise<{ data?: any; error?: any }>;
            };
          };
        }
      ).BetterAuthCompat;
      const client = sdk.createAuthClient({ baseURL: origin });
      if (operation === "signUp") {
        const result = await client.signUp.email(user ?? {});
        return {
          error: result.error ? String(result.error.message ?? "error") : null,
          email: result.data?.user?.email ?? null,
        };
      }
      if (operation === "signOut") {
        const result = await client.signOut();
        return {
          error: result.error ? String(result.error.message ?? "error") : null,
          success: result.data?.success ?? null,
        };
      }
      const result = await client.getSession();
      return {
        error: result.error ? String(result.error.message ?? "error") : null,
        email: result.data?.user?.email ?? null,
        hasSession: Boolean(result.data?.session),
      };
    },
    { operation, origin: input.origin, user: input.user },
  );
}

scenario("keeps a browser session across peer switches", async (s) => {
  expect(s.profile.id).toBe("default");
  expect(new URL(s.page.url()).origin).toBe(s.profile.origin);
  expect(await s.page.context().cookies()).toEqual([]);
  const fixture = s.profile.fixture();

  const beforeSignUp = s.requests.length;
  await s.route(s.a);
  const registered = await runSdk(s.page, "signUp", {
    origin: s.profile.origin,
    user: fixture.user,
  });
  expect(registered).toEqual({ error: null, email: fixture.user.email });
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
  });
  expect(session).toEqual({
    error: null,
    email: fixture.user.email,
    hasSession: true,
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
  });
  expect(signedOut).toEqual({ error: null, success: true });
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
  });
  expect(after).toEqual({
    error: null,
    email: null,
    hasSession: false,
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
  expect(await s.page.context().cookies()).toEqual([]);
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
  const signUp = await s.a.post("/sign-up/email", {
    name: fixture.user.name,
    email: fixture.user.email,
    password: fixture.user.password,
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
  const signOut = await s.a.post("/sign-out", {});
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
