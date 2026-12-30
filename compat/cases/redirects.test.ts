import { spawn } from "node:child_process";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import { startGithubPeer, type GithubPeer } from "../harness/github-peer.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import { record } from "../harness/trace.js";
import { ensureBloodHosts } from "../harness/probes.js";
import { referenceProfile, withOrigin } from "../harness/profile.js";
import {
  REDIRECTS_GITHUB_ENV,
  REDIRECTS_PROXY_SECRET,
  REDIRECTS_PROXY_SECRET_ENV,
  REDIRECTS_PROXY_SECRETS,
  REDIRECTS_PROXY_SECRETS_ENV,
  REDIRECTS_TRUST_ROOTS_ENV,
  redirectsCookieStateProfile,
  redirectsDisabledProfile,
  redirectsPopupBearerProfile,
  redirectsPopupCookieProfile,
  redirectsPopupFailureProfile,
  redirectsPopupOnlyProfile,
  redirectsProfile,
  redirectsProxyFallbackProfile,
  redirectsProxyOnlyProfile,
  redirectsProxyRequestOriginProfile,
  redirectsProxySecretEnvProfile,
  redirectsProxySecretProfile,
  redirectsProxySecretsProfile,
  redirectsSameOriginProfile,
} from "../profiles/redirects.js";

const CLIENT_ID = "synthetic-redirects-github-client-id";
const CLIENT_SECRET = "synthetic-redirects-github-client-secret";

let peer: GithubPeer | null = null;

beforeAll(async () => {
  peer = await startGithubPeer({
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
  });
  process.env[REDIRECTS_TRUST_ROOTS_ENV] = peer.caPath;
  process.env[REDIRECTS_GITHUB_ENV.clientId] = CLIENT_ID;
  process.env[REDIRECTS_GITHUB_ENV.clientSecret] = CLIENT_SECRET;
  process.env[REDIRECTS_GITHUB_ENV.authorizeUrl] = peer.authorizeUrl;
  process.env[REDIRECTS_GITHUB_ENV.tokenUrl] = peer.tokenUrl;
  process.env[REDIRECTS_GITHUB_ENV.userUrl] = peer.userUrl;
  process.env[REDIRECTS_GITHUB_ENV.emailsUrl] = peer.emailsUrl;
  process.env[REDIRECTS_PROXY_SECRET_ENV] = REDIRECTS_PROXY_SECRET;
  process.env[REDIRECTS_PROXY_SECRETS_ENV] = REDIRECTS_PROXY_SECRETS;
});

afterAll(async () => {
  const errors: unknown[] = [];
  for (const key of Object.values(REDIRECTS_GITHUB_ENV)) {
    delete process.env[key];
  }
  delete process.env[REDIRECTS_TRUST_ROOTS_ENV];
  delete process.env[REDIRECTS_PROXY_SECRET_ENV];
  delete process.env[REDIRECTS_PROXY_SECRETS_ENV];
  for (const close of [() => peer?.close(), () => closeDatabaseFixture()]) {
    try {
      await close();
    } catch (error) {
      errors.push(error);
    }
  }
  if (errors.length > 0) throw errors[0];
});

function requirePeer(): GithubPeer {
  if (!peer) throw new Error("redirects github peer is not started");
  return peer;
}

async function clearTables(s: Pair): Promise<void> {
  await s.db.query(
    'TRUNCATE "public"."account", "public"."user", "public"."session", "public"."verification" CASCADE',
  );
}

function sideEmitsEffectsForRedirects(s: Pair, side: Side): boolean {
  const label = side === s.a ? "a" : "b";
  const kind = label === "a" ? s.pairing.a : s.pairing.b;
  return !(kind === "blood" && s.pairing.bloodMode === "standalone");
}

async function postJson(
  side: Side,
  origin: string,
  path: string,
  body: object,
  headers: Record<string, string> = {},
): Promise<Response> {
  return await side.request(path, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin,
      ...headers,
    },
    body: JSON.stringify(body),
  });
}

function previewOrigin(s: Pair): string {
  const parsed = new URL(s.profile.origin);
  return `http://localhost:${parsed.port}`;
}

function locationError(response: Response): string | null {
  const location = response.headers.get("location") ?? "";
  try {
    return new URL(location, "http://placeholder.test").searchParams.get("error");
  } catch {
    return null;
  }
}

function setCookieValues(response: Response): string[] {
  return response.headers.getSetCookie();
}

function relativeAuthPath(location: string, basePath: string): string {
  const parsed = new URL(location);
  const path = parsed.pathname.startsWith(basePath)
    ? parsed.pathname.slice(basePath.length)
    : parsed.pathname;
  return `${path}${parsed.search}`;
}

async function popupStartRaw(
  side: Side,
  params: Record<string, string>,
): Promise<Response> {
  const query = new URLSearchParams(params).toString();
  return await side.request(`/oauth-popup/start?${query}`, {
    method: "GET",
    credentials: "omit",
  });
}

function cookieHeaderFromResponse(
  response: Response,
  options: {
    omit?: string[];
    tamper?: Record<string, string>;
    extra?: Record<string, string>;
  } = {},
): string {
  const pairs: string[] = [];
  for (const header of response.headers.getSetCookie()) {
    const first = header.split(";")[0] ?? "";
    const eq = first.indexOf("=");
    const name = first.slice(0, eq);
    let value = first.slice(eq + 1);
    if (options.omit?.includes(name)) continue;
    if (options.tamper && Object.prototype.hasOwnProperty.call(options.tamper, name)) {
      value = options.tamper[name]!;
    }
    pairs.push(`${name}=${value}`);
  }
  for (const [name, value] of Object.entries(options.extra ?? {})) {
    pairs.push(`${name}=${value}`);
  }
  return pairs.join("; ");
}

function signedCookieValue(value: string, secret: string): string {
  const signature = createHmac("sha256", secret).update(value).digest("base64");
  return encodeURIComponent(`${value}.${signature}`);
}

function popupDataFromHtml(body: string): Record<string, any> {
  const match = body.match(
    /<script type="application\/json" id="better-auth-oauth-popup">([\s\S]*?)<\/script>/,
  );
  if (!match?.[1]) throw new Error("completion data element missing");
  return JSON.parse(match[1]) as Record<string, any>;
}

function completionScriptFromHtml(body: string): string {
  const match = body.match(
    /<script type="application\/json" id="better-auth-oauth-popup">[\s\S]*?<\/script>\n<script>([\s\S]*?)<\/script>/,
  );
  if (!match?.[1]) throw new Error("completion script missing");
  return match[1];
}

async function startProxyFlow(
  s: Pair,
  callbackURL?: string,
): Promise<{
  startResponse: Response;
  startBody: { url?: string; redirect?: boolean };
  providerUrl: URL;
  packageState: string;
  authorization: ReturnType<GithubPeer["authorizeFromUrl"]>;
  productionCallback: Response;
  proxyLocation: string;
  proxyUrl: URL;
  callbackParam: string;
  profileParam: string;
}> {
  const githubPeer = requirePeer();
  const targetCallback = callbackURL ?? `${previewOrigin(s)}/done`;
  const startResponse = await postJson(s.a, s.profile.origin, "/sign-in/social", {
    provider: "github",
    callbackURL: targetCallback,
    disableRedirect: true,
  });
  const startBody = (await startResponse.json()) as {
    url?: string;
    redirect?: boolean;
  };
  if (startResponse.status !== 200 || typeof startBody.url !== "string") {
    throw new Error(
      `proxy start failed: ${startResponse.status} ${JSON.stringify(startBody)}`,
    );
  }
  const providerUrl = new URL(startBody.url);
  const packageState = providerUrl.searchParams.get("state") ?? "";
  const authorization = githubPeer.authorizeFromUrl(startBody.url);
  const productionCallback = await s.b.get(
    `/callback/github?code=${encodeURIComponent(authorization.code)}&state=${encodeURIComponent(authorization.state)}`,
  );
  const proxyLocation = productionCallback.headers.get("location") ?? "";
  let proxyUrl: URL;
  try {
    proxyUrl = new URL(proxyLocation);
  } catch {
    throw new Error(
      `proxy callback did not redirect: ${productionCallback.status} ${proxyLocation}`,
    );
  }
  return {
    startResponse,
    startBody,
    providerUrl,
    packageState,
    authorization,
    productionCallback,
    proxyLocation,
    proxyUrl,
    callbackParam: proxyUrl.searchParams.get("callbackURL") ?? "",
    profileParam: proxyUrl.searchParams.get("profile") ?? "",
  };
}

async function craftProxyPayload(
  side: Side,
  payload: Record<string, unknown>,
): Promise<string> {
  return (await side.direct("sealPurpose", {
    purpose: "oauth-proxy-profile",
    plain: JSON.stringify(payload),
  })) as string;
}

function baseProxyPayload(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    userInfo: {
      id: "123",
      email: "octocat@example.test",
      name: "The Octocat",
      emailVerified: true,
    },
    account: {
      providerId: "github",
      accountId: "123",
      accessToken: "test",
    },
    state: "test-state",
    callbackURL: "/dashboard",
    timestamp: Date.now(),
    ...overrides,
  };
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

async function rawProxyRequest(
  s: Pair,
  host: string,
  method: string,
  path: string,
  body: object,
  options: { cookie?: string; side?: "a" | "b" } = {},
): Promise<{
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}> {
  const target = new URL(s.profile.origin);
  const side = options.side ?? "a";
  const payload = JSON.stringify(body);
  return await new Promise((resolve, reject) => {
    const headers: Record<string, string | number> = {
      Host: host,
      Origin: s.profile.origin,
      "Content-Type": "application/json",
      "Content-Length": Buffer.byteLength(payload),
    };
    if (options.cookie !== undefined) headers.Cookie = options.cookie;
    const req = httpRequest(
      {
        hostname: target.hostname,
        port: Number(target.port),
        method,
        path: `${s.profile.basePath}${path}?__bloody_test_peer=${side}`,
        headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("error", reject);
    req.end(payload);
  });
}

async function rawProxySignIn(
  s: Pair,
  host: string,
): Promise<{
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}> {
  return await rawProxyRequest(
    s,
    host,
    "POST",
    "/sign-in/social",
    { provider: "github", callbackURL: "/done", disableRedirect: true },
  );
}

async function installResponseCookies(
  page: import("playwright").Page,
  origin: string,
  response: Response,
): Promise<void> {
  const cookies = response.headers.getSetCookie().map((header) => {
    const parts = header.split(";").map((part) => part.trim());
    const first = parts[0] ?? "";
    const eq = first.indexOf("=");
    const name = first.slice(0, eq);
    const value = first.slice(eq + 1);
    let httpOnly = false;
    let secure = false;
    let sameSite: "Strict" | "Lax" | "None" = "Lax";
    let path = "/";
    let maxAge: number | undefined;
    for (const part of parts.slice(1)) {
      const [rawKey, ...rest] = part.split("=");
      const key = (rawKey ?? "").toLowerCase();
      const attr = rest.join("=");
      if (key === "httponly") httpOnly = true;
      else if (key === "secure") secure = true;
      else if (key === "path" && attr) path = attr;
      else if (key === "max-age" && attr) maxAge = Number(attr);
      else if (key === "samesite") {
        const lower = attr.toLowerCase();
        if (lower === "strict") sameSite = "Strict";
        else if (lower === "none") sameSite = "None";
        else sameSite = "Lax";
      }
    }
    void path;
    return {
      name,
      value,
      url: origin,
      httpOnly,
      secure,
      sameSite,
      ...(maxAge !== undefined && maxAge >= 0
        ? { expires: Math.floor(Date.now() / 1000) + maxAge }
        : {}),
    };
  });
  await page.context().addCookies(cookies);
}

it("redirects popup bearer warning and DB state-generation failure", async () => {
  await runPair(redirectsProfile, async (s) => {
    {
    const githubPeer = requirePeer();
    githubPeer.reset();
    await clearTables(s);
    const emits = sideEmitsEffectsForRedirects(s, s.a);
    const completePopup = async (nonce: string) => {
      const start = await popupStartRaw(s.a, {
        provider: "github",
        popupOrigin: s.profile.origin,
        popupNonce: nonce,
      });
      expect(start.status).toBe(302);
      const auth = githubPeer.authorizeFromUrl(start.headers.get("location") ?? "");
      const callback = await s.a.request(
        `/callback/github?code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(auth.state)}`,
        {
          method: "GET",
          credentials: "omit",
          headers: { cookie: cookieHeaderFromResponse(start) },
        },
      );
      expect(callback.status).toBe(200);
      const data = popupDataFromHtml(await callback.text());
      expect(data.nonce).toBe(nonce);
      expect(typeof data.token).toBe("string");
      return data;
    };
    const first = await completePopup("n-warn-1");
    const waitForWarning = async (expected: number) => {
      const deadline = Date.now() + 3000;
      let count = 0;
      let hooks: Array<{ name: string; data?: unknown }> = [];
      while (Date.now() <= deadline) {
        const trace = await record(s);
        hooks = trace.effects.hooks.filter(
          (hook) => hook.peer === "a" && hook.name === "oauthPopup.missingBearer",
        );
        count = hooks.length;
        if (count >= expected) break;
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
      return { count, hooks };
    };
    if (emits) {
      const firstWarning = await waitForWarning(1);
      expect(firstWarning.count).toBe(1);
      const data = firstWarning.hooks[0]!.data as
        | { warning?: string; message?: string }
        | undefined;
      expect(data?.warning).toBe("missing_bearer");
      expect(JSON.stringify(data)).not.toContain(String(first.token));
      const second = await completePopup("n-warn-2");
      expect(typeof second.token).toBe("string");
      await new Promise((resolve) => setTimeout(resolve, 150));
      const afterSecond = await waitForWarning(1);
      expect(afterSecond.count).toBe(1);
    } else {
      const second = await completePopup("n-warn-2");
      expect(typeof second.token).toBe("string");
      const trace = await record(s);
      expect(
        trace.effects.hooks.filter(
          (hook) => hook.peer === "a" && hook.name === "oauthPopup.missingBearer",
        ),
      ).toHaveLength(0);
    }
    }
    {
    requirePeer().reset();
    await clearTables(s);
    const suffix = randomBytes(6).toString("hex");
    const fn = `redirects_fail_verification_insert_${suffix}`;
    const trg = `redirects_fail_verification_trg_${suffix}`;
    await s.db.query(
      `CREATE OR REPLACE FUNCTION public."${fn}"() RETURNS trigger LANGUAGE plpgsql AS $$
       BEGIN
         RAISE EXCEPTION 'injected verification insert failure';
       END
       $$`,
    );
    await s.db.query(
      `CREATE TRIGGER "${trg}" BEFORE INSERT ON "public"."verification"
       FOR EACH ROW EXECUTE FUNCTION public."${fn}"()`,
    );
    let start: Response;
    try {
      start = await popupStartRaw(s.a, {
        provider: "github",
        popupOrigin: s.profile.origin,
        popupNonce: "n-db-state-fail",
      });
    } finally {
      await s.db
        .query(`DROP TRIGGER IF EXISTS "${trg}" ON "public"."verification"`)
        .catch(() => {});
      await s.db
        .query(`DROP FUNCTION IF EXISTS public."${fn}"()`)
        .catch(() => {});
    }
    expect(start.status).toBe(200);
    expect(start.headers.get("content-type")).toBe("text/html; charset=utf-8");
    const data = popupDataFromHtml(await start.text());
    expect(data.nonce).toBe("n-db-state-fail");
    expect(data.error).toEqual({
      code: "popup_sign_in_failed",
      description: "Failed to start the OAuth flow.",
    });
    const cookies = start.headers.getSetCookie();
    expect(cookies.some((cookie) => cookie.startsWith("better-auth.state="))).toBe(
      true,
    );
    expect(
      cookies.some((cookie) => cookie.startsWith("better-auth.oauth_popup=")),
    ).toBe(false);
    }
  });
}, { timeout: 600_000 });

it("redirects popup bearer feature suppresses missing-bearer warning", async () => {
  await runPair(redirectsPopupBearerProfile, async (s) => {
    const githubPeer = requirePeer();
    githubPeer.reset();
    await clearTables(s);
    const start = await popupStartRaw(s.a, {
      provider: "github",
      popupOrigin: s.profile.origin,
      popupNonce: "n-bearer",
    });
    expect(start.status).toBe(302);
    const auth = githubPeer.authorizeFromUrl(start.headers.get("location") ?? "");
    const callback = await s.a.request(
      `/callback/github?code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(auth.state)}`,
      {
        method: "GET",
        credentials: "omit",
        headers: { cookie: cookieHeaderFromResponse(start) },
      },
    );
    expect(callback.status).toBe(200);
    const data = popupDataFromHtml(await callback.text());
    expect(data.nonce).toBe("n-bearer");
    expect(typeof data.token).toBe("string");
    expect(callback.headers.get("set-auth-token")).toBe(data.token);
    await new Promise((resolve) => setTimeout(resolve, 150));
    const trace = await record(s);
    expect(
      trace.effects.hooks.filter(
        (hook) => hook.peer === "a" && hook.name === "oauthPopup.missingBearer",
      ),
    ).toHaveLength(0);
  });
}, { timeout: 600_000 });

it("redirects proxy link-session DB error propagates as empty 500", async () => {
  await runPair(redirectsProfile, async (s) => {
    const githubPeer = requirePeer();
    githubPeer.reset();
    await clearTables(s);
    const email = `link-fault-${randomBytes(4).toString("hex")}@example.test`;
    const password = "synthetic-pass-12345";
    const signup = await postJson(s.a, s.profile.origin, "/sign-up/email", {
      name: "Link Fault",
      email,
      password,
    });
    expect(signup.status).toBe(200);
    const signin = await postJson(s.a, s.profile.origin, "/sign-in/email", {
      email,
      password,
    });
    expect(signin.status).toBe(200);
    const sessionCookie = signin.headers
      .getSetCookie()
      .find((cookie) => cookie.startsWith("better-auth.session_token="))!
      .split(";")[0]!;
    const linkStart = await postJson(
      s.a,
      s.profile.origin,
      "/link-social",
      { provider: "github", callbackURL: "/settings" },
      { cookie: sessionCookie },
    );
    expect(linkStart.status).toBe(200);
    const linkBody = (await linkStart.json()) as { url?: string };
    const linkAuth = githubPeer.authorizeFromUrl(linkBody.url!);
    const production = await s.b.get(
      `/callback/github?code=${encodeURIComponent(linkAuth.code)}&state=${encodeURIComponent(linkAuth.state)}`,
    );
    expect(production.status).toBe(302);
    const proxyLocation = production.headers.get("location") ?? "";
    expect(proxyLocation).toContain("/callback/github/oauth-proxy?");
    const completion = await withRenamedPublicTable(s, "session", () =>
      s.a.get(relativeAuthPath(proxyLocation, s.profile.basePath)),
    );
    expect(completion.status).toBe(500);
    expect(completion.headers.get("location")).toBeNull();
    expect(await completion.text()).toBe("");
    const accounts = await s.db.query(
      'SELECT id FROM "public"."account" WHERE "providerId" = $1',
      ["github"],
    );
    expect(accounts.rows).toHaveLength(0);
  });
}, { timeout: 600_000 });

scenario("redirects", async (s) => {
  const githubPeer = requirePeer();
  const preview = previewOrigin(s);
  const startPopup = async (nonce: string, callbackURL = "/dashboard") => {
    const startResponse = await popupStartRaw(s.a, {
      provider: "github",
      popupOrigin: s.profile.origin,
      popupNonce: nonce,
      callbackURL,
    });
    expect(startResponse.status).toBe(302);
    const providerUrl = startResponse.headers.get("location") ?? "";
    expect(providerUrl).toBeTruthy();
    const state = new URL(providerUrl).searchParams.get("state") ?? "";
    const authorization = githubPeer.authorizeFromUrl(providerUrl);
    const callbackPath = `/callback/github?code=${encodeURIComponent(authorization.code)}&state=${encodeURIComponent(authorization.state)}`;
    return { startResponse, providerUrl, state, authorization, callbackPath };
  };

  // 1. Trusted popup opener: begin on A, complete on B as `page`.
  githubPeer.reset();
  await clearTables(s);
  await s.page.context().clearCookies();
  const first = await startPopup("n1");
  await installResponseCookies(s.page, s.profile.origin, first.startResponse);
  await s.route(s.b);
  const navigation = await s.page.goto(first.authorization.location);
  if (!navigation) throw new Error("popup navigation did not return a response");
  const responseHeaders = new Headers();
  for (const [name, value] of Object.entries(await navigation.allHeaders())) {
    if (name.toLowerCase() === "set-cookie") {
      for (const cookie of value.split("\n")) responseHeaders.append(name, cookie);
    } else {
      responseHeaders.set(name, value);
    }
  }
  const page = new Response(await navigation.body(), {
    status: navigation.status(),
    headers: responseHeaders,
  });
  expect(page.headers.get("cache-control")).toBe("no-store")
  expect((await s.a.get("/oauth-popup/start?provider=github&popupOrigin=https%3A%2F%2Fforeign.test")).status).toBe(403)
  expect(page.status).toBe(200);
  expect(page.headers.get("content-type")).toBe("text/html; charset=utf-8");
  expect(page.headers.get("pragma")).toBe("no-cache");
  const csp = page.headers.get("content-security-policy") ?? "";
  expect(csp).toContain("default-src 'none'");
  expect(csp).toContain("base-uri 'none'");
  expect(csp).toContain("script-src 'sha256-");
  const pageText = await page.text();
  expect(pageText).toContain("better-auth-oauth-popup");
  expect(pageText).toContain("postMessage");
  const script = completionScriptFromHtml(pageText);
  const scriptHash = `sha256-${createHash("sha256").update(script).digest("base64")}`;
  expect(csp).toBe(`default-src 'none'; script-src '${scriptHash}'; base-uri 'none'`);
  const data = popupDataFromHtml(pageText);
  expect(data.type).toBe("better-auth:oauth-popup");
  expect(data.targetOrigin).toBe(s.profile.origin);
  expect(data.nonce).toBe("n1");
  expect(data.redirectTo).toBe("/dashboard");
  expect(typeof data.token).toBe("string");
  expect(data.error).toBeUndefined();
  const pageCookies = page.headers.getSetCookie();
  expect(pageCookies.some((cookie) => cookie.startsWith("better-auth.session_token="))).toBe(true);
  expect(pageCookies.some((cookie) => cookie.startsWith("better-auth.session_data="))).toBe(true);
  expect(
    pageCookies.some(
      (cookie) => cookie.startsWith("better-auth.oauth_popup=;") && /max-age=0/i.test(cookie),
    ),
  ).toBe(true);
  const rawSessionCookie = pageCookies.find((cookie) =>
    cookie.startsWith("better-auth.session_token="),
  )!;
  const rawSessionValue = rawSessionCookie.slice(
    "better-auth.session_token=".length,
    rawSessionCookie.indexOf(";"),
  );
  expect(decodeURIComponent(rawSessionValue)).toBe(data.token);

  // 2. Start-stage failures, CSP/escaping, validation and additionalData.
  const hostileNonce = "</script>\u2028\u2029&<>";
  const unknown = await popupStartRaw(s.a, {
    provider: "nope",
    popupOrigin: s.profile.origin,
    popupNonce: hostileNonce,
  });
  expect(unknown.status).toBe(200);
  expect(unknown.headers.get("cache-control")).toBe("no-store");
  expect(unknown.headers.get("pragma")).toBe("no-cache");
  expect(unknown.headers.get("content-type")).toBe("text/html; charset=utf-8");
  expect(unknown.headers.get("content-security-policy")).toBe(csp);
  const unknownText = await unknown.text();
  const unknownMatch = unknownText.match(
    /<script type="application\/json" id="better-auth-oauth-popup">([\s\S]*?)<\/script>/,
  );
  expect(unknownMatch).not.toBeNull();
  const unknownJson = unknownMatch![1]!;
  expect(unknownJson).toContain("\\u003c/script>");
  expect(unknownJson).toContain("\\u2028");
  expect(unknownJson).toContain("\\u2029");
  expect(unknownJson).not.toContain("</script>");
  const unknownData = popupDataFromHtml(unknownText);
  expect(unknownData.nonce).toBe(hostileNonce);
  expect(unknownData.error.code).toBe("provider_not_found");
  expect(unknownData.error.description).toBe("Unknown provider: nope");

  for (const [param, code] of [
    ["callbackURL", "invalid_callback_url"],
    ["errorCallbackURL", "invalid_error_callback_url"],
    ["newUserCallbackURL", "invalid_new_user_callback_url"],
  ] as const) {
    const rejected = await popupStartRaw(s.a, {
      provider: "github",
      popupOrigin: s.profile.origin,
      popupNonce: "n-bad",
      [param]: "https://evil.example.test/return",
    });
    expect(rejected.status, param).toBe(200);
    const rejectedData = popupDataFromHtml(await rejected.text());
    expect(rejectedData.nonce, param).toBe("n-bad");
    expect(rejectedData.error.code, param).toBe(code);
    expect(rejectedData.error.description, param).toBe(
      "Untrusted URL: https://evil.example.test/return",
    );
  }
  const missingQuery = await popupStartRaw(s.a, {
    popupOrigin: s.profile.origin,
  });
  expect(missingQuery.status).toBe(400);
  expect(await missingQuery.json()).toMatchObject({
    code: "VALIDATION_ERROR",
    message: expect.stringContaining("[query.provider]"),
  });
  const untrustedOrigin = await popupStartRaw(s.a, {
    provider: "github",
    popupOrigin: "https://evil.example.test",
  });
  expect(untrustedOrigin.status).toBe(403);
  expect(await untrustedOrigin.json()).toEqual({
    code: "INVALID_ORIGIN",
    message: "Invalid origin",
  });

  await clearTables(s);
  githubPeer.reset();
  const additional = await popupStartRaw(s.a, {
    provider: "github",
    popupOrigin: s.profile.origin,
    popupNonce: "n-data",
    callbackURL: "/dashboard",
    additionalData: JSON.stringify({
      link: { email: "victim@example.test", userId: "victim" },
      serverContext: { admin: true },
      callbackURL: "https://evil.example.test",
      tenant: "acme",
    }),
  });
  expect(additional.status).toBe(302);
  const additionalState = new URL(
    additional.headers.get("location") ?? "",
  ).searchParams.get("state");
  expect(additionalState).toBeTruthy();
  const verification = await s.db.query(
    'SELECT value FROM "public"."verification" WHERE identifier = $1',
    [`auth-state:${additionalState}`],
  );
  expect(verification.rows).toHaveLength(1);
  const storedState = JSON.parse(verification.rows[0].value as string) as Record<
    string,
    unknown
  >;
  expect(storedState.tenant).toBe("acme");
  expect(storedState.link).toBeUndefined();
  expect(storedState.serverContext).toBeUndefined();
  expect(storedState.callbackURL).toBe("/dashboard");

  for (const [rawAdditional, expectedEntries] of [
    [JSON.stringify(["alpha", "beta"]), { "0": "alpha", "1": "beta" }],
    [JSON.stringify("xy"), { "0": "x", "1": "y" }],
    [JSON.stringify(42), {}],
    ["null", {}],
  ] as const) {
    await clearTables(s);
    githubPeer.reset();
    const parityStart = await popupStartRaw(s.a, {
      provider: "github",
      popupOrigin: s.profile.origin,
      popupNonce: "n-data-shape",
      callbackURL: "/dashboard",
      additionalData: rawAdditional,
    });
    expect(parityStart.status, rawAdditional).toBe(302);
    const parityState = new URL(
      parityStart.headers.get("location") ?? "",
    ).searchParams.get("state");
    const parityRows = await s.db.query(
      'SELECT value FROM "public"."verification" WHERE identifier = $1',
      [`auth-state:${parityState}`],
    );
    expect(parityRows.rows, rawAdditional).toHaveLength(1);
    const parityStored = JSON.parse(
      parityRows.rows[0].value as string,
    ) as Record<string, unknown>;
    for (const [key, value] of Object.entries(expectedEntries)) {
      expect(parityStored[key], `${rawAdditional}:${key}`).toBe(value);
    }
    if (Object.keys(expectedEntries).length === 0) {
      expect(parityStored["0"], rawAdditional).toBeUndefined();
    }
  }

  await clearTables(s);
  githubPeer.reset();
  const optionsStart = await popupStartRaw(s.a, {
    provider: "github",
    popupOrigin: s.profile.origin,
    popupNonce: "n-options",
    scopes: "read:user,repo",
    requestSignUp: "true",
    errorCallbackURL: "/err",
    newUserCallbackURL: "/new",
  });
  expect(optionsStart.status).toBe(302);
  const optionsProviderUrl = optionsStart.headers.get("location") ?? "";
  const optionsState = new URL(optionsProviderUrl).searchParams.get("state") ?? "";
  expect(optionsProviderUrl).toContain("repo");
  const optionsRow = await s.db.query(
    'SELECT value FROM "public"."verification" WHERE identifier = $1',
    [`auth-state:${optionsState}`],
  );
  expect(optionsRow.rows).toHaveLength(1);
  const optionsStored = JSON.parse(optionsRow.rows[0].value as string) as Record<
    string,
    unknown
  >;
  expect(optionsStored.callbackURL).toBe(
    `${s.profile.origin}${s.profile.basePath}`,
  );
  expect(optionsStored.errorURL).toBe("/err");
  expect(optionsStored.newUserURL).toBe("/new");
  expect(optionsStored.requestSignUp).toBe(true);
  expect((optionsStored.codeVerifier as string).length).toBe(128);
  expect(
    Math.abs((optionsStored.expiresAt as number) - (Date.now() + 600_000)),
  ).toBeLessThan(60_000);

  // 3. Explicit callback marker tamper/non-popup/error handling.
  await clearTables(s);
  githubPeer.reset();
  const nonPopup = await startPopup("n-plain");
  const nonPopupCallback = await s.b.request(nonPopup.callbackPath, {
    method: "GET",
    credentials: "omit",
    headers: {
      cookie: cookieHeaderFromResponse(nonPopup.startResponse, {
        omit: ["better-auth.oauth_popup"],
      }),
    },
  });
  expect(nonPopupCallback.status).toBe(302);
  expect(nonPopupCallback.headers.get("location")).toBe("/dashboard");

  const tampered = await startPopup("n-tamper");
  const tamperedMarker = cookieHeaderFromResponse(tampered.startResponse).replace(
    /better-auth\.oauth_popup=([^;]+)/,
    "better-auth.oauth_popup=$1tampered",
  );
  const tamperedCallback = await s.b.request(tampered.callbackPath, {
    method: "GET",
    credentials: "omit",
    headers: { cookie: tamperedMarker },
  });
  expect(tamperedCallback.status).toBe(302);
  expect(tamperedCallback.headers.get("location")).toBe("/dashboard");

  const explicit = await startPopup("n-explicit");
  const explicitCallback = await s.b.request(explicit.callbackPath, {
    method: "GET",
    credentials: "omit",
    headers: { cookie: cookieHeaderFromResponse(explicit.startResponse) },
  });
  expect(explicitCallback.status).toBe(200);
  const explicitCookies = explicitCallback.headers.getSetCookie();
  expect(
    explicitCookies.some(
      (cookie) => cookie.startsWith("better-auth.oauth_popup=;") && /max-age=0/i.test(cookie),
    ),
  ).toBe(true);
  const explicitData = popupDataFromHtml(await explicitCallback.text());
  expect(explicitData.nonce).toBe("n-explicit");
  expect(typeof explicitData.token).toBe("string");

  const errorFlow = await startPopup("n-error");
  const errorCallback = await s.b.request(
    `${errorFlow.callbackPath}&error=access_denied&error_description=Denied`,
    {
      method: "GET",
      credentials: "omit",
      headers: { cookie: cookieHeaderFromResponse(errorFlow.startResponse) },
    },
  );
  expect(errorCallback.status).toBe(200);
  const errorData = popupDataFromHtml(await errorCallback.text());
  expect(errorData.nonce).toBe("n-error");
  expect(errorData.error).toEqual({ code: "access_denied", description: "Denied" });
  expect(errorData.token).toBeUndefined();

  const rememberFlow = await startPopup("n-remember");
  const rememberCallback = await s.b.request(rememberFlow.callbackPath, {
    method: "GET",
    credentials: "omit",
    headers: {
      cookie: `${cookieHeaderFromResponse(rememberFlow.startResponse)}; better-auth.dont_remember=${signedCookieValue("true", s.profile.keys.secret)}`,
    },
  });
  expect(rememberCallback.status).toBe(200);
  const rememberCookies = rememberCallback.headers.getSetCookie();
  expect(
    rememberCookies.some((cookie) => cookie.startsWith("better-auth.session_token=")),
  ).toBe(true);
  expect(
    rememberCookies.some((cookie) => cookie.startsWith("better-auth.session_data=")),
  ).toBe(true);
  expect(
    rememberCookies.some((cookie) => cookie.startsWith("better-auth.dont_remember=")),
  ).toBe(true);
  expect(
    rememberCookies.some(
      (cookie) => cookie.startsWith("better-auth.oauth_popup=;") && /max-age=0/i.test(cookie),
    ),
  ).toBe(true);

  // 4. Browser opener and iframe postMessage nonce/token/error.
  const installMessageListener = async () => {
    await s.page.evaluate(() => {
      const g = globalThis as unknown as {
        __popupMessages: unknown[];
        addEventListener: (
          type: string,
          listener: (event: { data: unknown; origin: string }) => void,
        ) => void;
      };
      g.__popupMessages = [];
      g.addEventListener("message", (event) => {
        const payload = event.data as {
          type?: string;
          nonce?: string;
          token?: string;
          redirectTo?: string;
          error?: unknown;
        } | null;
        g.__popupMessages.push({
          type: payload?.type,
          nonce: payload?.nonce,
          token: payload?.token,
          redirectTo: payload?.redirectTo,
          error: payload?.error,
          origin: event.origin,
        });
      });
    });
  };
  const readMessages = async (): Promise<Array<Record<string, any>>> =>
    (await s.page.evaluate(
      () =>
        (globalThis as unknown as { __popupMessages: unknown[] }).__popupMessages,
    )) as Array<Record<string, any>>;
  const waitMessages = async (count: number) => {
    await s.page.waitForFunction(
      (expected) =>
        (
          (globalThis as unknown as { __popupMessages?: unknown[] })
            .__popupMessages ?? []
        ).length >= expected,
      count,
    );
  };

  await clearTables(s);
  githubPeer.reset();
  await s.page.context().clearCookies();
  await s.page.goto(`${s.profile.origin}/__bloody_harness__`);
  await installMessageListener();
  const openerFlow = await startPopup("n-opener");
  await installResponseCookies(s.page, s.profile.origin, openerFlow.startResponse);
  await s.route(s.b);
  const popupPromise = s.page.waitForEvent("popup");
  await s.page.evaluate((url) => {
    (globalThis as unknown as { open: (url: string, name: string) => unknown }).open(
      url,
      "popup",
    );
  }, openerFlow.authorization.location);
  await popupPromise;
  await waitMessages(1);
  const openerMessages = await readMessages();
  const openerMessage = openerMessages[0]!;
  expect(openerMessage.type).toBe("better-auth:oauth-popup");
  expect(openerMessage.nonce).toBe("n-opener");
  expect(typeof openerMessage.token).toBe("string");
  expect(openerMessage.redirectTo).toBe("/dashboard");
  expect(openerMessage.origin).toBe(s.profile.origin);

  await s.route(s.a);
  const errorPopupPromise = s.page.waitForEvent("popup");
  await s.page.evaluate((url) => {
    (globalThis as unknown as { open: (url: string, name: string) => unknown }).open(
      url,
      "error-popup",
    );
  }, `${s.profile.origin}${s.profile.basePath}/oauth-popup/start?provider=nope&popupOrigin=${encodeURIComponent(s.profile.origin)}&popupNonce=n-opener-error`);
  await errorPopupPromise;
  await waitMessages(2);
  const allMessages = await readMessages();
  const errorMessage = allMessages[1]!;
  expect(errorMessage.nonce).toBe("n-opener-error");
  expect(errorMessage.error).toEqual({
    code: "provider_not_found",
    description: "Unknown provider: nope",
  });

  await clearTables(s);
  githubPeer.reset();
  await s.page.context().clearCookies();
  await s.page.goto(`${s.profile.origin}/__bloody_harness__`);
  await installMessageListener();
  const iframeFlow = await startPopup("n-iframe");
  await installResponseCookies(s.page, s.profile.origin, iframeFlow.startResponse);
  await s.route(s.b);
  await s.page.evaluate((src) => {
    const doc = (
      globalThis as unknown as {
        document: {
          createElement: (tag: string) => { id: string; src: string };
          body: { appendChild: (node: unknown) => void };
          getElementById: (id: string) => { remove: () => void } | null;
        };
      }
    ).document;
    const iframe = doc.createElement("iframe");
    iframe.id = "popup-frame";
    iframe.src = src;
    doc.body.appendChild(iframe);
  }, iframeFlow.authorization.location);
  await waitMessages(1);
  const iframeMessages = await readMessages();
  const iframeMessage = iframeMessages[0]!;
  expect(iframeMessage.nonce).toBe("n-iframe");
  expect(typeof iframeMessage.token).toBe("string");
  expect(iframeMessage.redirectTo).toBe("/dashboard");
  await s.page.evaluate(() => {
    (
      globalThis as unknown as {
        document: { getElementById: (id: string) => { remove: () => void } | null };
      }
    ).document.getElementById("popup-frame")?.remove();
  });

  // 5. Proxy HTTP flow with purpose-key package/state/profile inspection.
  await clearTables(s);
  githubPeer.reset();
  const proxyFlow = await startProxyFlow(s);
  expect(proxyFlow.providerUrl.searchParams.get("redirect_uri")).toBe(
    `${s.profile.origin}${s.profile.basePath}/callback/github`,
  );
  expect(proxyFlow.packageState.length).toBeGreaterThan(50);
  expect(proxyFlow.productionCallback.status).toBe(302);
  expect(
    proxyFlow.proxyLocation.startsWith(
      `${preview}${s.profile.basePath}/callback/github/oauth-proxy?`,
    ),
  ).toBe(true);
  expect(proxyFlow.callbackParam).toBe(`${preview}/done`);
  expect(proxyFlow.profileParam.length).toBeGreaterThan(20);
  const beforeCompletionUsers = await s.db.query(
    'SELECT id FROM "public"."user"',
  );
  expect(beforeCompletionUsers.rows).toHaveLength(0);
  const statePackage = JSON.parse(
    (await s.a.direct("openPurpose", {
      purpose: "oauth-proxy-package",
      value: proxyFlow.packageState,
    })) as string,
  ) as Record<string, any>;
  expect(statePackage.isOAuthProxy).toBe(true);
  expect(statePackage.state).toMatch(/^[A-Za-z0-9_-]{32}$/);
  expect(typeof statePackage.stateCookie).toBe("string");
  const stateData = JSON.parse(
    (await s.a.direct("openPurpose", {
      purpose: "oauth-proxy-state",
      value: statePackage.stateCookie,
    })) as string,
  ) as Record<string, any>;
  expect(stateData.oauthState).toBe(statePackage.state);
  expect(typeof stateData.codeVerifier).toBe("string");
  expect(stateData.codeVerifier.length).toBe(128);
  const stateCallback = new URL(stateData.callbackURL as string);
  expect(stateCallback.origin).toBe(preview);
  expect(stateCallback.pathname).toBe(
    `${s.profile.basePath}/callback/github/oauth-proxy`,
  );
  expect(stateCallback.searchParams.get("callbackURL")).toBe(`${preview}/done`);
  expect(typeof stateData.expiresAt).toBe("number");
  expect(Math.abs(stateData.expiresAt - (Date.now() + 600_000))).toBeLessThan(
    60_000,
  );
  const profilePayload = JSON.parse(
    (await s.a.direct("openPurpose", {
      purpose: "oauth-proxy-profile",
      value: proxyFlow.profileParam,
    })) as string,
  ) as Record<string, any>;
  expect(profilePayload.userInfo.email).toBe("octocat@example.test");
  expect(profilePayload.userInfo.name).toBe("The Octocat");
  expect(profilePayload.account.providerId).toBe("github");
  expect(typeof profilePayload.account.accountId).toBe("string");
  expect(profilePayload.account.accessToken).toBe(githubPeer.accessTokens[0]);
  expect(profilePayload.account.refreshToken).toBe(githubPeer.refreshTokens[0]);
  expect(profilePayload.state).toBe(statePackage.state);
  expect(profilePayload.callbackURL).toBe(`${preview}/done`);
  expect(profilePayload.disableSignUp).toBe(false);
  expect(typeof profilePayload.timestamp).toBe("number");
  const completion = await s.a.get(
    relativeAuthPath(proxyFlow.proxyLocation, s.profile.basePath),
  );
  expect(completion.status).toBe(302);
  expect(completion.headers.get("location")).toBe(`${preview}/done`);
  const cookies = setCookieValues(completion);
  expect(cookies.some((cookie) => cookie.startsWith("better-auth.session_token="))).toBe(true);
  expect(cookies.some((cookie) => cookie.startsWith("better-auth.session_data="))).toBe(true);
  const sessionResponse = await s.a.get("/get-session");
  expect(sessionResponse.status).toBe(200);
  expect((await sessionResponse.json()) as unknown).not.toBeNull();
  const users = await s.db.query('SELECT id, email FROM "public"."user"');
  expect(users.rows).toHaveLength(1);
  expect(users.rows[0].email).toBe("octocat@example.test");
  const accounts = await s.db.query(
    'SELECT "providerId", "accountId", "accessToken", "refreshToken", "scope" FROM "public"."account"',
  );
  expect(accounts.rows).toHaveLength(1);
  expect(accounts.rows[0].providerId).toBe("github");
  expect(accounts.rows[0].accountId).toBe(profilePayload.account.accountId);
  expect(accounts.rows[0].accessToken).toBe(githubPeer.accessTokens[0]);
  const tokenRequest = githubPeer.tokenRequests[githubPeer.tokenRequests.length - 1]!;
  expect(tokenRequest.body.redirect_uri).toBe(
    `${s.profile.origin}${s.profile.basePath}/callback/github`,
  );

  // 6. Browser flow across production and preview origins with cookies.
  await clearTables(s);
  githubPeer.reset();
  await s.page.context().clearCookies();
  const browserStart = await postJson(s.a, s.profile.origin, "/sign-in/social", {
    provider: "github",
    callbackURL: `${preview}/done`,
    disableRedirect: true,
  });
  const browserStartBody = (await browserStart.json()) as { url?: string };
  const browserAuth = githubPeer.authorizeFromUrl(browserStartBody.url!);
  await s.route(s.b);
  await s.page.goto(browserAuth.location);
  expect(s.page.url()).toBe(`${preview}/done`);
  const browserCookies = await s.page.context().cookies();
  expect(
    browserCookies.some(
      (cookie) =>
        cookie.name === "better-auth.session_token" && cookie.domain === "localhost",
    ),
  ).toBe(true);
  expect(
    browserCookies.some(
      (cookie) =>
        cookie.name === "better-auth.session_token" && cookie.domain === "127.0.0.1",
    ),
  ).toBe(false);

  // 7. Proxy error paths, legacy endpoint, skip header, linking.
  await clearTables(s);
  githubPeer.reset();
  const missingProfile = await s.a.get(
    `/callback/github/oauth-proxy?callbackURL=${encodeURIComponent("/dashboard")}`,
  );
  expect(missingProfile.status).toBe(302);
  expect(missingProfile.headers.get("location")).toContain(
    `${s.profile.origin}${s.profile.basePath}/error`,
  );
  expect(locationError(missingProfile)).toBe("missing_profile");

  const invalidProfileFlow = await startProxyFlow(s);
  const tamperedProfile = `${invalidProfileFlow.profileParam.slice(0, -1)}${
    invalidProfileFlow.profileParam.endsWith("a") ? "b" : "a"
  }`;
  const invalidProfile = await s.a.get(
    `/callback/github/oauth-proxy?callbackURL=${encodeURIComponent(invalidProfileFlow.callbackParam)}&profile=${encodeURIComponent(tamperedProfile)}`,
  );
  expect(invalidProfile.status).toBe(302);
  expect(locationError(invalidProfile)).toBe("invalid_profile");

  const invalidPayload = await craftProxyPayload(
    s.a,
    baseProxyPayload({ callbackURL: "" }),
  );
  const invalidPayloadResponse = await s.a.get(
    `/oauth-proxy-callback?callbackURL=${encodeURIComponent("/dashboard")}&profile=${encodeURIComponent(invalidPayload)}`,
  );
  expect(invalidPayloadResponse.status).toBe(302);
  expect(locationError(invalidPayloadResponse)).toBe("invalid_payload");

  for (const timestamp of [Date.now() - 120_000, Date.now() + 60_000]) {
    const expired = await craftProxyPayload(
      s.a,
      baseProxyPayload({ timestamp }),
    );
    const expiredResponse = await s.a.get(
      `/callback/github/oauth-proxy?callbackURL=${encodeURIComponent("/dashboard")}&profile=${encodeURIComponent(expired)}`,
    );
    expect(expiredResponse.status).toBe(302);
    expect(locationError(expiredResponse)).toBe("payload_expired");
  }

  const mismatchFlow = await startProxyFlow(s);
  const mismatch = await s.a.get(
    `/callback/google/oauth-proxy?callbackURL=${encodeURIComponent(mismatchFlow.callbackParam)}&profile=${encodeURIComponent(mismatchFlow.profileParam)}`,
  );
  expect(mismatch.status).toBe(302);
  expect(locationError(mismatch)).toBe("provider_mismatch");
  expect((await s.db.query('SELECT id FROM "public"."user"')).rows).toHaveLength(0);

  const untrustedCompletion = await s.a.get(
    `/callback/github/oauth-proxy?callbackURL=${encodeURIComponent("https://evil.example.test/done")}&profile=${encodeURIComponent(mismatchFlow.profileParam)}`,
  );
  expect(untrustedCompletion.status).toBe(403);
  expect(await untrustedCompletion.json()).toMatchObject({
    code: "INVALID_CALLBACK_URL",
  });
  const untrustedSignIn = await postJson(s.a, s.profile.origin, "/sign-in/social", {
    provider: "github",
    callbackURL: "https://evil.example.test/done",
    disableRedirect: true,
  });
  expect(untrustedSignIn.status).toBe(403);
  expect(await untrustedSignIn.json()).toMatchObject({
    code: "INVALID_CALLBACK_URL",
  });

  const stateMismatch = await craftProxyPayload(
    s.a,
    baseProxyPayload({ state: "non-existent-state" }),
  );
  const stateMismatchResponse = await s.a.get(
    `/callback/github/oauth-proxy?callbackURL=${encodeURIComponent("/dashboard")}&profile=${encodeURIComponent(stateMismatch)}`,
  );
  expect(stateMismatchResponse.status).toBe(302);
  expect(locationError(stateMismatchResponse)).toBe("state_mismatch");

  const boundState = "bound-state";
  const boundStateCookie = (await s.a.direct("sealPurpose", {
    purpose: "oauth-proxy-state",
    plain: JSON.stringify({
      callbackURL: `${preview}${s.profile.basePath}/callback/github/oauth-proxy?callbackURL=%2Fdone`,
      codeVerifier: "bound-verifier",
      expiresAt: Date.now() + 600_000,
      oauthState: "different-state",
    }),
  })) as string;
  const boundPackage = (await s.a.direct("sealPurpose", {
    purpose: "oauth-proxy-package",
    plain: JSON.stringify({
      state: boundState,
      stateCookie: boundStateCookie,
      isOAuthProxy: true,
    }),
  })) as string;
  const boundCallback = await s.b.request(
    `/callback/github?code=x&state=${encodeURIComponent(boundPackage)}`,
    { method: "GET", credentials: "omit" },
  );
  expect(boundCallback.status).toBe(302);
  expect(locationError(boundCallback)).toBe("state_mismatch");

  const missingProviderFlow = await startProxyFlow(s);
  const missingProviderCallback = await s.b.get(
    `/callback/nope?code=x&state=${encodeURIComponent(missingProviderFlow.packageState)}`,
  );
  expect(missingProviderCallback.status).toBe(302);
  expect(locationError(missingProviderCallback)).toBe("oauth_provider_not_found");

  const providerErrorFlow = await startProxyFlow(s);
  const providerErrorCallback = await s.b.get(
    `/callback/github?error=access_denied&state=${encodeURIComponent(providerErrorFlow.packageState)}`,
  );
  expect(providerErrorCallback.status).toBe(302);
  expect(locationError(providerErrorCallback)).toBe("access_denied");

  const formStart = await postJson(s.a, s.profile.origin, "/sign-in/social", {
    provider: "github",
    callbackURL: `${preview}/done`,
    disableRedirect: true,
  });
  const formStartBody = (await formStart.json()) as { url?: string };
  const formAuth = githubPeer.authorizeFromUrl(formStartBody.url!);
  const formPackageState = new URL(formStartBody.url!).searchParams.get("state") ?? "";
  const formBody = new URLSearchParams({
    code: formAuth.code,
    state: formPackageState,
  }).toString();
  const formCallback = await s.b.request("/callback/github", {
    method: "POST",
    credentials: "omit",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: formBody,
  });
  expect(formCallback.status).toBe(302);
  expect(formCallback.headers.get("location")).toContain(
    `${preview}${s.profile.basePath}/callback/github/oauth-proxy?`,
  );
  expect(formCallback.headers.get("location")).toContain("profile=");

  await clearTables(s);
  githubPeer.reset();
  const signupFlow = await startProxyFlow(s);
  const signupPackage = JSON.parse(
    (await s.a.direct("openPurpose", {
      purpose: "oauth-proxy-package",
      value: signupFlow.packageState,
    })) as string,
  ) as { state: string };
  const signupDisabledPayload = await craftProxyPayload(
    s.a,
    baseProxyPayload({
      state: signupPackage.state,
      callbackURL: `${preview}/done`,
      disableSignUp: true,
      userInfo: {
        id: "new-user",
        email: "new-user@example.test",
        name: "New User",
        emailVerified: true,
      },
      account: {
        providerId: "github",
        accountId: "new-user",
        accessToken: "new-token",
      },
    }),
  );
  const signupDisabled = await s.a.get(
    `/callback/github/oauth-proxy?callbackURL=${encodeURIComponent(`${preview}/done`)}&profile=${encodeURIComponent(signupDisabledPayload)}`,
  );
  expect(signupDisabled.status).toBe(302);
  expect(locationError(signupDisabled)).toBe("signup_disabled");
  expect((await s.db.query('SELECT id FROM "public"."user"')).rows).toHaveLength(0);

  await clearTables(s);
  githubPeer.reset();
  githubPeer.setBehavior({ emails: null });
  const emailFlow = await startProxyFlow(s);
  expect(emailFlow.productionCallback.status).toBe(302);
  expect(locationError(emailFlow.productionCallback)).toBe("email_not_found");
  githubPeer.reset();

  await clearTables(s);
  githubPeer.reset();
  const legacyFlow = await startProxyFlow(s);
  const legacy = await s.a.get(
    `/oauth-proxy-callback?callbackURL=${encodeURIComponent(legacyFlow.callbackParam)}&profile=${encodeURIComponent(legacyFlow.profileParam)}`,
  );
  expect(legacy.status).toBe(302);
  expect(legacy.headers.get("location")).toBe(`${preview}/done`);
  expect(
    setCookieValues(legacy).some((cookie) =>
      cookie.startsWith("better-auth.session_token="),
    ),
  ).toBe(true);
  expect((await s.db.query('SELECT id FROM "public"."user"')).rows).toHaveLength(1);

  await clearTables(s);
  githubPeer.reset();
  const skipStart = await postJson(
    s.a,
    s.profile.origin,
    "/sign-in/social",
    { provider: "github", callbackURL: "/done", disableRedirect: true },
    { "x-skip-oauth-proxy": "1" },
  );
  const skipBody = (await skipStart.json()) as { url?: string };
  const skipUrl = new URL(skipBody.url!);
  expect(skipUrl.searchParams.get("state")).toMatch(/^[A-Za-z0-9_-]{32}$/);
  const skipAuth = githubPeer.authorizeFromUrl(skipBody.url!);
  const skipCallback = await s.b.get(
    `/callback/github?code=${encodeURIComponent(skipAuth.code)}&state=${encodeURIComponent(skipAuth.state)}`,
  );
  expect(skipCallback.status).toBe(302);
  expect(skipCallback.headers.get("location")).toBe("/done");
  expect((await s.db.query('SELECT id FROM "public"."user"')).rows).toHaveLength(1);

  await clearTables(s);
  githubPeer.reset();
  const noRedirectStart = await postJson(s.a, s.profile.origin, "/sign-in/social", {
    provider: "github",
    callbackURL: "/done",
  });
  const noRedirectBody = (await noRedirectStart.json()) as {
    url?: string;
    redirect?: boolean;
  };
  expect(noRedirectStart.status).toBe(200);
  expect(noRedirectBody.redirect).toBe(true);
  const locationHeader = noRedirectStart.headers.get("location") ?? "";
  const locationUrl = new URL(locationHeader);
  const bodyUrl = new URL(noRedirectBody.url!);
  expect(locationUrl.searchParams.get("state")).toMatch(/^[A-Za-z0-9_-]{32}$/);
  expect(bodyUrl.searchParams.get("state")!.length).toBeGreaterThan(50);
  expect(locationUrl.searchParams.get("redirect_uri")).toBe(
    bodyUrl.searchParams.get("redirect_uri"),
  );
  expect(locationUrl.searchParams.get("code_challenge")).toBe(
    bodyUrl.searchParams.get("code_challenge"),
  );

  await clearTables(s);
  githubPeer.reset();
  const newUserStart = await postJson(s.a, s.profile.origin, "/sign-in/social", {
    provider: "github",
    callbackURL: `${preview}/done`,
    newUserCallbackURL: `${preview}/welcome`,
    errorCallbackURL: `${preview}/error`,
    disableRedirect: true,
  });
  expect(newUserStart.status).toBe(200);
  const newUserBody = (await newUserStart.json()) as { url?: string };
  const newUserAuth = githubPeer.authorizeFromUrl(newUserBody.url!);
  const newUserProduction = await s.b.get(
    `/callback/github?code=${encodeURIComponent(newUserAuth.code)}&state=${encodeURIComponent(newUserAuth.state)}`,
  );
  expect(newUserProduction.status).toBe(302);
  const newUserProxyLocation = newUserProduction.headers.get("location") ?? "";
  const newUserProxyUrl = new URL(newUserProxyLocation);
  const newUserProfileParam = newUserProxyUrl.searchParams.get("profile") ?? "";
  const newUserPayload = JSON.parse(
    (await s.a.direct("openPurpose", {
      purpose: "oauth-proxy-profile",
      value: newUserProfileParam,
    })) as string,
  ) as Record<string, any>;
  expect(newUserPayload.newUserURL).toBe(`${preview}/welcome`);
  expect(newUserPayload.errorURL).toBe(`${preview}/error`);
  const newUserCompletion = await s.a.get(
    relativeAuthPath(newUserProxyLocation, s.profile.basePath),
  );
  expect(newUserCompletion.status).toBe(302);
  expect(newUserCompletion.headers.get("location")).toBe(`${preview}/welcome`);
  expect((await s.db.query('SELECT id FROM "public"."user"')).rows).toHaveLength(1);

  await clearTables(s);
  githubPeer.reset();
  const errorUrlStart = await postJson(s.a, s.profile.origin, "/sign-in/social", {
    provider: "github",
    callbackURL: `${preview}/done`,
    errorCallbackURL: `${preview}/err`,
    disableRedirect: true,
  });
  expect(errorUrlStart.status).toBe(200);
  const errorUrlBody = (await errorUrlStart.json()) as { url?: string };
  const errorUrlPackage = JSON.parse(
    (await s.a.direct("openPurpose", {
      purpose: "oauth-proxy-package",
      value: new URL(errorUrlBody.url!).searchParams.get("state") ?? "",
    })) as string,
  ) as { state: string };
  const errorUrlPayload = await craftProxyPayload(
    s.a,
    baseProxyPayload({
      state: errorUrlPackage.state,
      callbackURL: `${preview}/done`,
      errorURL: `${preview}/err`,
      disableSignUp: true,
      userInfo: {
        id: "error-url-user",
        email: "error-url@example.test",
        name: "Error URL User",
        emailVerified: true,
      },
      account: {
        providerId: "github",
        accountId: "error-url-user",
        accessToken: "error-url-token",
      },
    }),
  );
  const errorUrlCompletion = await s.a.get(
    `/callback/github/oauth-proxy?callbackURL=${encodeURIComponent(`${preview}/done`)}&profile=${encodeURIComponent(errorUrlPayload)}`,
  );
  expect(errorUrlCompletion.status).toBe(302);
  expect(errorUrlCompletion.headers.get("location")).toBe(
    `${preview}/err?error=signup_disabled`,
  );

  await clearTables(s);
  githubPeer.reset();
  const linkEmail = "octocat@example.test";
  const linkPassword = "synthetic-pass-12345";
  const signUp = await postJson(s.a, s.profile.origin, "/sign-up/email", {
    name: "Link User",
    email: linkEmail,
    password: linkPassword,
  });
  expect(signUp.status).toBe(200);
  const signIn = await postJson(s.a, s.profile.origin, "/sign-in/email", {
    email: linkEmail,
    password: linkPassword,
  });
  expect(signIn.status).toBe(200);
  const sessionsBefore = await s.db.query('SELECT id FROM "public"."session" ORDER BY id');
  const linkStart = await postJson(s.a, s.profile.origin, "/link-social", {
    provider: "github",
    callbackURL: "/settings",
  });
  expect(linkStart.status).toBe(200);
  const linkBody = (await linkStart.json()) as { url?: string };
  const linkAuth = githubPeer.authorizeFromUrl(linkBody.url!);
  const linkProduction = await s.b.get(
    `/callback/github?code=${encodeURIComponent(linkAuth.code)}&state=${encodeURIComponent(linkAuth.state)}`,
  );
  expect(linkProduction.status).toBe(302);
  const linkProxyLocation = linkProduction.headers.get("location") ?? "";
  expect(
    linkProxyLocation.startsWith(
      `${preview}${s.profile.basePath}/callback/github/oauth-proxy?`,
    ),
  ).toBe(true);
  const linkCompletion = await s.a.get(
    relativeAuthPath(linkProxyLocation, s.profile.basePath),
  );
  expect(linkCompletion.status).toBe(302);
  expect(linkCompletion.headers.get("location")).toBe("/settings");
  const sessionsAfter = await s.db.query('SELECT id FROM "public"."session" ORDER BY id');
  expect(sessionsAfter.rows.map((row) => row.id)).toEqual(
    sessionsBefore.rows.map((row) => row.id),
  );
  const linkedAccounts = await s.db.query(
    'SELECT "providerId", "userId" FROM "public"."account" WHERE "providerId" = $1',
    ["github"],
  );
  expect(linkedAccounts.rows).toHaveLength(1);
  expect((await s.db.query('SELECT id FROM "public"."user"')).rows).toHaveLength(1);

  // Scope-less payload completion omits account.scope and stores null.
  await clearTables(s);
  githubPeer.reset();
  const omittedStart = await postJson(s.a, s.profile.origin, "/sign-in/social", {
    provider: "github",
    callbackURL: `${preview}/done`,
    disableRedirect: true,
  });
  expect(omittedStart.status).toBe(200);
  const omittedBody = (await omittedStart.json()) as { url?: string };
  const omittedPackage = JSON.parse(
    (await s.a.direct("openPurpose", {
      purpose: "oauth-proxy-package",
      value: new URL(omittedBody.url!).searchParams.get("state") ?? "",
    })) as string,
  ) as { state: string };
  const omittedPayload = await craftProxyPayload(
    s.a,
    baseProxyPayload({
      state: omittedPackage.state,
      callbackURL: `${preview}/done`,
      userInfo: {
        id: "scope-omitted-user",
        email: "scope-omitted@example.test",
        name: "Scope Omitted User",
        emailVerified: true,
      },
      account: {
        providerId: "github",
        accountId: "scope-omitted-user",
        accessToken: "scope-omitted-token",
      },
    }),
  );
  const omittedCompletion = await s.a.get(
    `/callback/github/oauth-proxy?callbackURL=${encodeURIComponent(`${preview}/done`)}&profile=${encodeURIComponent(omittedPayload)}`,
  );
  expect(omittedCompletion.status).toBe(302);
  expect(omittedCompletion.headers.get("location")).toBe(`${preview}/done`);
  const omittedAccounts = await s.db.query(
    'SELECT scope FROM "public"."account" WHERE "accountId" = $1',
    ["scope-omitted-user"],
  );
  expect(omittedAccounts.rows).toHaveLength(1);
  expect(omittedAccounts.rows[0].scope).toBeNull();

  // Link fallback: payload.scopes absent, account.scope split feeds mergeScopes.
  await clearTables(s);
  githubPeer.reset();
  const fallbackEmail = "link-fallback@example.test";
  const fallbackPassword = "synthetic-pass-12345";
  expect(
    (
      await postJson(s.a, s.profile.origin, "/sign-up/email", {
        name: "Fallback Link User",
        email: fallbackEmail,
        password: fallbackPassword,
      })
    ).status,
  ).toBe(200);
  const fallbackSignIn = await postJson(s.a, s.profile.origin, "/sign-in/email", {
    email: fallbackEmail,
    password: fallbackPassword,
  });
  expect(fallbackSignIn.status).toBe(200);
  const fallbackSessionCookie = fallbackSignIn.headers
    .getSetCookie()
    .find((cookie) => cookie.startsWith("better-auth.session_token="))!
    .split(";")[0]!;
  const fallbackLinkStart = await postJson(
    s.a,
    s.profile.origin,
    "/link-social",
    { provider: "github", callbackURL: "/settings", disableRedirect: true },
    { cookie: fallbackSessionCookie },
  );
  expect(fallbackLinkStart.status).toBe(200);
  const fallbackLinkBody = (await fallbackLinkStart.json()) as { url?: string };
  const fallbackLinkPackage = JSON.parse(
    (await s.a.direct("openPurpose", {
      purpose: "oauth-proxy-package",
      value: new URL(fallbackLinkBody.url!).searchParams.get("state") ?? "",
    })) as string,
  ) as { state: string };
  const fallbackPayload = await craftProxyPayload(
    s.a,
    baseProxyPayload({
      state: fallbackLinkPackage.state,
      callbackURL: "/settings",
      userInfo: {
        id: "fallback-subject",
        email: fallbackEmail,
        name: "Fallback Link User",
        emailVerified: true,
      },
      account: {
        providerId: "github",
        accountId: "fallback-subject",
        accessToken: "fallback-token",
        scope: "read:user,user:email",
      },
    }),
  );
  const fallbackCompletion = await s.a.get(
    `/callback/github/oauth-proxy?callbackURL=${encodeURIComponent("/settings")}&profile=${encodeURIComponent(fallbackPayload)}`,
  );
  expect(fallbackCompletion.status).toBe(302);
  expect(fallbackCompletion.headers.get("location")).toBe("/settings");
  const fallbackAccounts = await s.db.query(
    'SELECT scope FROM "public"."account" WHERE "accountId" = $1',
    ["fallback-subject"],
  );
  expect(fallbackAccounts.rows).toHaveLength(1);
  expect(fallbackAccounts.rows[0].scope).toBe("read:user,user:email");
});

it("redirects cookie state strategy", async () => {
  await runPair(redirectsCookieStateProfile, async (s) => {
    const githubPeer = requirePeer();
    githubPeer.reset();
    await clearTables(s);
    const popupStart = await popupStartRaw(s.a, {
      provider: "github",
      popupOrigin: s.profile.origin,
      popupNonce: "cookie-nonce",
      callbackURL: "/dashboard",
    });
    expect(popupStart.status).toBe(302);
    const popupCookies = popupStart.headers.getSetCookie();
    expect(popupCookies.some((cookie) => cookie.startsWith("better-auth.oauth_state="))).toBe(
      true,
    );
    expect(popupCookies.some((cookie) => cookie.startsWith("better-auth.oauth_popup="))).toBe(
      true,
    );
    const popupProviderUrl = popupStart.headers.get("location") ?? "";
    const popupAuth = githubPeer.authorizeFromUrl(popupProviderUrl);
    const popupCallback = await s.b.request(
      `/callback/github?code=${encodeURIComponent(popupAuth.code)}&state=${encodeURIComponent(popupAuth.state)}`,
      {
        method: "GET",
        credentials: "omit",
        headers: { cookie: cookieHeaderFromResponse(popupStart) },
      },
    );
    expect(popupCallback.status).toBe(200);
    const popupData = popupDataFromHtml(await popupCallback.text());
    expect(popupData.nonce).toBe("cookie-nonce");
    expect(typeof popupData.token).toBe("string");
    const stateRows = await s.db.query(
      'SELECT identifier FROM "public"."verification" WHERE identifier LIKE $1',
      ["auth-state:%"],
    );
    expect(stateRows.rows).toHaveLength(0);

    await clearTables(s);
    githubPeer.reset();
    const preview = previewOrigin(s);
    const start = await postJson(s.a, s.profile.origin, "/sign-in/social", {
      provider: "github",
      callbackURL: `${preview}/done`,
      disableRedirect: true,
    });
    const startBody = (await start.json()) as { url?: string };
    const auth = githubPeer.authorizeFromUrl(startBody.url!);
    const production = await s.b.request(
      `/callback/github?code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(auth.state)}`,
      { method: "GET", credentials: "omit" },
    );
    expect(production.status).toBe(302);
    const proxyLocation = production.headers.get("location") ?? "";
    expect(
      proxyLocation.startsWith(
        `${preview}${s.profile.basePath}/callback/github/oauth-proxy?`,
      ),
    ).toBe(true);
    const missingCookie = await s.a.request(
      relativeAuthPath(proxyLocation, s.profile.basePath),
      { method: "GET", credentials: "omit" },
    );
    expect(missingCookie.status).toBe(302);
    expect(locationError(missingCookie)).toBe("state_mismatch");
    const completion = await s.a.get(
      relativeAuthPath(proxyLocation, s.profile.basePath),
    );
    expect(completion.status).toBe(302);
    expect(completion.headers.get("location")).toBe(`${preview}/done`);
    expect(
      setCookieValues(completion).some((cookie) =>
        cookie.startsWith("better-auth.session_token="),
      ),
    ).toBe(true);
    expect((await s.db.query('SELECT id FROM "public"."user"')).rows).toHaveLength(1);
  });
}, { timeout: 600_000 });

it("redirects dedicated and env proxy secrets", async () => {
  for (const profile of [
    redirectsProxySecretProfile,
    redirectsProxySecretEnvProfile,
    redirectsProxySecretsProfile,
  ]) {
    await runPair(profile, async (s) => {
      const githubPeer = requirePeer();
      githubPeer.reset();
      await clearTables(s);
      const flow = await startProxyFlow(s);
      expect(flow.productionCallback.status).toBe(302);
      expect(flow.proxyLocation).toContain("profile=");
      await expect(
        s.a.direct("openPurpose", {
          purpose: "oauth-proxy-package",
          value: flow.packageState,
        }),
      ).rejects.toThrow();
      await expect(
        s.a.direct("openPurpose", {
          purpose: "oauth-proxy-profile",
          value: flow.profileParam,
        }),
      ).rejects.toThrow();
      const completion = await s.a.get(
        relativeAuthPath(flow.proxyLocation, s.profile.basePath),
      );
      expect(completion.status).toBe(302);
      expect(completion.headers.get("location")).toBe(`${previewOrigin(s)}/done`);
      expect((await s.db.query('SELECT id FROM "public"."user"')).rows).toHaveLength(1);
    });
  }
}, { timeout: 600_000 });

it("redirects disabled siblings and same-origin skip", async () => {
  for (const profile of [
    redirectsDisabledProfile,
    redirectsPopupOnlyProfile,
    redirectsProxyOnlyProfile,
    redirectsSameOriginProfile,
  ]) {
    await runPair(profile, async (s) => {
      const githubPeer = requirePeer();
      githubPeer.reset();
      await clearTables(s);
      const popup = await popupStartRaw(s.a, {
        provider: "github",
        popupOrigin: s.profile.origin,
        popupNonce: "n-sibling",
      });
      const completion = await s.a.request(
        `/callback/github/oauth-proxy?callbackURL=${encodeURIComponent("/dashboard")}`,
        { method: "GET", credentials: "omit" },
      );
      const legacy = await s.a.request(
        `/oauth-proxy-callback?callbackURL=${encodeURIComponent("/dashboard")}`,
        { method: "GET", credentials: "omit" },
      );
      const tables = await s.db.query(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name",
      );
      expect(tables.rows.map((row) => row.table_name), profile.id).toEqual([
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
          operations: Array<{
            id: string;
            path: string;
            input_type: string;
            output_type: string;
            errors: string[];
          }>;
          public_types: string[];
          public_type_defs: Array<{
            name: string;
            fields: Array<{ name: string; optional: boolean }>;
          }>;
        };
        const wantsPopup = profile.id !== "redirects-disabled" && profile.id !== "redirects-proxy-only";
        const wantsProxy = profile.id !== "redirects-disabled" && profile.id !== "redirects-popup-only";
        expect(summary.features.includes("oauth_popup"), profile.id).toBe(wantsPopup);
        expect(summary.features.includes("oauth_proxy"), profile.id).toBe(wantsProxy);
        const opIds = summary.operations.map((op) => op.id);
        expect(opIds.includes("oauthPopupStart"), profile.id).toBe(wantsPopup);
        expect(opIds.includes("oauthProxyCompletion"), profile.id).toBe(wantsProxy);
        expect(opIds.includes("oAuthProxy"), profile.id).toBe(wantsProxy);
        expect(summary.public_types.includes("OAuthPopupStartInput"), profile.id).toBe(wantsPopup);
        expect(summary.public_types.includes("OAuthPopupStartOutput"), profile.id).toBe(wantsPopup);
        expect(summary.public_types.includes("OAuthProxyCompletionQueryInput"), profile.id).toBe(wantsProxy);
        expect(summary.public_types.includes("OAuthProxyCompletionOutput"), profile.id).toBe(wantsProxy);
        expect(summary.public_types.includes("OAuthProxyCompletionInput"), profile.id).toBe(false);
        if (wantsProxy) {
          const queryInput = summary.public_type_defs.find(
            (def) => def.name === "OAuthProxyCompletionQueryInput",
          );
          expect(queryInput?.fields.map((field) => field.name)).toEqual([
            "callbackURL",
            "profile",
          ]);
          expect(queryInput?.fields.map((field) => field.optional)).toEqual([
            false,
            true,
          ]);
          const dynamic = summary.operations.find(
            (op) => op.id === "oauthProxyCompletion",
          );
          expect(dynamic?.input_type).toBe("OAuthProxyCompletionQueryInput");
          expect(dynamic?.output_type).toBe("OAuthProxyCompletionOutput");
          expect(dynamic?.errors).not.toContain("FORBIDDEN");
          expect(dynamic?.errors).toContain("INVALID_CALLBACK_URL");
          const legacyOp = summary.operations.find((op) => op.id === "oAuthProxy");
          expect(legacyOp?.input_type).toBe("OAuthProxyCompletionQueryInput");
        }
      }
      if (profile.id === "redirects-disabled") {
        expect(popup.status).toBe(404);
        expect(completion.status).toBe(404);
        expect(legacy.status).toBe(404);
        const start = await postJson(s.a, s.profile.origin, "/sign-in/social", {
          provider: "github",
          callbackURL: "/done",
          disableRedirect: true,
        });
        const startBody = (await start.json()) as { url?: string };
        expect(
          new URL(startBody.url!).searchParams.get("state"),
        ).toMatch(/^[A-Za-z0-9_-]{32}$/);
        const auth = githubPeer.authorizeFromUrl(startBody.url!);
        const callback = await s.b.get(
          `/callback/github?code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(auth.state)}`,
        );
        expect(callback.status).toBe(302);
        expect(callback.headers.get("location")).toBe("/done");
      } else if (profile.id === "redirects-popup-only") {
        expect(popup.status).toBe(302);
        expect(completion.status).toBe(404);
        expect(legacy.status).toBe(404);
        const start = await postJson(s.a, s.profile.origin, "/sign-in/social", {
          provider: "github",
          callbackURL: "/done",
          disableRedirect: true,
        });
        const startBody = (await start.json()) as { url?: string };
        expect(
          new URL(startBody.url!).searchParams.get("state"),
        ).toMatch(/^[A-Za-z0-9_-]{32}$/);
      } else if (profile.id === "redirects-proxy-only") {
        expect(popup.status).toBe(404);
        expect(completion.status).toBe(302);
        expect(locationError(completion)).toBe("missing_profile");
        expect(legacy.status).toBe(302);
        expect(locationError(legacy)).toBe("missing_profile");
        const start = await postJson(s.a, s.profile.origin, "/sign-in/social", {
          provider: "github",
          callbackURL: "/done",
          disableRedirect: true,
        });
        const startBody = (await start.json()) as { url?: string };
        expect(
          (new URL(startBody.url!).searchParams.get("state") ?? "").length,
        ).toBeGreaterThan(50);
      } else {
        expect(popup.status).toBe(302);
        expect(completion.status).toBe(302);
        const start = await postJson(s.a, s.profile.origin, "/sign-in/social", {
          provider: "github",
          callbackURL: "/done",
          disableRedirect: true,
        });
        const startBody = (await start.json()) as { url?: string };
        expect(
          new URL(startBody.url!).searchParams.get("state"),
        ).toMatch(/^[A-Za-z0-9_-]{32}$/);
        const auth = githubPeer.authorizeFromUrl(startBody.url!);
        const callback = await s.b.get(
          `/callback/github?code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(auth.state)}`,
        );
        expect(callback.status).toBe(302);
        expect(callback.headers.get("location")).toBe("/done");
      }
    });
  }
}, { timeout: 600_000 });

it("redirects proxy request origin trust and vendor env", async () => {
  const runTrustFlow = async (
    host: string,
    expectedOrigin: string | ((s: Pair) => string),
  ) => {
    await runPair(redirectsProxyRequestOriginProfile, async (s) => {
      const githubPeer = requirePeer();
      githubPeer.reset();
      await clearTables(s);
      const raw = await rawProxySignIn(s, host);
      expect(raw.status).toBe(200);
      const body = JSON.parse(raw.body) as { url?: string };
      const url = new URL(body.url!);
      expect(url.searchParams.get("redirect_uri")).toBe(
        "https://login.example.test/api/auth/callback/github",
      );
      const packageValue = url.searchParams.get("state") ?? "";
      const statePackage = JSON.parse(
        (await s.a.direct("openPurpose", {
          purpose: "oauth-proxy-package",
          value: packageValue,
        })) as string,
      ) as { stateCookie: string };
      const stateData = JSON.parse(
        (await s.a.direct("openPurpose", {
          purpose: "oauth-proxy-state",
          value: statePackage.stateCookie,
        })) as string,
      ) as { callbackURL: string };
      const callbackUrl = new URL(stateData.callbackURL);
      expect(callbackUrl.origin).toBe(
        typeof expectedOrigin === "function" ? expectedOrigin(s) : expectedOrigin,
      );
      if (host === "untrusted.example") {
        expect(stateData.callbackURL).not.toContain("untrusted.example");
      }
    });
  };
  await runTrustFlow("untrusted.example", (s) => s.profile.origin);
  await runTrustFlow("preview.example.test", "http://preview.example.test");

  const savedAws = process.env.AWS_LAMBDA_FUNCTION_NAME;
  const savedVercel = process.env.VERCEL_URL;
  const savedNetlify = process.env.NETLIFY_URL;
  const savedRender = process.env.RENDER_URL;
  try {
    process.env.AWS_LAMBDA_FUNCTION_NAME = "my-lambda-function";
    delete process.env.VERCEL_URL;
    await runPair(redirectsProxyRequestOriginProfile, async (s) => {
      await clearTables(s);
      const raw = await rawProxySignIn(s, "untrusted.example");
      const body = JSON.parse(raw.body) as { url?: string };
      const url = new URL(body.url!);
      const statePackage = JSON.parse(
        (await s.a.direct("openPurpose", {
          purpose: "oauth-proxy-package",
          value: url.searchParams.get("state") ?? "",
        })) as string,
      ) as { stateCookie: string };
      const stateData = JSON.parse(
        (await s.a.direct("openPurpose", {
          purpose: "oauth-proxy-state",
          value: statePackage.stateCookie,
        })) as string,
      ) as { callbackURL: string };
      expect(new URL(stateData.callbackURL).origin).toBe(s.profile.origin);
    });

    process.env.VERCEL_URL = "preview-vercel.example.test";
    await runPair(redirectsProxyRequestOriginProfile, async (s) => {
      await clearTables(s);
      const raw = await rawProxySignIn(s, "untrusted.example");
      const body = JSON.parse(raw.body) as { url?: string };
      const url = new URL(body.url!);
      const statePackage = JSON.parse(
        (await s.a.direct("openPurpose", {
          purpose: "oauth-proxy-package",
          value: url.searchParams.get("state") ?? "",
        })) as string,
      ) as { stateCookie: string };
      const stateData = JSON.parse(
        (await s.a.direct("openPurpose", {
          purpose: "oauth-proxy-state",
          value: statePackage.stateCookie,
        })) as string,
      ) as { callbackURL: string };
      expect(new URL(stateData.callbackURL).origin).toBe(
        "https://preview-vercel.example.test",
      );
    });

    process.env.VERCEL_URL = "https://preview-vercel.example.test/path?x=1";
    await runPair(redirectsProxyRequestOriginProfile, async (s) => {
      await clearTables(s);
      const raw = await rawProxySignIn(s, "untrusted.example");
      const body = JSON.parse(raw.body) as { url?: string };
      const url = new URL(body.url!);
      const statePackage = JSON.parse(
        (await s.a.direct("openPurpose", {
          purpose: "oauth-proxy-package",
          value: url.searchParams.get("state") ?? "",
        })) as string,
      ) as { stateCookie: string };
      const stateData = JSON.parse(
        (await s.a.direct("openPurpose", {
          purpose: "oauth-proxy-state",
          value: statePackage.stateCookie,
        })) as string,
      ) as { callbackURL: string };
      // Pinned upstream always prefixes `https://`, so a scheme-bearing
      // VERCEL_URL parses with host `https`; Blood matches that behavior.
      expect(new URL(stateData.callbackURL).origin).toBe("https://https");
    });

    delete process.env.VERCEL_URL;
    process.env.NETLIFY_URL = "not-a-url";
    process.env.RENDER_URL = "ftp://preview.example.test";
    await runPair(redirectsProxyRequestOriginProfile, async (s) => {
      await clearTables(s);
      const raw = await rawProxySignIn(s, "untrusted.example");
      const body = JSON.parse(raw.body) as { url?: string };
      const url = new URL(body.url!);
      const statePackage = JSON.parse(
        (await s.a.direct("openPurpose", {
          purpose: "oauth-proxy-package",
          value: url.searchParams.get("state") ?? "",
        })) as string,
      ) as { stateCookie: string };
      const stateData = JSON.parse(
        (await s.a.direct("openPurpose", {
          purpose: "oauth-proxy-state",
          value: statePackage.stateCookie,
        })) as string,
      ) as { callbackURL: string };
      expect(new URL(stateData.callbackURL).origin).toBe(s.profile.origin);
    });
  } finally {
    if (savedAws === undefined) delete process.env.AWS_LAMBDA_FUNCTION_NAME;
    else process.env.AWS_LAMBDA_FUNCTION_NAME = savedAws;
    if (savedVercel === undefined) delete process.env.VERCEL_URL;
    else process.env.VERCEL_URL = savedVercel;
    if (savedNetlify === undefined) delete process.env.NETLIFY_URL;
    else process.env.NETLIFY_URL = savedNetlify;
    if (savedRender === undefined) delete process.env.RENDER_URL;
    else process.env.RENDER_URL = savedRender;
  }
}, { timeout: 600_000 });

it("redirects same-origin proxy handoff skips after hooks", async () => {
  await runPair(redirectsProxyFallbackProfile, async (s) => {
    const githubPeer = requirePeer();
    githubPeer.reset();
    await clearTables(s);
    const raw = await rawProxySignIn(s, "untrusted.example");
    expect(raw.status).toBe(200);
    const rawBody = JSON.parse(raw.body) as { url?: string };
    const rawProviderUrl = new URL(rawBody.url!);
    expect(rawProviderUrl.searchParams.get("redirect_uri")).toBe(
      `${s.profile.origin}${s.profile.basePath}/callback/github`,
    );
    const rawAuth = githubPeer.authorizeFromUrl(rawBody.url!);
    const production = await s.b.request(
      `/callback/github?code=${encodeURIComponent(rawAuth.code)}&state=${encodeURIComponent(rawAuth.state)}`,
      { method: "GET", credentials: "omit" },
    );
    expect(production.status).toBe(302);
    const handoffLocation = production.headers.get("location") ?? "";
    expect(
      handoffLocation.startsWith(
        `${s.profile.origin}${s.profile.basePath}/callback/github/oauth-proxy?`,
      ),
    ).toBe(true);
    expect(handoffLocation).toContain("profile=");
    expect(production.headers.get("x-bloody-before-hook-short-circuit")).toBeNull();
    expect(
      production.headers
        .getSetCookie()
        .some((cookie) => cookie.startsWith("better-auth.oauth_popup=")),
    ).toBe(false);
    const completion = await s.a.get(
      relativeAuthPath(handoffLocation, s.profile.basePath),
    );
    expect(completion.status).toBe(302);
    expect(completion.headers.get("location")).toBe("/done");
    expect(
      setCookieValues(completion).some((cookie) =>
        cookie.startsWith("better-auth.session_token="),
      ),
    ).toBe(true);
    expect((await s.db.query('SELECT id FROM "public"."user"')).rows).toHaveLength(1);
    expect(await (await s.a.get("/get-session")).json()).not.toBeNull();

    // Stale popup marker must not replace or mutate the before-hook handoff.
    await clearTables(s);
    githubPeer.reset();
    const staleMarker = signedCookieValue(
      JSON.stringify({ popupOrigin: s.profile.origin, popupNonce: "stale" }),
      s.profile.keys.secret,
    );
    const staleStart = await rawProxySignIn(s, "untrusted.example");
    const staleBody = JSON.parse(staleStart.body) as { url?: string };
    const staleAuth = githubPeer.authorizeFromUrl(staleBody.url!);
    const staleHandoff = await s.b.request(
      `/callback/github?code=${encodeURIComponent(staleAuth.code)}&state=${encodeURIComponent(staleAuth.state)}`,
      {
        method: "GET",
        credentials: "omit",
        headers: { cookie: `better-auth.oauth_popup=${staleMarker}` },
      },
    );
    expect(staleHandoff.status).toBe(302);
    expect(
      (staleHandoff.headers.get("location") ?? "").startsWith(
        `${s.profile.origin}${s.profile.basePath}/callback/github/oauth-proxy?`,
      ),
    ).toBe(true);
    expect(staleHandoff.headers.get("content-type")).not.toContain("text/html");
    expect(
      staleHandoff.headers
        .getSetCookie()
        .some((cookie) => cookie.startsWith("better-auth.oauth_popup=")),
    ).toBe(false);

    // Stale popup marker must not replace an error handoff with a completion page.
    await clearTables(s);
    githubPeer.reset();
    const errorStart = await rawProxySignIn(s, "untrusted.example");
    const errorBody = JSON.parse(errorStart.body) as { url?: string };
    const errorPackageState =
      new URL(errorBody.url!).searchParams.get("state") ?? "";
    const errorHandoff = await s.b.request(
      `/callback/github?error=access_denied&state=${encodeURIComponent(errorPackageState)}`,
      {
        method: "GET",
        credentials: "omit",
        headers: { cookie: `better-auth.oauth_popup=${staleMarker}` },
      },
    );
    expect(errorHandoff.status).toBe(302);
    expect(errorHandoff.headers.get("location")).toContain("error=access_denied");
    expect(errorHandoff.headers.get("content-type")).not.toContain("text/html");
    expect(
      errorHandoff.headers
        .getSetCookie()
        .some((cookie) => cookie.startsWith("better-auth.oauth_popup=")),
    ).toBe(false);

    // Normal popup callback after-hook behavior remains intact.
    await clearTables(s);
    githubPeer.reset();
    const popupStart = await popupStartRaw(s.a, {
      provider: "github",
      popupOrigin: s.profile.origin,
      popupNonce: "fallback-popup",
      callbackURL: "/dashboard",
    });
    expect(popupStart.status).toBe(302);
    const popupAuth = githubPeer.authorizeFromUrl(
      popupStart.headers.get("location") ?? "",
    );
    const popupCallback = await s.b.request(
      `/callback/github?code=${encodeURIComponent(popupAuth.code)}&state=${encodeURIComponent(popupAuth.state)}`,
      {
        method: "GET",
        credentials: "omit",
        headers: { cookie: cookieHeaderFromResponse(popupStart) },
      },
    );
    expect(popupCallback.status).toBe(200);
    const popupData = popupDataFromHtml(await popupCallback.text());
    expect(popupData.nonce).toBe("fallback-popup");
    expect(
      popupCallback.headers
        .getSetCookie()
        .some((cookie) => cookie.startsWith("better-auth.oauth_popup=;")),
    ).toBe(true);

    // Same-origin link-social handoff completes linking instead of unwrapping.
    await clearTables(s);
    githubPeer.reset();
    const linkEmail = "octocat@example.test";
    const linkPassword = "synthetic-pass-12345";
    expect(
      (
        await postJson(s.a, s.profile.origin, "/sign-up/email", {
          name: "Link User",
          email: linkEmail,
          password: linkPassword,
        })
      ).status,
    ).toBe(200);
    const signIn = await postJson(s.a, s.profile.origin, "/sign-in/email", {
      email: linkEmail,
      password: linkPassword,
    });
    expect(signIn.status).toBe(200);
    const sessionCookie = signIn.headers
      .getSetCookie()
      .find((cookie) => cookie.startsWith("better-auth.session_token="))!
      .split(";")[0]!;
    const sessionsBefore = await s.db.query('SELECT id FROM "public"."session" ORDER BY id');
    const rawLink = await rawProxyRequest(
      s,
      "untrusted.example",
      "POST",
      "/link-social",
      { provider: "github", callbackURL: "/settings", disableRedirect: true },
      { cookie: sessionCookie },
    );
    expect(rawLink.status).toBe(200);
    const rawLinkBody = JSON.parse(rawLink.body) as { url?: string };
    const linkAuth = githubPeer.authorizeFromUrl(rawLinkBody.url!);
    const linkProduction = await s.b.request(
      `/callback/github?code=${encodeURIComponent(linkAuth.code)}&state=${encodeURIComponent(linkAuth.state)}`,
      { method: "GET", credentials: "omit" },
    );
    expect(linkProduction.status).toBe(302);
    const linkHandoff = linkProduction.headers.get("location") ?? "";
    expect(
      linkHandoff.startsWith(
        `${s.profile.origin}${s.profile.basePath}/callback/github/oauth-proxy?`,
      ),
    ).toBe(true);
    const linkCompletion = await s.a.request(
      relativeAuthPath(linkHandoff, s.profile.basePath),
      { method: "GET", credentials: "omit" },
    );
    expect(linkCompletion.status).toBe(302);
    expect(linkCompletion.headers.get("location")).toBe("/settings");
    const sessionsAfter = await s.db.query('SELECT id FROM "public"."session" ORDER BY id');
    expect(sessionsAfter.rows.map((row) => row.id)).toEqual(
      sessionsBefore.rows.map((row) => row.id),
    );
    expect(
      (
        await s.db.query(
          'SELECT "providerId" FROM "public"."account" WHERE "providerId" = $1',
          ["github"],
        )
      ).rows,
    ).toHaveLength(1);
  });
}, { timeout: 600_000 });

it("redirects popup custom marker cookie configuration", async () => {
  await runPair(redirectsPopupCookieProfile, async (s) => {
    const githubPeer = requirePeer();
    githubPeer.reset();
    await clearTables(s);
    const start = await popupStartRaw(s.a, {
      provider: "github",
      popupOrigin: s.profile.origin,
      popupNonce: "n-custom-cookie",
      callbackURL: "/dashboard",
    });
    expect(start.status).toBe(302);
    const startCookies = start.headers.getSetCookie();
    const marker = startCookies.find((cookie) =>
      cookie.startsWith("custom.oauth_popup="),
    );
    expect(marker).toBeDefined();
    expect(marker).toMatch(/Max-Age=120/i);
    expect(marker).toMatch(/Path=\/auth/i);
    expect(marker).toMatch(/SameSite=Strict/i);
    expect(
      startCookies.some((cookie) => cookie.startsWith("better-auth.oauth_popup=")),
    ).toBe(false);
    const auth = githubPeer.authorizeFromUrl(start.headers.get("location") ?? "");
    const callback = await s.b.request(
      `/callback/github?code=${encodeURIComponent(auth.code)}&state=${encodeURIComponent(auth.state)}`,
      {
        method: "GET",
        credentials: "omit",
        headers: { cookie: cookieHeaderFromResponse(start) },
      },
    );
    expect(callback.status).toBe(200);
    const data = popupDataFromHtml(await callback.text());
    expect(data.nonce).toBe("n-custom-cookie");
    expect(typeof data.token).toBe("string");
    const expired = callback.headers
      .getSetCookie()
      .find((cookie) => cookie.startsWith("custom.oauth_popup=;"));
    expect(expired).toBeDefined();
    expect(expired).toMatch(/Max-Age=0/i);
    expect(expired).toMatch(/Path=\/auth/i);
    expect(expired).toMatch(/SameSite=Strict/i);
  });
}, { timeout: 600_000 });

it("redirects popup provider start failure", async () => {
  await runPair(redirectsPopupFailureProfile, async (s) => {
    requirePeer().reset();
    await clearTables(s);
    const start = await popupStartRaw(s.a, {
      provider: "broken",
      popupOrigin: s.profile.origin,
      popupNonce: "n-start-fail",
    });
    expect(start.status).toBe(200);
    expect(start.headers.get("content-type")).toBe("text/html; charset=utf-8");
    const data = popupDataFromHtml(await start.text());
    expect(data.nonce).toBe("n-start-fail");
    expect(data.error).toEqual({
      code: "popup_sign_in_failed",
      description: "Failed to start the OAuth flow.",
    });
    const cookies = start.headers.getSetCookie();
    expect(cookies.some((cookie) => cookie.startsWith("better-auth.state="))).toBe(
      true,
    );
    expect(
      cookies.some((cookie) => cookie.startsWith("better-auth.oauth_popup=")),
    ).toBe(true);
    const rows = await s.db.query(
      'SELECT identifier FROM "public"."verification" WHERE identifier LIKE $1',
      ["auth-state:%"],
    );
    expect(rows.rows).toHaveLength(1);
  });
}, { timeout: 600_000 });

describe("redirects configuration", () => {
  function cloneProfile(
    profile: typeof redirectsProfile = redirectsProfile,
  ): Record<string, any> {
    return {
      ...profile,
      oauthProxy:
        profile.oauthProxy !== undefined
          ? structuredClone(profile.oauthProxy)
          : undefined,
      oauthPopup:
        profile.oauthPopup !== undefined
          ? structuredClone(profile.oauthPopup)
          : undefined,
    } as Record<string, any>;
  }

  it("validates profile options and renders enabled/disabled configs", () => {
    expect(redirectsProfile.oauthPopup).toBeDefined();
    expect(redirectsProfile.oauthProxy).toBeDefined();
    expect(redirectsDisabledProfile.oauthPopup).toBeUndefined();
    expect(redirectsDisabledProfile.oauthProxy).toBeUndefined();
    expect(() => referenceProfile(cloneProfile() as never)).not.toThrow();
    expect(() => renderBloodHostConfig(cloneProfile() as never)).not.toThrow();

    const unknownProxy = cloneProfile();
    unknownProxy.oauthProxy.unknownOption = true;
    expect(() => referenceProfile(unknownProxy as never)).toThrow(/unknown|Unsupported/i);
    expect(() => renderBloodHostConfig(unknownProxy as never)).toThrow(/unknown|Unsupported/i);

    const callbackProxy = cloneProfile();
    callbackProxy.oauthProxy.secret = () => "secret";
    expect(() => referenceProfile(callbackProxy as never)).toThrow(/Unsupported callback/i);
    expect(() => renderBloodHostConfig(callbackProxy as never)).toThrow(/Unsupported callback/i);

    const callbackPopup = cloneProfile();
    callbackPopup.oauthPopup.enabled = async () => {};
    expect(() => referenceProfile(callbackPopup as never)).toThrow(/Unsupported callback/i);
    expect(() => renderBloodHostConfig(callbackPopup as never)).toThrow(/Unsupported callback/i);

    for (const validUrl of [
      "ftp://preview.example.test",
      "http://preview.example.test/path",
      "http://preview.example.test?x=1",
      "http://preview.example.test/path?x=1#fragment",
      "http://user:pass@preview.example.test",
      "HTTP://PREVIEW.EXAMPLE.TEST",
      "HTTPS://preview.example.test/prefix",
      "https://preview.example.test",
    ]) {
      const goodCurrent = cloneProfile();
      goodCurrent.oauthProxy.currentURL = validUrl;
      expect(() => referenceProfile(goodCurrent as never), validUrl).not.toThrow();
      expect(() => renderBloodHostConfig(goodCurrent as never), validUrl).not.toThrow();
      const goodProduction = cloneProfile();
      goodProduction.oauthProxy.productionURL = validUrl;
      expect(() => referenceProfile(goodProduction as never), validUrl).not.toThrow();
      expect(() => renderBloodHostConfig(goodProduction as never), validUrl).not.toThrow();
    }
    for (const badUrl of ["not a url", "http://[::1", ""]) {
      const badCurrent = cloneProfile();
      badCurrent.oauthProxy.currentURL = badUrl;
      expect(() => referenceProfile(badCurrent as never), badUrl).toThrow(/currentURL/i);
      expect(() => renderBloodHostConfig(badCurrent as never), badUrl).toThrow(/currentURL/i);
      const badProduction = cloneProfile();
      badProduction.oauthProxy.productionURL = badUrl;
      expect(() => referenceProfile(badProduction as never), badUrl).toThrow(/productionURL/i);
      expect(() => renderBloodHostConfig(badProduction as never), badUrl).toThrow(/productionURL/i);
    }
    for (const validMaxAge of [0, -1, 86_401, 1.5]) {
      const goodAge = cloneProfile();
      goodAge.oauthProxy.maxAge = validMaxAge;
      expect(() => referenceProfile(goodAge as never), String(validMaxAge)).not.toThrow();
      expect(() => renderBloodHostConfig(goodAge as never), String(validMaxAge)).not.toThrow();
    }
    for (const badMaxAge of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      const badAge = cloneProfile();
      badAge.oauthProxy.maxAge = badMaxAge;
      expect(() => referenceProfile(badAge as never), String(badMaxAge)).toThrow(/maxAge/i);
      expect(() => renderBloodHostConfig(badAge as never), String(badMaxAge)).toThrow(/maxAge/i);
    }
    const bothSecrets = cloneProfile();
    bothSecrets.oauthProxy.secret = "synthetic-secret";
    bothSecrets.oauthProxy.secretEnv = "BLOOD_TEST_REDIRECTS_PROXY_SECRET";
    expect(() => referenceProfile(bothSecrets as never)).toThrow(/cannot both be set/i);
    expect(() => renderBloodHostConfig(bothSecrets as never)).toThrow(/cannot both be set/i);

    const secretAndSecrets = cloneProfile();
    secretAndSecrets.oauthProxy.secret = "synthetic-secret";
    secretAndSecrets.oauthProxy.secretsEnv = REDIRECTS_PROXY_SECRETS_ENV;
    expect(() => referenceProfile(secretAndSecrets as never)).toThrow(/cannot both be set/i);
    expect(() => renderBloodHostConfig(secretAndSecrets as never)).toThrow(/cannot both be set/i);

    const badSecretEnv = cloneProfile();
    badSecretEnv.oauthProxy.secretEnv = "not valid!";
    expect(() => referenceProfile(badSecretEnv as never)).toThrow(/secretEnv/i);
    expect(() => renderBloodHostConfig(badSecretEnv as never)).toThrow(/secretEnv/i);

    const badSecretsEnv = cloneProfile();
    badSecretsEnv.oauthProxy.secretsEnv = "not valid!";
    expect(() => referenceProfile(badSecretsEnv as never)).toThrow(/secretsEnv/i);
    expect(() => renderBloodHostConfig(badSecretsEnv as never)).toThrow(/secretsEnv/i);

    const disabledWithOptions = cloneProfile();
    disabledWithOptions.oauthProxy.enabled = false;
    expect(() => referenceProfile(disabledWithOptions as never)).toThrow(/enabled true/i);
    expect(() => renderBloodHostConfig(disabledWithOptions as never)).toThrow(/enabled true/i);

    const mainRendered = renderBloodHostConfig(cloneProfile() as never);
    expect(mainRendered).toContain("oauth_popup = true");
    expect(mainRendered).toContain("oauth_proxy = true");
    expect(mainRendered).toContain("[auth.oauth_popup]");
    expect(mainRendered).toContain("[auth.oauth_proxy]");
    expect(mainRendered).toContain('current_url = "http://localhost:{port}"');
    expect(mainRendered).toContain('production_url = "{origin}"');
    expect(mainRendered).toContain("max_age = 60");

    const secretRendered = renderBloodHostConfig(
      cloneProfile(redirectsProxySecretProfile) as never,
    );
    expect(secretRendered).toContain(
      'secret_env = "BLOOD_PROFILE_OAUTH_PROXY_SECRET"',
    );
    expect(secretRendered).not.toContain(REDIRECTS_PROXY_SECRET);

    const secretEnvRendered = renderBloodHostConfig(
      cloneProfile(redirectsProxySecretEnvProfile) as never,
    );
    expect(secretEnvRendered).toContain(
      `secret_env = "${REDIRECTS_PROXY_SECRET_ENV}"`,
    );
    expect(secretEnvRendered).not.toContain(REDIRECTS_PROXY_SECRET);

    const secretsEnvRendered = renderBloodHostConfig(
      cloneProfile(redirectsProxySecretsProfile) as never,
    );
    expect(secretsEnvRendered).toContain(
      `secrets_env = "${REDIRECTS_PROXY_SECRETS_ENV}"`,
    );
    expect(secretsEnvRendered).not.toContain(REDIRECTS_PROXY_SECRETS);

    const popupCookieRendered = renderBloodHostConfig(
      cloneProfile(redirectsPopupCookieProfile) as never,
    );
    expect(popupCookieRendered).toContain(
      'oauth_popup_name = "custom.oauth_popup"',
    );
    expect(popupCookieRendered).toContain("[auth.cookies.oauth_popup]");
    expect(popupCookieRendered).toContain('path = "/auth"');
    expect(popupCookieRendered).toContain('same_site = "strict"');
    expect(popupCookieRendered).toContain("max_age = 120");
    expect(() =>
      referenceProfile(cloneProfile(redirectsPopupCookieProfile) as never),
    ).not.toThrow();

    const disabledRendered = renderBloodHostConfig(
      cloneProfile(redirectsDisabledProfile) as never,
    );
    expect(disabledRendered).toContain("oauth_popup = false");
    expect(disabledRendered).toContain("oauth_proxy = false");
    expect(disabledRendered).not.toContain("[auth.oauth_popup]");
    expect(disabledRendered).not.toContain("[auth.oauth_proxy]");

    const popupOnlyRendered = renderBloodHostConfig(
      cloneProfile(redirectsPopupOnlyProfile) as never,
    );
    expect(popupOnlyRendered).toContain("oauth_popup = true");
    expect(popupOnlyRendered).toContain("oauth_proxy = false");
    expect(popupOnlyRendered).toContain("[auth.oauth_popup]");
    expect(popupOnlyRendered).not.toContain("[auth.oauth_proxy]");

    const proxyOnlyRendered = renderBloodHostConfig(
      cloneProfile(redirectsProxyOnlyProfile) as never,
    );
    expect(proxyOnlyRendered).toContain("oauth_popup = false");
    expect(proxyOnlyRendered).toContain("oauth_proxy = true");
    expect(proxyOnlyRendered).not.toContain("[auth.oauth_popup]");
    expect(proxyOnlyRendered).toContain("[auth.oauth_proxy]");
  });

  function runProcess(
    binary: string,
    args: readonly string[],
    env: NodeJS.ProcessEnv,
  ): Promise<{ code: number | null; stdout: string; stderr: string }> {
    return new Promise((resolveRun) => {
      const child = spawn(binary, [...args], {
        env,
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      child.stdout?.on("data", (chunk: Buffer) => {
        stdout += chunk.toString("utf8");
      });
      child.stderr?.on("data", (chunk: Buffer) => {
        stderr += chunk.toString("utf8");
      });
      child.once("error", (error) => {
        resolveRun({ code: null, stdout, stderr: `${stderr}\n${error.message}` });
      });
      child.once("exit", (code) => {
        resolveRun({ code, stdout, stderr });
      });
    });
  }

  it(
    "rejects invalid popup and proxy TOML at startup without leaking secrets",
    async () => {
      const hosts = await ensureBloodHosts();
      const directory = await mkdtemp("/tmp/opencode/redirects-startup-");
      const secret = randomBytes(24).toString("hex");
      const dbPassword = "synthetic-redirects-startup-password";
      const resolvedOrigin = "http://127.0.0.1:4317";
      const disabledBase = renderBloodHostConfig(
        withOrigin(redirectsDisabledProfile, resolvedOrigin),
      );
      const withFeature = (name: "oauth_popup" | "oauth_proxy", enabled: boolean): string =>
        disabledBase.replace(`${name} = false`, `${name} = ${enabled ? "true" : "false"}`);
      const proxyTable = (extra: string[]): string =>
        `\n[auth.oauth_proxy]\nenabled = true\n${extra.join("\n")}\n`;
      const popupTable = (extra: string[] = []): string =>
        `\n[auth.oauth_popup]\nenabled = true\n${extra.join("\n")}\n`;
      const cases: Array<{
        label: string;
        toml: string;
        code: string;
        env?: Record<string, string>;
        unset?: string[];
      }> = [
        {
          label: "proxy-unknown-key",
          toml: `${withFeature("oauth_proxy", true)}${proxyTable(["unknown_option = true"])}`,
          code: "unknown_config_key",
        },
        {
          label: "proxy-table-without-feature",
          toml: `${disabledBase}${proxyTable([])}`,
          code: "invalid_config",
        },
        {
          label: "proxy-feature-without-table",
          toml: withFeature("oauth_proxy", true),
          code: "invalid_config",
        },
        {
          label: "popup-unknown-key",
          toml: `${withFeature("oauth_popup", true)}${popupTable(["unknown_option = true"])}`,
          code: "unknown_config_key",
        },
        {
          label: "popup-table-without-feature",
          toml: `${disabledBase}${popupTable()}`,
          code: "invalid_config",
        },
        {
          label: "popup-feature-without-table",
          toml: withFeature("oauth_popup", true),
          code: "invalid_config",
        },
        {
          label: "proxy-max-age-zero",
          toml: `${withFeature("oauth_proxy", true)}${proxyTable(["max_age = 0"])}`,
          code: "schema_unavailable",
        },
        {
          label: "proxy-max-age-negative",
          toml: `${withFeature("oauth_proxy", true)}${proxyTable(["max_age = -1"])}`,
          code: "schema_unavailable",
        },
        {
          label: "proxy-max-age-fractional",
          toml: `${withFeature("oauth_proxy", true)}${proxyTable(["max_age = 1.5"])}`,
          code: "schema_unavailable",
        },
        {
          label: "proxy-max-age-too-high",
          toml: `${withFeature("oauth_proxy", true)}${proxyTable(["max_age = 86401"])}`,
          code: "schema_unavailable",
        },
        {
          label: "proxy-current-url-arbitrary",
          toml: `${withFeature("oauth_proxy", true)}${proxyTable(['current_url = "ftp://user:pass@preview.example.test/path?x=1#frag"'])}`,
          code: "schema_unavailable",
        },
        {
          label: "proxy-production-url-arbitrary",
          toml: `${withFeature("oauth_proxy", true)}${proxyTable(['production_url = "HTTP://preview.example.test/prefix?x=1#frag"'])}`,
          code: "schema_unavailable",
        },
        {
          label: "proxy-current-url-invalid",
          toml: `${withFeature("oauth_proxy", true)}${proxyTable(['current_url = "not a url"'])}`,
          code: "invalid_config",
        },
        {
          label: "proxy-production-url-invalid",
          toml: `${withFeature("oauth_proxy", true)}${proxyTable(['production_url = "http://[::1"'])}`,
          code: "invalid_config",
        },
        {
          label: "proxy-missing-secret-env",
          toml: `${withFeature("oauth_proxy", true)}${proxyTable(['secret_env = "BLOOD_TEST_REDIRECTS_MISSING_SECRET"'])}`,
          code: "missing_oauth_config",
          unset: ["BLOOD_TEST_REDIRECTS_MISSING_SECRET"],
        },
        {
          label: "proxy-empty-secret-env",
          toml: `${withFeature("oauth_proxy", true)}${proxyTable(['secret_env = "BLOOD_TEST_REDIRECTS_EMPTY_SECRET"'])}`,
          code: "missing_oauth_config",
          env: { BLOOD_TEST_REDIRECTS_EMPTY_SECRET: "" },
        },
        {
          label: "proxy-malformed-versioned-secret",
          toml: `${withFeature("oauth_proxy", true)}${proxyTable(['secrets_env = "BLOOD_TEST_REDIRECTS_BAD_SECRET"'])}`,
          code: "invalid_config",
          env: { BLOOD_TEST_REDIRECTS_BAD_SECRET: "bad:secret-value" },
        },
        {
          label: "proxy-secret-env-with-colon-is-plain-string",
          toml: `${withFeature("oauth_proxy", true)}${proxyTable(['secret_env = "BLOOD_TEST_REDIRECTS_COLON_SECRET"'])}`,
          code: "schema_unavailable",
          env: { BLOOD_TEST_REDIRECTS_COLON_SECRET: "synthetic:colon-secret" },
        },
        {
          label: "proxy-secrets-env-versioned-ring",
          toml: `${withFeature("oauth_proxy", true)}${proxyTable(['secrets_env = "BLOOD_TEST_REDIRECTS_VERSIONED_SECRET"'])}`,
          code: "schema_unavailable",
          env: { BLOOD_TEST_REDIRECTS_VERSIONED_SECRET: "2:versioned-secret-b,1:versioned-secret-a" },
        },
        {
          label: "valid-main-profile-passes-config-validation",
          toml: renderBloodHostConfig(
            withOrigin(redirectsProfile, resolvedOrigin),
          ),
          code: "schema_unavailable",
        },
        {
          label: "valid-secret-env-profile-passes-config-validation",
          toml: renderBloodHostConfig(
            withOrigin(redirectsProxySecretEnvProfile, resolvedOrigin),
          ),
          code: "schema_unavailable",
          env: { [REDIRECTS_PROXY_SECRET_ENV]: REDIRECTS_PROXY_SECRET },
        },
        {
          label: "valid-secrets-env-profile-passes-config-validation",
          toml: renderBloodHostConfig(
            withOrigin(redirectsProxySecretsProfile, resolvedOrigin),
          ),
          code: "schema_unavailable",
          env: { [REDIRECTS_PROXY_SECRETS_ENV]: REDIRECTS_PROXY_SECRETS },
        },
        {
          label: "valid-vercel-url-with-scheme-passes-config-validation",
          toml: renderBloodHostConfig(
            withOrigin(redirectsProxyRequestOriginProfile, resolvedOrigin),
          ),
          code: "schema_unavailable",
          env: {
            VERCEL_URL: "https://preview-vercel.example.test",
            AWS_LAMBDA_FUNCTION_NAME: "my-lambda-function",
          },
        },
        {
          label: "invalid-vendor-env-urls-are-ignored",
          toml: renderBloodHostConfig(
            withOrigin(redirectsProxyRequestOriginProfile, resolvedOrigin),
          ),
          code: "schema_unavailable",
          env: {
            VERCEL_URL: "not a url",
            NETLIFY_URL: "not-a-url",
            RENDER_URL: "ftp://preview.example.test",
          },
        },
      ];
      try {
        for (const entry of cases) {
          const configPath = join(directory, `${entry.label}.toml`);
          await writeFile(configPath, entry.toml, {
            encoding: "utf8",
            mode: 0o600,
          });
          const env: NodeJS.ProcessEnv = {
            ...process.env,
            ...(entry.env ?? {}),
            BETTER_AUTH_URL: resolvedOrigin,
            BETTER_AUTH_SECRET: secret,
            DATABASE_URL: `postgresql://postgres:${dbPassword}@127.0.0.1:1/synthetic`,
          };
          delete env.BETTER_AUTH_SECRETS;
          for (const name of entry.unset ?? []) delete env[name];
          for (const binary of [hosts.probe, hosts.server]) {
            const result = await runProcess(binary, ["serve", configPath], env);
            expect(result.code, entry.label).not.toBe(0);
            const combined = `${result.stdout}\n${result.stderr}`;
            expect(combined, entry.label).toContain(entry.code);
            expect(combined, entry.label).not.toContain(secret);
            expect(combined, entry.label).not.toContain(REDIRECTS_PROXY_SECRET);
            expect(combined, entry.label).not.toContain(dbPassword);
          }
        }
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    },
    { timeout: 360_000 },
  );
});
