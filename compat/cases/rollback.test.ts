import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { createConnection } from "node:net";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Pool } from "pg";
import type { BrowserContext, Page } from "playwright";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import {
  ensureBloodHosts,
  renderBloodHostConfig,
  startBlood,
  type BloodHostMode,
} from "../harness/blood.js";
import {
  addVirtualAuthenticator,
  getSharedBrowser,
} from "../harness/browser-runtime.js";
import {
  closeDatabaseFixture,
  countDatabaseConnections,
  installDDLObserver,
  withDatabase,
} from "../harness/database.js";
import { startGithubPeer, type GithubPeer } from "../harness/github-peer.js";
import { withPairingScope } from "../harness/ownership.js";
import { runPair, scenario, type Pair } from "../harness/pair.js";
import { migrateReference, startReference, type Peer } from "../harness/peer.js";
import { ensureSchemaTool } from "../harness/probes.js";
import {
  parseSyntheticKeys,
  withOrigin,
  type Profile,
  type SyntheticKeys,
} from "../harness/profile.js";
import {
  captureRedactedFailure,
  startProxy,
  type SideClient,
} from "../harness/proxy.js";
import {
  ROLLBACK_GITHUB_ENV,
  rollbackEncryptedTokensProfile,
  rollbackProfile,
  rollbackUpgradedProfile,
  rollbackWithKeys,
} from "../profiles/rollback.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = resolve(COMPAT_ROOT, "..");

const CLIENT_ID = "synthetic-rollback-github-client-id";
const CLIENT_SECRET = randomBytes(24).toString("hex");

let githubPeer: GithubPeer | null = null;
const savedEnv = new Map<string, string | undefined>();

function setEnv(key: string, value: string): void {
  if (!savedEnv.has(key)) savedEnv.set(key, process.env[key]);
  process.env[key] = value;
}

function restoreEnv(): void {
  for (const [key, value] of savedEnv.entries()) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  savedEnv.clear();
}

beforeAll(async () => {
  githubPeer = await startGithubPeer({
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
  });
  setEnv(ROLLBACK_GITHUB_ENV.clientId, CLIENT_ID);
  setEnv(ROLLBACK_GITHUB_ENV.clientSecret, CLIENT_SECRET);
  setEnv(ROLLBACK_GITHUB_ENV.authorizeUrl, githubPeer.authorizeUrl);
  setEnv(ROLLBACK_GITHUB_ENV.tokenUrl, githubPeer.tokenUrl);
  setEnv(ROLLBACK_GITHUB_ENV.userUrl, githubPeer.userUrl);
  setEnv(ROLLBACK_GITHUB_ENV.emailsUrl, githubPeer.emailsUrl);
  setEnv(ROLLBACK_GITHUB_ENV.trustRoots, githubPeer.caPath);
}, 120_000);

afterAll(async () => {
  restoreEnv();
  const errors: unknown[] = [];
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
  githubPeer = null;
  if (errors.length > 0) throw errors[0];
});

function requireGithubPeer(): GithubPeer {
  if (!githubPeer) throw new Error("rollback github peer is not started");
  return githubPeer;
}

function uniqueEmail(label: string): string {
  return `${label}-${randomBytes(6).toString("hex")}@example.test`;
}

function syntheticPassword(tag = "Pass"): string {
  return `Synthetic-${tag}-${randomBytes(10).toString("hex")}`;
}

function cookiePair(header: string): string {
  return header.split(";")[0] ?? "";
}

function cookieName(header: string): string {
  return cookiePair(header).split("=")[0] ?? "";
}

function sessionCookieFrom(response: Response): string {
  const cookies = response.headers
    .getSetCookie()
    .map(cookiePair)
    .filter((entry) => entry.includes("=") && !entry.endsWith("="));
  const session =
    cookies.find((entry) => entry.startsWith("better-auth.session_token=")) ??
    cookies.find((entry) => entry.includes("session_token="));
  if (!session) {
    throw new Error(
      `expected session cookie; received ${cookies.join(", ") || "<none>"}`,
    );
  }
  return session;
}

async function postJson(
  side: SideClient,
  origin: string,
  path: string,
  body: object,
  headers: Record<string, string> = {},
): Promise<Response> {
  return await side.request(path, {
    method: "POST",
    credentials: "omit",
    headers: {
      "content-type": "application/json",
      origin,
      ...headers,
    },
    body: JSON.stringify(body),
  });
}

async function getSessionHttp(
  side: SideClient,
  origin: string,
  cookie: string,
): Promise<{ status: number; data: any }> {
  const response = await side.request("/get-session", {
    method: "GET",
    credentials: "omit",
    headers: { origin, cookie },
  });
  const text = await response.text();
  const data = text.length > 0 ? JSON.parse(text) : null;
  return { status: response.status, data };
}

async function listAccountsHttp(
  side: SideClient,
  origin: string,
  cookie: string,
): Promise<{ status: number; data: Array<Record<string, unknown>> }> {
  const response = await side.request("/list-accounts", {
    method: "GET",
    credentials: "omit",
    headers: { origin, cookie },
  });
  const text = await response.text();
  const data = text.length > 0 ? JSON.parse(text) : [];
  return {
    status: response.status,
    data: Array.isArray(data) ? (data as Array<Record<string, unknown>>) : [],
  };
}

// ---------------------------------------------------------------------------
// Schema CLI helpers
// ---------------------------------------------------------------------------

type ToolResult = {
  status: number | null;
  stdout: string;
  stderr: string;
};

function toolEnvFor(url: string, profile: Profile): NodeJS.ProcessEnv {
  const keys = parseSyntheticKeys(profile.keys, "Profile");
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    BETTER_AUTH_URL: profile.origin,
    BETTER_AUTH_SECRET: keys.secret,
    DATABASE_URL: url,
  };
  if (keys.version !== undefined || (keys.previous?.length ?? 0) > 0) {
    const entries: string[] = [];
    if (keys.version !== undefined) {
      entries.push(`${keys.version}:${keys.secret}`);
    }
    for (const previous of keys.previous ?? []) {
      entries.push(`${previous.version}:${previous.secret}`);
    }
    env.BETTER_AUTH_SECRETS = entries.join(",");
  } else {
    delete env.BETTER_AUTH_SECRETS;
  }
  return env;
}

function expectNoSecretLeak(text: string, secrets: readonly string[]): void {
  for (const secret of secrets) {
    if (secret.length === 0) continue;
    expect(text).not.toContain(secret);
  }
}

function secretsFor(url: string, profile: Profile, extra: string[] = []): string[] {
  const values = new Set<string>(extra);
  values.add(url);
  values.add(profile.keys.secret);
  for (const prev of profile.keys.previous ?? []) {
    values.add(prev.secret);
  }
  if (profile.keys.legacySecret) values.add(profile.keys.legacySecret);
  try {
    const parsed = new URL(url);
    if (parsed.password) {
      values.add(parsed.password);
      values.add(decodeURIComponent(parsed.password));
    }
  } catch {
    // Ignore malformed test URLs.
  }
  return [...values].filter((value) => value.length > 0);
}

async function runSchemaCli(
  command: "check" | "preview" | "apply",
  profile: Profile,
  url: string,
): Promise<ToolResult> {
  const tool = await ensureSchemaTool();
  await mkdir("/tmp/opencode", { recursive: true });
  const dir = await mkdtemp("/tmp/opencode/bloody-auth-rollback-schema-");
  try {
    const configPath = join(dir, "config.toml");
    const toml = renderBloodHostConfig(profile, { includeProbeFixtures: false });
    await writeFile(configPath, toml, { encoding: "utf8", mode: 0o600 });
    const result = spawnSync(tool, [command, configPath], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      timeout: 60_000,
      maxBuffer: 4 * 1024 * 1024,
      env: toolEnvFor(url, profile),
    });
    if (result.error) throw result.error;
    const output = `${result.stdout ?? ""}\n${result.stderr ?? ""}`;
    expectNoSecretLeak(output, secretsFor(url, profile));
    return {
      status: result.status,
      stdout: result.stdout ?? "",
      stderr: result.stderr ?? "",
    };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// Browser WebAuthn helpers (Plan 05 Chromium virtual authenticator)
// ---------------------------------------------------------------------------

type BrowserJsonResult = {
  status: number;
  ok: boolean;
  text: string;
  body: any;
};

async function browserFetchJson(
  page: Page,
  basePath: string,
  path: string,
  init: { method?: string; body?: unknown } = {},
): Promise<BrowserJsonResult> {
  return await page.evaluate(
    async ({ basePath: base, path: requestPath, method, body }) => {
      const reqInit: RequestInit = {
        method: method ?? "GET",
        credentials: "include",
      };
      if (body !== undefined) {
        reqInit.headers = { "content-type": "application/json" };
        reqInit.body = JSON.stringify(body);
      }
      const response = await fetch(`${base}${requestPath}`, reqInit);
      const text = await response.text();
      let parsed: unknown = null;
      if (text.length > 0) {
        try {
          parsed = JSON.parse(text);
        } catch {
          parsed = text;
        }
      }
      return { status: response.status, ok: response.ok, text, body: parsed };
    },
    { basePath, path, method: init.method, body: init.body },
  );
}

async function browserCreateCredential(page: Page, options: any): Promise<any> {
  return await page.evaluate(async (opts) => {
    const toBuffer = (value: string): ArrayBuffer => {
      const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
      const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
      const binary = atob(padded);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
      return bytes.buffer;
    };
    const toBase64Url = (buffer: ArrayBuffer): string => {
      const bytes = new Uint8Array(buffer);
      let binary = "";
      for (const byte of bytes) binary += String.fromCharCode(byte);
      return btoa(binary)
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");
    };
    const publicKey: any = {
      challenge: toBuffer(opts.challenge),
      rp: opts.rp,
      user: {
        id: toBuffer(opts.user.id),
        name: opts.user.name,
        displayName: opts.user.displayName,
      },
      pubKeyCredParams: opts.pubKeyCredParams,
      timeout: opts.timeout,
      attestation: opts.attestation,
      excludeCredentials: (opts.excludeCredentials ?? []).map(
        (credential: any) => ({
          id: toBuffer(credential.id),
          type: credential.type,
          transports: credential.transports,
        }),
      ),
      authenticatorSelection: opts.authenticatorSelection,
      extensions: opts.extensions,
    };
    const nav = (globalThis as any).navigator;
    const credential = await nav.credentials.create({ publicKey });
    if (!credential) throw new Error("missing passkey credential");
    const response = credential.response;
    const transports =
      typeof response.getTransports === "function"
        ? response.getTransports()
        : undefined;
    return {
      id: credential.id,
      rawId: toBase64Url(credential.rawId),
      type: credential.type,
      response: {
        clientDataJSON: toBase64Url(response.clientDataJSON),
        attestationObject: toBase64Url(response.attestationObject),
        ...(transports !== undefined ? { transports } : {}),
      },
      clientExtensionResults: credential.getClientExtensionResults(),
      ...(credential.authenticatorAttachment
        ? { authenticatorAttachment: credential.authenticatorAttachment }
        : {}),
    };
  }, options);
}

async function browserGetAssertion(page: Page, options: any): Promise<any> {
  return await page.evaluate(async (opts) => {
    const toBuffer = (value: string): ArrayBuffer => {
      const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
      const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
      const binary = atob(padded);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
      return bytes.buffer;
    };
    const toBase64Url = (buffer: ArrayBuffer | null): string | undefined => {
      if (!buffer) return undefined;
      const bytes = new Uint8Array(buffer);
      let binary = "";
      for (const byte of bytes) binary += String.fromCharCode(byte);
      return btoa(binary)
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");
    };
    const publicKey: any = {
      challenge: toBuffer(opts.challenge),
      rpId: opts.rpId,
      timeout: opts.timeout,
      userVerification: opts.userVerification,
      ...(opts.allowCredentials !== undefined
        ? {
            allowCredentials: opts.allowCredentials.map((credential: any) => ({
              id: toBuffer(credential.id),
              type: credential.type,
              transports: credential.transports,
            })),
          }
        : {}),
      ...(opts.extensions !== undefined ? { extensions: opts.extensions } : {}),
    };
    const nav = (globalThis as any).navigator;
    const credential = await nav.credentials.get({ publicKey });
    if (!credential) throw new Error("missing passkey assertion");
    const response = credential.response;
    const userHandle = toBase64Url(response.userHandle);
    return {
      id: credential.id,
      rawId: toBase64Url(credential.rawId),
      type: credential.type,
      response: {
        clientDataJSON: toBase64Url(response.clientDataJSON),
        authenticatorData: toBase64Url(response.authenticatorData),
        signature: toBase64Url(response.signature),
        ...(userHandle !== undefined ? { userHandle } : {}),
      },
      clientExtensionResults: credential.getClientExtensionResults(),
    };
  }, options);
}

// ---------------------------------------------------------------------------
// Core reversible rollout rehearsal shared across both schema creators
// ---------------------------------------------------------------------------

type RolloutContext = {
  profile: Profile;
  a: SideClient;
  b: SideClient;
  db: Pool;
  dbUrl: string;
  page: Page;
  route(target: "a" | "b"): Promise<void>;
};

async function rehearseReversibleRollout(ctx: RolloutContext): Promise<void> {
  const { profile, a, b, db, dbUrl, page } = ctx;
  const origin = profile.origin;
  const basePath = profile.basePath;

  const ddlObserver = await installDDLObserver(db, { schema: profile.schema });
  try {
    // Read-only schema check & preview must pass with zero unplanned DDL.
    const check = await runSchemaCli("check", profile, dbUrl);
    expect(check.status, check.stderr).toBe(0);
    const preview = await runSchemaCli("preview", profile, dbUrl);
    expect(preview.status, preview.stderr).toBe(0);
    expect(preview.stdout.trim()).toBe("");

    const initialPassword = syntheticPassword("Old");
    const updatedPassword = syntheticPassword("New");
    const rollingEmail = uniqueEmail("rolling");
    const unaffectedEmail = uniqueEmail("survivor");
    const unaffectedPassword = syntheticPassword("Survivor");

    // 1. Original backend (side A): create primary rolling user in browser
    //    (so browser holds rollingUser's session for passkey registration)
    //    AND create unaffected surviving user with its own session.
    await ctx.route("a");
    const browserSignup = await browserFetchJson(
      page,
      basePath,
      "/sign-up/email",
      {
        method: "POST",
        body: {
          name: "Rolling User",
          email: rollingEmail,
          password: initialPassword,
        },
      },
    );
    expect(browserSignup.status, browserSignup.text).toBe(200);
    const rollingUser = browserSignup.body.user as { id: string; email: string };

    // Mint an explicit HTTP session for rollingUser on original backend A.
    const rollingSignIn = await postJson(a, origin, "/sign-in/email", {
      email: rollingEmail,
      password: initialPassword,
    });
    expect(rollingSignIn.status).toBe(200);
    const rollingCookie = sessionCookieFrom(rollingSignIn);

    // Create unaffected surviving user on original backend A.
    const unaffectedSignUp = await postJson(a, origin, "/sign-up/email", {
      name: "Unaffected Survivor",
      email: unaffectedEmail,
      password: unaffectedPassword,
    });
    expect(unaffectedSignUp.status).toBe(200);
    const unaffectedBody = (await unaffectedSignUp.json()) as {
      user: { id: string; email: string };
    };
    const unaffectedUser = unaffectedBody.user;
    const survivorCookie = sessionCookieFrom(unaffectedSignUp);

    const survivorInitial = await getSessionHttp(a, origin, survivorCookie);
    expect(survivorInitial.status).toBe(200);
    expect(survivorInitial.data.user.id).toBe(unaffectedUser.id);

    // 2. Alternate traffic across A <-> B during rolling deployment:
    // (a) Password change on B.
    const changePasswordRes = await postJson(
      b,
      origin,
      "/change-password",
      {
        currentPassword: initialPassword,
        newPassword: updatedPassword,
        revokeOtherSessions: false,
      },
      { cookie: rollingCookie },
    );
    const changePasswordText = await changePasswordRes.text();
    expect(changePasswordRes.status, changePasswordText).toBe(200);

    // (b) Passkey registration across B (options) -> A (verify) using Chromium
    //     CDP virtual authenticator.
    const virtual = await addVirtualAuthenticator(page);
    try {
      await ctx.route("b");
      const registerOpts = await browserFetchJson(
        page,
        basePath,
        "/passkey/generate-register-options",
      );
      expect(registerOpts.status, registerOpts.text).toBe(200);
      const credential = await browserCreateCredential(page, registerOpts.body);
      await ctx.route("a");
      const verifiedReg = await browserFetchJson(
        page,
        basePath,
        "/passkey/verify-registration",
        { method: "POST", body: { response: credential } },
      );
      expect(verifiedReg.status, verifiedReg.text).toBe(200);
      expect(verifiedReg.body.userId).toBe(rollingUser.id);
      expect(verifiedReg.body.credentialID).toBe(credential.id);

      // (c) Account linking via controlled offline GitHub OAuth peer:
      //     begin on B, complete callback on A.
      const githubAccountId = 700_000 + Math.floor(Math.random() * 200_000);
      requireGithubPeer().setBehavior({
        profile: {
          login: `rolling_${githubAccountId}`,
          id: githubAccountId,
          name: "Rolling Octocat",
          avatar_url: `https://avatars.example.test/u/${githubAccountId}`,
          email: rollingEmail,
        },
        emails: [
          {
            email: rollingEmail,
            primary: true,
            verified: true,
            visibility: "public",
          },
        ],
      });
      const linkStart = await postJson(
        b,
        origin,
        "/link-social",
        { provider: "github", callbackURL: "/linked" },
        { cookie: rollingCookie },
      );
      const linkStartText = await linkStart.text();
      expect(linkStart.status, linkStartText).toBe(200);
      const linkBody = JSON.parse(linkStartText) as { url?: string };
      expect(typeof linkBody.url).toBe("string");
      const state = new URL(linkBody.url!).searchParams.get("state") ?? "";
      expect(state.length).toBeGreaterThan(0);
      const stateHeader = linkStart.headers
        .getSetCookie()
        .find(
          (header) =>
            cookieName(header) === "better-auth.state" ||
            cookieName(header) === "better-auth.oauth_state",
        );
      expect(stateHeader).toBeDefined();
      const authGrant = requireGithubPeer().authorizeFromUrl(linkBody.url!);
      const callbackRes = await a.request(
        `/callback/github?code=${encodeURIComponent(authGrant.code)}&state=${encodeURIComponent(state)}`,
        {
          method: "GET",
          credentials: "omit",
          headers: {
            origin,
            cookie: `${rollingCookie}; ${cookiePair(stateHeader!)}`,
          },
        },
      );
      await callbackRes.text();
      expect(callbackRes.status).toBe(302);
      expect(callbackRes.headers.get("location")).toContain("/linked");

      // (d) Mint a separate session on B with the new password, confirm it
      //     reads on A, then revoke/logout that separate session on B.
      const separateLogin = await postJson(b, origin, "/sign-in/email", {
        email: rollingEmail,
        password: updatedPassword,
      });
      expect(separateLogin.status).toBe(200);
      const revokedCookie = sessionCookieFrom(separateLogin);
      const beforeRevoke = await getSessionHttp(a, origin, revokedCookie);
      expect(beforeRevoke.status).toBe(200);
      expect(beforeRevoke.data.user.id).toBe(rollingUser.id);

      const signOutSeparate = await postJson(
        b,
        origin,
        "/sign-out",
        {},
        { cookie: revokedCookie },
      );
      expect(signOutSeparate.status).toBe(200);
      await signOutSeparate.text();

      // Unaffected user's session also reads cleanly on B mid-rollout.
      const survivorMid = await getSessionHttp(b, origin, survivorCookie);
      expect(survivorMid.status).toBe(200);
      expect(survivorMid.data.user.id).toBe(unaffectedUser.id);

      // 3. Rollback: route ALL traffic back to original backend A!
      await ctx.route("a");

      // Clear browser session on A so passkey login proves fresh authentication.
      const browserOut = await browserFetchJson(page, basePath, "/sign-out", {
        method: "POST",
        body: {},
      });
      expect(browserOut.status).toBe(200);

      // Old password MUST be rejected on original backend A.
      const oldPassword = await postJson(a, origin, "/sign-in/email", {
        email: rollingEmail,
        password: initialPassword,
      });
      await oldPassword.text();

      // New password MUST succeed on original backend A.
      const newPassword = await postJson(a, origin, "/sign-in/email", {
        email: rollingEmail,
        password: updatedPassword,
      });
      const newPasswordText = await newPassword.text();
      const postRollbackCookie = newPassword.ok
        ? sessionCookieFrom(newPassword)
        : "";
      expect(newPassword.ok, newPasswordText).toBe(true);

      // Registered passkey MUST authenticate on original backend A.
      const authOpts = await browserFetchJson(
        page,
        basePath,
        "/passkey/generate-authenticate-options",
      );
      expect(authOpts.status, authOpts.text).toBe(200);
      const assertion = await browserGetAssertion(page, authOpts.body);
      const passkey = await browserFetchJson(
        page,
        basePath,
        "/passkey/verify-authentication",
        { method: "POST", body: { response: assertion } },
      );
      expect(passkey.body?.user?.id).toBe(rollingUser.id);

      // Separately revoked session MUST return null on original backend A.
      const revoked = await getSessionHttp(a, origin, revokedCookie);
      expect(revoked.status).toBe(200);

      // Unaffected user's legitimate session MUST survive on original backend A.
      const survivor = await getSessionHttp(a, origin, survivorCookie);
      expect(survivor.status).toBe(200);

      // Linked OAuth account MUST remain persisted and readable on original backend A.
      const accounts = await listAccountsHttp(a, origin, postRollbackCookie);
      expect(accounts.status).toBe(200);
      expect(
        accounts.data.some(
          (account) =>
            account.providerId === "github" &&
            String(account.accountId) === String(githubAccountId),
        ),
      ).toBe(true);

      // Zero unplanned DDL occurred during the entire rollout + rollback.
      const unplannedDDL = await ddlObserver.unplannedDDL();

      expect([oldPassword.ok, newPassword.ok, passkey.ok]).toEqual([
        false,
        true,
        true,
      ]);
      expect(revoked.data).toBeNull();
      expect(survivor.data.user.id).toBe(unaffectedUser.id);
      expect(unplannedDDL).toEqual([]);
    } finally {
      await virtual.remove();
    }
  } finally {
    await ddlObserver.uninstall();
  }
}

async function openBrowserPage(
  origin: string,
): Promise<{ context: BrowserContext; page: Page }> {
  const browser = await getSharedBrowser();
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send("Network.setCacheDisabled", { cacheDisabled: true });
  await page.route(`${origin}/__bloody_harness__`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "text/html",
      body: "<!doctype html><html><body></body></html>",
    }),
  );
  await page.goto(`${origin}/__bloody_harness__`);
  return { context, page };
}

async function startPeerSide(
  kind: "upstream" | "blood",
  bloodMode: BloodHostMode | undefined,
  profile: Profile,
  url: string,
): Promise<Peer> {
  if (kind === "upstream") return await startReference(profile, url);
  if (!bloodMode) throw new Error("blood side requires bloodMode");
  return await startBlood(bloodMode, profile, url);
}

// ---------------------------------------------------------------------------
// 1. Required scenario: reversible rollout (upstream-created schema across all pairings)
// ---------------------------------------------------------------------------

scenario("reversible rollout", async (s: Pair) => {
  const dbUrl = s.db.options.connectionString;
  if (!dbUrl) throw new Error("scenario db pool missing connectionString");
  await rehearseReversibleRollout({
    profile: s.profile,
    a: s.a,
    b: s.b,
    db: s.db,
    dbUrl,
    page: s.page,
    route: async (target) => {
      await s.route(target === "a" ? s.a : s.b);
    },
  });
});

// ---------------------------------------------------------------------------
// 2. Reversible rollout on Blood-created schema (bloody_auth_schema apply)
// ---------------------------------------------------------------------------

describe("rolling deployment and rollback rehearsals", () => {
  it(
    "reversible rollout on Blood-created schema (bloody_auth_schema apply)",
    async () => {
      const pairings: Array<{
        label: string;
        a: "upstream" | "blood";
        b: "upstream" | "blood";
        bloodMode: BloodHostMode;
      }> = [
        {
          label: "upstream->blood:embedded",
          a: "upstream",
          b: "blood",
          bloodMode: "embedded",
        },
        {
          label: "upstream->blood:standalone",
          a: "upstream",
          b: "blood",
          bloodMode: "standalone",
        },
        {
          label: "blood:standalone->upstream",
          a: "blood",
          b: "upstream",
          bloodMode: "standalone",
        },
      ];

      for (const pairing of pairings) {
        const proxy = await startProxy({
          origin: "http://localhost:0",
          basePath: rollbackProfile.basePath,
        });
        const runProfile = withOrigin(rollbackProfile, proxy.url);
        try {
          await withDatabase(
            async (url) =>
              await withPairingScope(
                `blood-schema-${pairing.label}-${randomBytes(4).toString("hex")}`,
                async () => {
                  const pool = new Pool({ connectionString: url, max: 4 });
                  pool.on("error", () => {});
                  let peerA: Peer | null = null;
                  let peerB: Peer | null = null;
                  let browser: { context: BrowserContext; page: Page } | null =
                    null;
                  try {
                    // Blank DB: preview must emit CREATE TABLE DDL without mutating DB.
                    const initialPreview = await runSchemaCli(
                      "preview",
                      runProfile,
                      url,
                    );
                    expect(initialPreview.status, initialPreview.stderr).toBe(0);
                    expect(initialPreview.stdout).toContain("CREATE TABLE");
                    const beforeTables = await pool.query<{ table_name: string }>(
                      `SELECT table_name FROM information_schema.tables
                        WHERE table_schema = 'public' AND table_type = 'BASE TABLE'`,
                    );
                    expect(beforeTables.rows).toHaveLength(0);

                    // Create schema exclusively with Blood's schema tool.
                    const applied = await runSchemaCli(
                      "apply",
                      runProfile,
                      url,
                    );
                    expect(applied.status, applied.stderr).toBe(0);

                    peerA = await startPeerSide(
                      pairing.a,
                      pairing.bloodMode,
                      runProfile,
                      url,
                    );
                    peerB = await startPeerSide(
                      pairing.b,
                      pairing.bloodMode,
                      runProfile,
                      url,
                    );
                    proxy.setUpstreams({ a: peerA.url, b: peerB.url });
                    browser = await openBrowserPage(runProfile.origin);

                    await rehearseReversibleRollout({
                      profile: runProfile,
                      a: proxy.side("a"),
                      b: proxy.side("b"),
                      db: pool,
                      dbUrl: url,
                      page: browser.page,
                      route: async (target) => {
                        proxy.route(target);
                      },
                    });
                  } finally {
                    await browser?.context.close().catch(() => {});
                    await peerA?.close().catch(() => {});
                    await peerB?.close().catch(() => {});
                    await pool.end().catch(() => {});
                  }
                },
              ),
            { retainDatabase: false },
          );
        } finally {
          await proxy.close();
        }
      }
    },
    { timeout: 360_000 },
  );

  // -------------------------------------------------------------------------
  // 3. Additive schema upgrade + rollback (both schema creators)
  // -------------------------------------------------------------------------

  it(
    "additive schema upgrade preview/apply and rollback accept new credentials and refuse old ones",
    async () => {
      for (const creator of ["upstream", "blood"] as const) {
        const proxy = await startProxy({
          origin: "http://localhost:0",
          basePath: rollbackProfile.basePath,
        });
        const baselineProfile = withOrigin(rollbackProfile, proxy.url);
        const upgradedProfile = rollbackUpgradedProfile(baselineProfile);
        try {
          await withDatabase(
            async (url) =>
              await withPairingScope(
                `additive-upgrade-${creator}-${randomBytes(4).toString("hex")}`,
                async () => {
                  const pool = new Pool({ connectionString: url, max: 4 });
                  pool.on("error", () => {});
                  let hostA: Peer | null = null;
                  let hostB: Peer | null = null;
                  let browser: { context: BrowserContext; page: Page } | null =
                    null;
                  try {
                    if (creator === "upstream") {
                      await migrateReference(baselineProfile, url);
                    } else {
                      const applied = await runSchemaCli(
                        "apply",
                        baselineProfile,
                        url,
                      );
                      expect(applied.status, applied.stderr).toBe(0);
                    }

                    const ddlObserver = await installDDLObserver(pool, {
                      schema: baselineProfile.schema,
                    });
                    try {
                      // Start original baseline backend (side A).
                      hostA = await startPeerSide(
                        creator === "upstream" ? "upstream" : "blood",
                        "standalone",
                        baselineProfile,
                        url,
                      );
                      proxy.setUpstreams({ a: hostA.url, b: hostA.url });
                      const sideA = proxy.side("a");

                      const oldPass = syntheticPassword("PreUpgradeOld");
                      const newPass = syntheticPassword("PostUpgradeNew");
                      const userEmail = uniqueEmail(`upgrade-${creator}`);
                      const survivorEmail = uniqueEmail(`surv-${creator}`);

                      browser = await openBrowserPage(baselineProfile.origin);
                      proxy.route("a");
                      const preUser = await browserFetchJson(
                        browser.page,
                        baselineProfile.basePath,
                        "/sign-up/email",
                        {
                          method: "POST",
                          body: {
                            name: "Pre-Upgrade User",
                            email: userEmail,
                            password: oldPass,
                          },
                        },
                      );
                      expect(preUser.status, preUser.text).toBe(200);
                      const preUserId = preUser.body.user.id as string;

                      const preLogin = await postJson(
                        sideA,
                        baselineProfile.origin,
                        "/sign-in/email",
                        { email: userEmail, password: oldPass },
                      );
                      expect(preLogin.status).toBe(200);
                      const preCookie = sessionCookieFrom(preLogin);

                      const survivorSignup = await postJson(
                        sideA,
                        baselineProfile.origin,
                        "/sign-up/email",
                        {
                          name: "Upgrade Survivor",
                          email: survivorEmail,
                          password: syntheticPassword("Keep"),
                        },
                      );
                      expect(survivorSignup.status).toBe(200);
                      const unaffectedUser = (
                        (await survivorSignup.json()) as {
                          user: { id: string };
                        }
                      ).user;
                      const survivorCookie = sessionCookieFrom(survivorSignup);

                      // Preview additive upgrade: must be read-only and non-destructive.
                      const upgradePreview = await runSchemaCli(
                        "preview",
                        upgradedProfile,
                        url,
                      );
                      expect(upgradePreview.status, upgradePreview.stderr).toBe(0);
                      expect(upgradePreview.stdout).toContain("ADD COLUMN");
                      expect(upgradePreview.stdout).toContain("rolloutTag");
                      expect(upgradePreview.stdout).toContain("CREATE TABLE");
                      expect(upgradePreview.stdout).not.toMatch(
                        /\b(DROP\s+TABLE|DROP\s+COLUMN|ALTER\s+COLUMN.*TYPE|TRUNCATE)\b/i,
                      );
                      expect(await ddlObserver.unplannedDDL()).toEqual([]);

                      // Apply planned additive upgrade and verify our DDL observer caught it.
                      const upgradeApply = await runSchemaCli(
                        "apply",
                        upgradedProfile,
                        url,
                      );
                      expect(upgradeApply.status, upgradeApply.stderr).toBe(0);
                      const plannedEvents = await ddlObserver.events();
                      expect(plannedEvents.length).toBeGreaterThan(0);

                      // Mark planned boundary: zero unplanned DDL permitted afterwards.
                      await ddlObserver.markPlannedBoundary();

                      // Both upgraded AND baseline configs must pass schema check!
                      expect(
                        (await runSchemaCli("check", upgradedProfile, url))
                          .status,
                      ).toBe(0);
                      expect(
                        (await runSchemaCli("check", baselineProfile, url))
                          .status,
                      ).toBe(0);

                      // Launch upgraded backend on side B (opposite runtime of side A).
                      hostB = await startPeerSide(
                        creator === "upstream" ? "blood" : "upstream",
                        "standalone",
                        upgradedProfile,
                        url,
                      );
                      proxy.setUpstreams({ a: hostA.url, b: hostB.url });
                      const sideB = proxy.side("b");

                      // Mutate credentials & register passkey & create post-upgrade user on B.
                      const pwChange = await postJson(
                        sideB,
                        upgradedProfile.origin,
                        "/change-password",
                        {
                          currentPassword: oldPass,
                          newPassword: newPass,
                          revokeOtherSessions: false,
                        },
                        { cookie: preCookie },
                      );
                      expect(pwChange.status, await pwChange.text()).toBe(200);

                      const postUpgradeEmail = uniqueEmail(`post-${creator}`);
                      const postUpgradePass = syntheticPassword("PostUser");
                      const postSignup = await postJson(
                        sideB,
                        upgradedProfile.origin,
                        "/sign-up/email",
                        {
                          name: "Post-Upgrade User",
                          email: postUpgradeEmail,
                          password: postUpgradePass,
                          rolloutTag: "canary-v2",
                        },
                      );
                      expect(postSignup.status).toBe(200);
                      const postSignupBody = (await postSignup.json()) as {
                        user: { id: string; rolloutTag?: string };
                      };
                      expect(postSignupBody.user.rolloutTag).toBe("canary-v2");

                      const virtual = await addVirtualAuthenticator(
                        browser.page,
                      );
                      try {
                        proxy.route("b");
                        const regOpts = await browserFetchJson(
                          browser.page,
                          upgradedProfile.basePath,
                          "/passkey/generate-register-options",
                        );
                        expect(regOpts.status, regOpts.text).toBe(200);
                        const cred = await browserCreateCredential(
                          browser.page,
                          regOpts.body,
                        );
                        proxy.route("a");
                        const regVerify = await browserFetchJson(
                          browser.page,
                          baselineProfile.basePath,
                          "/passkey/verify-registration",
                          { method: "POST", body: { response: cred } },
                        );
                        expect(regVerify.status, regVerify.text).toBe(200);

                        // Separate session revoked on B.
                        const sepLogin = await postJson(
                          sideB,
                          upgradedProfile.origin,
                          "/sign-in/email",
                          { email: userEmail, password: newPass },
                        );
                        expect(sepLogin.status).toBe(200);
                        const revokedCookie = sessionCookieFrom(sepLogin);
                        const sepOut = await postJson(
                          sideB,
                          upgradedProfile.origin,
                          "/sign-out",
                          {},
                          { cookie: revokedCookie },
                        );
                        expect(sepOut.status).toBe(200);
                        await sepOut.text();

                        // Roll back completely to original baseline hostA (shut down hostB).
                        proxy.route("a");
                        proxy.setUpstreams({ a: hostA.url, b: hostA.url });
                        await hostB.close();
                        hostB = null;

                        await browserFetchJson(
                          browser.page,
                          baselineProfile.basePath,
                          "/sign-out",
                          { method: "POST", body: {} },
                        );

                        const oldPassword = await postJson(
                          sideA,
                          baselineProfile.origin,
                          "/sign-in/email",
                          { email: userEmail, password: oldPass },
                        );
                        await oldPassword.text();

                        const newPassword = await postJson(
                          sideA,
                          baselineProfile.origin,
                          "/sign-in/email",
                          { email: userEmail, password: newPass },
                        );
                        await newPassword.text();

                        const authOpts = await browserFetchJson(
                          browser.page,
                          baselineProfile.basePath,
                          "/passkey/generate-authenticate-options",
                        );
                        expect(authOpts.status, authOpts.text).toBe(200);
                        const assertion = await browserGetAssertion(
                          browser.page,
                          authOpts.body,
                        );
                        const passkey = await browserFetchJson(
                          browser.page,
                          baselineProfile.basePath,
                          "/passkey/verify-authentication",
                          { method: "POST", body: { response: assertion } },
                        );
                        expect(passkey.body?.user?.id).toBe(preUserId);

                        const revoked = await getSessionHttp(
                          sideA,
                          baselineProfile.origin,
                          revokedCookie,
                        );
                        const survivor = await getSessionHttp(
                          sideA,
                          baselineProfile.origin,
                          survivorCookie,
                        );
                        const postUserRollback = await postJson(
                          sideA,
                          baselineProfile.origin,
                          "/sign-in/email",
                          {
                            email: postUpgradeEmail,
                            password: postUpgradePass,
                          },
                        );
                        expect(postUserRollback.status).toBe(200);
                        await postUserRollback.text();

                        const unplannedDDL = await ddlObserver.unplannedDDL();

                        expect([
                          oldPassword.ok,
                          newPassword.ok,
                          passkey.ok,
                        ]).toEqual([false, true, true]);
                        expect(revoked.data).toBeNull();
                        expect(survivor.data.user.id).toBe(unaffectedUser.id);
                        expect(unplannedDDL).toEqual([]);
                      } finally {
                        await virtual.remove();
                      }
                    } finally {
                      await ddlObserver.uninstall();
                    }
                  } finally {
                    await browser?.context.close().catch(() => {});
                    await hostB?.close().catch(() => {});
                    await hostA?.close().catch(() => {});
                    await pool.end().catch(() => {});
                  }
                },
              ),
            { retainDatabase: false },
          );
        } finally {
          await proxy.close();
        }
      }
    },
    { timeout: 360_000 },
  );

  // -------------------------------------------------------------------------
  // 4. Key rotation phases (old -> overlap multi-key -> retired + rollback)
  // -------------------------------------------------------------------------

  it(
    "key rotation phases (old -> multi-key overlap -> retired) preserve encrypted artifacts during overlap and reject retired keys",
    async () => {
      const key0 = randomBytes(32).toString("base64url");
      const key1 = randomBytes(32).toString("base64url");
      const phase1Keys: SyntheticKeys = { secret: key0 };
      const phase2Keys: SyntheticKeys = {
        secret: key1,
        version: 1,
        previous: [{ version: 0, secret: key0 }],
        legacySecret: key0,
      };
      const phase3Keys: SyntheticKeys = {
        secret: key1,
        version: 1,
      };

      const proxy = await startProxy({
        origin: "http://localhost:0",
        basePath: rollbackProfile.basePath,
      });
      const baseOrigin = rollbackEncryptedTokensProfile(
        withOrigin(rollbackProfile, proxy.url),
      );
      const p1Profile = rollbackWithKeys(baseOrigin, phase1Keys, "k0");
      const p2Profile = rollbackWithKeys(baseOrigin, phase2Keys, "k1-overlap");
      const p3Profile = rollbackWithKeys(baseOrigin, phase3Keys, "k1-retired");

      try {
        await withDatabase(
          async (url) =>
            await withPairingScope(
              `key-rotation-${randomBytes(4).toString("hex")}`,
              async () => {
                const pool = new Pool({ connectionString: url, max: 4 });
                pool.on("error", () => {});
                const applied = await runSchemaCli("apply", p1Profile, url);
                expect(applied.status, applied.stderr).toBe(0);
                const ddlObserver = await installDDLObserver(pool, {
                  schema: p1Profile.schema,
                });
                let peerA: Peer | null = null;
                let peerB: Peer | null = null;
                try {
                  const allSecrets = secretsFor(url, p2Profile, [key0, key1]);

                  // Phase 1: v0 key only (upstream A + blood standalone B).
                  peerA = await startReference(p1Profile, url);
                  peerB = await startBlood("standalone", p1Profile, url);
                  proxy.setUpstreams({ a: peerA.url, b: peerB.url });
                  const sideA = proxy.side("a");
                  const sideB = proxy.side("b");

                  const email = uniqueEmail("keyrot");
                  const oldPass = syntheticPassword("KeyOld");
                  const newPass = syntheticPassword("KeyNew");
                  const signup = await postJson(
                    sideA,
                    p1Profile.origin,
                    "/sign-up/email",
                    {
                      name: "Key Rotation User",
                      email,
                      password: oldPass,
                    },
                  );
                  expect(signup.status).toBe(200);
                  const user = (
                    (await signup.json()) as { user: { id: string } }
                  ).user;
                  const v0Cookie = sessionCookieFrom(signup);

                  // Link a GitHub OAuth account under v0 so PostgreSQL stores
                  // a v0-encrypted OAuth access token.
                  const githubId = 810_000 + Math.floor(Math.random() * 90_000);
                  requireGithubPeer().setBehavior({
                    profile: {
                      login: `keyrot_${githubId}`,
                      id: githubId,
                      name: "KeyRot Octocat",
                      email,
                    },
                    emails: [
                      {
                        email,
                        primary: true,
                        verified: true,
                        visibility: "public",
                      },
                    ],
                  });
                  const linkStart = await postJson(
                    sideA,
                    p1Profile.origin,
                    "/link-social",
                    { provider: "github", callbackURL: "/linked" },
                    { cookie: v0Cookie },
                  );
                  expect(linkStart.status).toBe(200);
                  const linkBody = (await linkStart.json()) as { url: string };
                  const linkState =
                    new URL(linkBody.url).searchParams.get("state") ?? "";
                  const stateHeader = linkStart.headers
                    .getSetCookie()
                    .find(
                      (header) =>
                        cookieName(header) === "better-auth.state" ||
                        cookieName(header) === "better-auth.oauth_state",
                    );
                  expect(stateHeader).toBeDefined();
                  const grant = requireGithubPeer().authorizeFromUrl(
                    linkBody.url,
                  );
                  const linkCb = await sideB.request(
                    `/callback/github?code=${encodeURIComponent(grant.code)}&state=${encodeURIComponent(linkState)}`,
                    {
                      method: "GET",
                      credentials: "omit",
                      headers: {
                        origin: p1Profile.origin,
                        cookie: `${v0Cookie}; ${cookiePair(stateHeader!)}`,
                      },
                    },
                  );
                  await linkCb.text();
                  expect(linkCb.status).toBe(302);

                  // Read decrypted OAuth token under Phase 1 and confirm DB stores ciphertext.
                  const listedAccounts = await listAccountsHttp(
                    sideA,
                    p1Profile.origin,
                    v0Cookie,
                  );
                  expect(listedAccounts.status).toBe(200);
                  const githubAccount = listedAccounts.data.find(
                    (entry) => entry.providerId === "github",
                  );
                  expect(githubAccount).toBeDefined();
                  const linkedAccountId = String(githubAccount!.id);

                  const p1TokenRes = await postJson(
                    sideA,
                    p1Profile.origin,
                    "/get-access-token",
                    { accountId: linkedAccountId },
                    { cookie: v0Cookie },
                  );
                  expect(p1TokenRes.status).toBe(200);
                  const p1AccessToken = (
                    (await p1TokenRes.json()) as { accessToken: string }
                  ).accessToken;
                  expect(p1AccessToken.length).toBeGreaterThan(0);
                  const storedRow = await pool.query<{ accessToken: string }>(
                    `SELECT "accessToken" FROM "account" WHERE "userId" = $1 AND "providerId" = 'github'`,
                    [user.id],
                  );
                  expect(storedRow.rows[0]?.accessToken).toBeDefined();
                  expect(storedRow.rows[0]?.accessToken).not.toBe(p1AccessToken);

                  // Phase 2: overlap multi-key (v1 current + v0 previous) on both hosts.
                  const [nextA, nextB] = await Promise.all([
                    startReference(p2Profile, url),
                    startBlood("standalone", p2Profile, url),
                  ]);
                  proxy.setUpstreams({ a: nextA.url, b: nextB.url });
                  await Promise.all([peerA.close(), peerB.close()]);
                  peerA = nextA;
                  peerB = nextB;

                  // Signed session_token cookies bind to the active signing key (v1),
                  // so v0-signed cookie fails closed while fresh sign-in succeeds immediately.
                  expect(
                    (await getSessionHttp(sideA, p2Profile.origin, v0Cookie))
                      .data,
                  ).toBeNull();
                  expect(
                    (await getSessionHttp(sideB, p2Profile.origin, v0Cookie))
                      .data,
                  ).toBeNull();

                  const v1Login = await postJson(
                    sideB,
                    p2Profile.origin,
                    "/sign-in/email",
                    { email, password: oldPass },
                  );
                  expect(v1Login.status).toBe(200);
                  const v1Cookie = sessionCookieFrom(v1Login);

                  // v0-encrypted OAuth access token MUST decrypt cleanly on BOTH A and B during overlap!
                  const overlapTokenA = await postJson(
                    sideA,
                    p2Profile.origin,
                    "/get-access-token",
                    { accountId: linkedAccountId },
                    { cookie: v1Cookie },
                  );
                  expect(overlapTokenA.status).toBe(200);
                  expect(
                    ((await overlapTokenA.json()) as { accessToken: string })
                      .accessToken,
                  ).toBe(p1AccessToken);

                  const overlapTokenB = await postJson(
                    sideB,
                    p2Profile.origin,
                    "/get-access-token",
                    { accountId: linkedAccountId },
                    { cookie: v1Cookie },
                  );
                  expect(overlapTokenB.status).toBe(200);
                  expect(
                    ((await overlapTokenB.json()) as { accessToken: string })
                      .accessToken,
                  ).toBe(p1AccessToken);

                  // Change password on B during overlap, then roll traffic back to A.
                  const change = await postJson(
                    sideB,
                    p2Profile.origin,
                    "/change-password",
                    {
                      currentPassword: oldPass,
                      newPassword: newPass,
                      revokeOtherSessions: false,
                    },
                    { cookie: v1Cookie },
                  );
                  expect(change.status, await change.text()).toBe(200);

                  expect(
                    (await getSessionHttp(sideA, p2Profile.origin, v1Cookie))
                      .data.user.id,
                  ).toBe(user.id);
                  const oldAttempt = await postJson(
                    sideA,
                    p2Profile.origin,
                    "/sign-in/email",
                    { email, password: oldPass },
                  );
                  expect(oldAttempt.ok).toBe(false);
                  expectNoSecretLeak(await oldAttempt.text(), allSecrets);

                  // Phase 3: retire v0 (v1 current only, v0 removed from previous).
                  const [retA, retB] = await Promise.all([
                    startReference(p3Profile, url),
                    startBlood("standalone", p3Profile, url),
                  ]);
                  proxy.setUpstreams({ a: retA.url, b: retB.url });
                  await Promise.all([peerA.close(), peerB.close()]);
                  peerA = retA;
                  peerB = retB;

                  // v1 session stays valid on both hosts; retired v0-encrypted token fails closed!
                  expect(
                    (await getSessionHttp(sideA, p3Profile.origin, v1Cookie))
                      .data.user.id,
                  ).toBe(user.id);
                  expect(
                    (await getSessionHttp(sideB, p3Profile.origin, v1Cookie))
                      .data.user.id,
                  ).toBe(user.id);

                  const retiredDecryptA = await postJson(
                    sideA,
                    p3Profile.origin,
                    "/get-access-token",
                    { accountId: linkedAccountId },
                    { cookie: v1Cookie },
                  );
                  expect(retiredDecryptA.ok).toBe(false);
                  expectNoSecretLeak(await retiredDecryptA.text(), allSecrets);

                  const retiredDecryptB = await postJson(
                    sideB,
                    p3Profile.origin,
                    "/get-access-token",
                    { accountId: linkedAccountId },
                    { cookie: v1Cookie },
                  );
                  expect(retiredDecryptB.ok).toBe(false);
                  expectNoSecretLeak(await retiredDecryptB.text(), allSecrets);

                  // Fresh sign-in with new password succeeds; old password stays rejected.
                  const postRetireLogin = await postJson(
                    sideA,
                    p3Profile.origin,
                    "/sign-in/email",
                    { email, password: newPass },
                  );
                  expect(postRetireLogin.ok).toBe(true);
                  await postRetireLogin.text();

                  expectNoSecretLeak(
                    JSON.stringify(proxy.requests),
                    allSecrets,
                  );
                  expect(await ddlObserver.unplannedDDL()).toEqual([]);
                } finally {
                  await peerA?.close().catch(() => {});
                  await peerB?.close().catch(() => {});
                  await ddlObserver.uninstall().catch(() => {});
                  await pool.end().catch(() => {});
                }
              },
            ),
          { retainDatabase: false },
        );
      } finally {
        await proxy.close();
      }

      // Also exercise Pair.rotateKeys() directly across all 7 pairings so a
      // pre-rotation encrypted link-state verification row completes after rotation.
      const pairRotateBase = rollbackEncryptedTokensProfile(rollbackProfile);
      const pairRotateProfile: Profile = {
        ...pairRotateBase,
        id: "rollback-pair-rotate",
        options: {
          ...(pairRotateBase.options as Record<string, unknown>),
          account: {
            ...((pairRotateBase.options as Record<string, unknown>)
              .account as Record<string, unknown>),
            skipStateCookieCheck: true,
          },
        } as Profile["options"],
      };
      await runPair(
        pairRotateProfile,
        async (s) => {
          const email = uniqueEmail("pair-rot");
          const pass = syntheticPassword("PairRot");
          const signedUp = await postJson(
            s.a,
            s.profile.origin,
            "/sign-up/email",
            { name: "Pair Rotate User", email, password: pass },
          );
          expect(signedUp.status).toBe(200);
          const preCookie = sessionCookieFrom(signedUp);

          const githubId = 910_000 + Math.floor(Math.random() * 80_000);
          requireGithubPeer().setBehavior({
            profile: {
              login: `pairrot_${githubId}`,
              id: githubId,
              name: "PairRot Octocat",
              email,
            },
            emails: [
              { email, primary: true, verified: true, visibility: "public" },
            ],
          });
          const linkStart = await postJson(
            s.a,
            s.profile.origin,
            "/link-social",
            { provider: "github", callbackURL: "/linked" },
            { cookie: preCookie },
          );
          expect(linkStart.status).toBe(200);
          const linkBody = (await linkStart.json()) as { url: string };
          const state = new URL(linkBody.url).searchParams.get("state") ?? "";
          const stateHeader = linkStart.headers
            .getSetCookie()
            .find(
              (header) =>
                cookieName(header) === "better-auth.state" ||
                cookieName(header) === "better-auth.oauth_state",
            );
          expect(stateHeader).toBeDefined();

          const beforeSecret = s.profile.keys.secret;
          const rotated = await s.rotateKeys();
          expect(rotated.keys.secret).not.toBe(beforeSecret);
          expect(
            rotated.keys.previous?.some((entry) => entry.secret === beforeSecret),
          ).toBe(true);

          // Pre-rotation OAuth link verification completes cleanly on side B after rotateKeys().
          const grant = requireGithubPeer().authorizeFromUrl(linkBody.url);
          const cb = await s.b.request(
            `/callback/github?code=${encodeURIComponent(grant.code)}&state=${encodeURIComponent(state)}`,
            {
              method: "GET",
              credentials: "omit",
              headers: {
                origin: s.profile.origin,
                cookie: `${preCookie}; ${cookiePair(stateHeader!)}`,
              },
            },
          );
          await cb.text();
          expect(cb.status).toBe(302);
          expect(cb.headers.get("location")).toContain("/linked");

          // Roll back to side A: fresh sign-in sees the linked GitHub account and decrypts its token.
          const loginAfter = await postJson(
            s.a,
            s.profile.origin,
            "/sign-in/email",
            { email, password: pass },
          );
          expect(loginAfter.status).toBe(200);
          const postCookie = sessionCookieFrom(loginAfter);
          const accounts = await listAccountsHttp(
            s.a,
            s.profile.origin,
            postCookie,
          );
          expect(
            accounts.data.some(
              (account) =>
                account.providerId === "github" &&
                String(account.accountId) === String(githubId),
            ),
          ).toBe(true);
        },
      );
    },
    { timeout: 300_000 },
  );

  // -------------------------------------------------------------------------
  // 5. Contention & concurrent mixed load across A and B
  // -------------------------------------------------------------------------

  it(
    "concurrent mixed load and contention across upstream and Blood preserve all commits with zero stale grants",
    async () => {
      const proxy = await startProxy({
        origin: "http://localhost:0",
        basePath: rollbackProfile.basePath,
      });
      const runProfile = withOrigin(rollbackProfile, proxy.url);
      try {
        await withDatabase(
          async (url) => {
            const pool = new Pool({ connectionString: url, max: 6 });
            pool.on("error", () => {});
            const applied = await runSchemaCli("apply", runProfile, url);
            expect(applied.status, applied.stderr).toBe(0);
            const ddlObserver = await installDDLObserver(pool, {
              schema: runProfile.schema,
            });
            let peerA: Peer | null = null;
            let peerB: Peer | null = null;
            try {
              peerA = await startReference(runProfile, url);
              peerB = await startBlood("standalone", runProfile, url);
              proxy.setUpstreams({ a: peerA.url, b: peerB.url });
              const sideA = proxy.side("a");
              const sideB = proxy.side("b");

              // Exercise alternating mixed-load routing on the shared origin.
              proxy.routePolicy({ kind: "alternating", start: "a" });
              const okResults = await Promise.all(
                Array.from({ length: 8 }, () =>
                  fetch(`${proxy.url}${runProfile.basePath}/ok`).then(
                    async (r) => {
                      await r.text();
                      return r.status;
                    },
                  ),
                ),
              );
              expect(okResults).toEqual(Array(8).fill(200));
              const beforeCounts = proxy.counts();
              expect(beforeCounts.a).toBe(4);
              expect(beforeCounts.b).toBe(4);

              // Concurrent unique sign-ups split across A and B: zero lost commits.
              const uniqueUsers = Array.from({ length: 6 }, (_, i) => ({
                name: `Concurrent ${i}`,
                email: uniqueEmail(`mix-${i}`),
                password: syntheticPassword(`Mix${i}`),
              }));
              const created = await Promise.all(
                uniqueUsers.map(async (u, index) => {
                  const target = index % 2 === 0 ? sideA : sideB;
                  const res = await postJson(
                    target,
                    runProfile.origin,
                    "/sign-up/email",
                    u,
                  );
                  const text = await res.text();
                  expect(res.status, text).toBe(200);
                  return {
                    ...u,
                    id: (JSON.parse(text) as { user: { id: string } }).user.id,
                    cookie: sessionCookieFrom(res),
                  };
                }),
              );

              // Same-email contention race across A and B: exactly 1 winner, zero 500s.
              const raceEmail = uniqueEmail("race-signup");
              const racePass = syntheticPassword("Race");
              const raceResults = await Promise.all([
                postJson(sideA, runProfile.origin, "/sign-up/email", {
                  name: "Race A",
                  email: raceEmail,
                  password: racePass,
                }),
                postJson(sideB, runProfile.origin, "/sign-up/email", {
                  name: "Race B",
                  email: raceEmail,
                  password: racePass,
                }),
                postJson(sideA, runProfile.origin, "/sign-up/email", {
                  name: "Race A2",
                  email: raceEmail,
                  password: racePass,
                }),
                postJson(sideB, runProfile.origin, "/sign-up/email", {
                  name: "Race B2",
                  email: raceEmail,
                  password: racePass,
                }),
              ]);
              const raceStatuses = await Promise.all(
                raceResults.map(async (r) => {
                  await r.text();
                  return r.status;
                }),
              );
              expect(raceStatuses.filter((status) => status === 200)).toHaveLength(1);
              expect(raceStatuses.filter((status) => status >= 500)).toHaveLength(0);
              const raceRows = await pool.query<{ count: string }>(
                `SELECT COUNT(*)::text AS count FROM "user" WHERE "email" = $1`,
                [raceEmail],
              );
              expect(Number(raceRows.rows[0]?.count)).toBe(1);

              // Mixed parallel reads, profile updates, and targeted revocation.
              const revokedTarget = created[0]!;
              const survivingTargets = created.slice(1);
              const signOutRes = await postJson(
                sideB,
                runProfile.origin,
                "/sign-out",
                {},
                { cookie: revokedTarget.cookie },
              );
              expect(signOutRes.status).toBe(200);
              await signOutRes.text();

              await Promise.all([
                ...survivingTargets.map(async (u, idx) => {
                  const writeSide = idx % 2 === 0 ? sideB : sideA;
                  const readSide = idx % 2 === 0 ? sideA : sideB;
                  const upd = await postJson(
                    writeSide,
                    runProfile.origin,
                    "/update-user",
                    { name: `Updated ${idx}` },
                    { cookie: u.cookie },
                  );
                  expect(upd.status, await upd.text()).toBe(200);
                  const sess = await getSessionHttp(
                    readSide,
                    runProfile.origin,
                    u.cookie,
                  );
                  expect(sess.status).toBe(200);
                  expect(sess.data.user.id).toBe(u.id);
                  expect(sess.data.user.name).toBe(`Updated ${idx}`);
                }),
                // Revoked session must never read back on either side.
                getSessionHttp(sideA, runProfile.origin, revokedTarget.cookie).then(
                  (r) => expect(r.data).toBeNull(),
                ),
                getSessionHttp(sideB, runProfile.origin, revokedTarget.cookie).then(
                  (r) => expect(r.data).toBeNull(),
                ),
              ]);

              // Verify every committed unique user + 1 race winner exists in PostgreSQL.
              const totalUsers = await pool.query<{ count: string }>(
                `SELECT COUNT(*)::text AS count FROM "user"`,
              );
              expect(Number(totalUsers.rows[0]?.count)).toBe(
                uniqueUsers.length + 1,
              );
              const finalCounts = proxy.counts();
              expect(finalCounts.a).toBeGreaterThan(beforeCounts.a);
              expect(finalCounts.b).toBeGreaterThan(beforeCounts.b);
              expect(await ddlObserver.unplannedDDL()).toEqual([]);
            } finally {
              await peerA?.close().catch(() => {});
              await peerB?.close().catch(() => {});
              await ddlObserver.uninstall().catch(() => {});
              await pool.end().catch(() => {});
            }
          },
          { retainDatabase: false },
        );
      } finally {
        await proxy.close();
      }
    },
    { timeout: 240_000 },
  );

  // -------------------------------------------------------------------------
  // 6. Interrupted transactions & redacted failure capture
  // -------------------------------------------------------------------------

  it(
    "interrupted transactions leave zero partial state and redacted failure capture strips all secrets",
    async () => {
      const proxy = await startProxy({
        origin: "http://localhost:0",
        basePath: rollbackProfile.basePath,
      });
      const runProfile = withOrigin(rollbackProfile, proxy.url);
      try {
        await withDatabase(
          async (url) => {
            const pool = new Pool({ connectionString: url, max: 4 });
            pool.on("error", () => {});
            const applied = await runSchemaCli("apply", runProfile, url);
            expect(applied.status, applied.stderr).toBe(0);
            let peerA: Peer | null = null;
            let peerB: Peer | null = null;
            try {
              peerA = await startReference(runProfile, url);
              peerB = await startBlood("standalone", runProfile, url);
              proxy.setUpstreams({ a: peerA.url, b: peerB.url });
              const sideA = proxy.side("a");
              const sideB = proxy.side("b");
              const canaryToken = `canary-secret-${randomBytes(8).toString("hex")}`;
              const allSecrets = secretsFor(url, runProfile, [canaryToken]);

              // Seed one baseline user whose password change will be interrupted.
              const existingEmail = uniqueEmail("tx-existing");
              const oldPass = syntheticPassword("TxOld");
              const newPass = syntheticPassword("TxNew");
              const seeded = await postJson(sideA, runProfile.origin, "/sign-up/email", {
                name: "Tx User",
                email: existingEmail,
                password: oldPass,
              });
              expect(seeded.status).toBe(200);
              const existingCookie = sessionCookieFrom(seeded);

              // Install a temporary DB fault trigger on "account" that interrupts
              // INSERT/UPDATE mid-transaction and embeds sensitive strings in the raw PG error.
              await pool.query(`
                CREATE OR REPLACE FUNCTION _rollback_inject_account_fault()
                RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                  RAISE EXCEPTION 'simulated mid-tx abort url=${url.replace(/'/g, "''")} secret=${canaryToken}';
                END;
                $$;
              `);
              await pool.query(`
                CREATE TRIGGER _rollback_fault_account_insert
                BEFORE INSERT ON "account"
                FOR EACH ROW EXECUTE FUNCTION _rollback_inject_account_fault();
              `);

              // (a) Interrupted sign-up on Blood: must fail cleanly with zero orphaned user row!
              const abortedEmail = uniqueEmail("tx-aborted");
              const abortedSignup = await postJson(
                sideB,
                runProfile.origin,
                "/sign-up/email",
                {
                  name: "Aborted User",
                  email: abortedEmail,
                  password: syntheticPassword("Abort"),
                },
              );
              const abortedText = await abortedSignup.text();
              expect(abortedSignup.ok).toBe(false);
              expect([422, 500, 503]).toContain(abortedSignup.status);
              expectNoSecretLeak(abortedText, allSecrets);

              const orphanCheck = await pool.query<{ count: string }>(
                `SELECT COUNT(*)::text AS count FROM "user" WHERE "email" = $1`,
                [abortedEmail],
              );
              expect(Number(orphanCheck.rows[0]?.count)).toBe(0);

              // (b) Interrupted password change on Blood: old password must still work,
              //     new password must still fail!
              await pool.query(
                `DROP TRIGGER _rollback_fault_account_insert ON "account"`,
              );
              await pool.query(`
                CREATE TRIGGER _rollback_fault_account_update
                BEFORE UPDATE ON "account"
                FOR EACH ROW EXECUTE FUNCTION _rollback_inject_account_fault();
              `);
              const abortedPwChange = await postJson(
                sideB,
                runProfile.origin,
                "/change-password",
                {
                  currentPassword: oldPass,
                  newPassword: newPass,
                  revokeOtherSessions: true,
                },
                { cookie: existingCookie },
              );
              const abortedPwText = await abortedPwChange.text();
              expect(abortedPwChange.status).toBeGreaterThanOrEqual(500);
              expectNoSecretLeak(abortedPwText, allSecrets);

              await pool.query(
                `DROP TRIGGER _rollback_fault_account_update ON "account"`,
              );
              await pool.query(
                `DROP FUNCTION _rollback_inject_account_fault()`,
              );

              // Verify zero partial state after interrupted password change.
              const oldStillWorks = await postJson(
                sideA,
                runProfile.origin,
                "/sign-in/email",
                { email: existingEmail, password: oldPass },
              );
              expect(oldStillWorks.ok).toBe(true);
              await oldStillWorks.text();

              const newStillRejected = await postJson(
                sideA,
                runProfile.origin,
                "/sign-in/email",
                { email: existingEmail, password: newPass },
              );
              expect(newStillRejected.ok).toBe(false);
              await newStillRejected.text();

              // (c) Verify captureRedactedFailure strips DB URL, password, auth secret, and canary.
              const captured = await captureRedactedFailure(async () => {
                throw new Error(
                  `raw failure url=${url} secret=${runProfile.keys.secret} canary=${canaryToken}`,
                );
              }, allSecrets);
              expect(captured.ok).toBe(false);
              if (!captured.ok) {
                expect(captured.error.message).toContain("[redacted]");
                expectNoSecretLeak(captured.error.message, allSecrets);
                expectNoSecretLeak(captured.error.stack ?? "", allSecrets);
              }

              // (d) Simulate sudden upstream drop on B: proxy captures redacted 502 failure,
              //     never leaking query secrets, and routing back to A recovers cleanly.
              await peerB.close();
              peerB = null;
              const droppedRes = await sideB.get(`/ok?token=${canaryToken}`);
              expect(droppedRes.status).toBe(502);
              await droppedRes.text();
              expect(proxy.failures.length).toBeGreaterThan(0);
              const lastFailure = proxy.failures[proxy.failures.length - 1]!;
              expect(lastFailure.side).toBe("b");
              expect(lastFailure.status).toBe(502);
              expect(lastFailure.path).toBe("/api/auth/ok?token=[redacted]");
              expectNoSecretLeak(JSON.stringify(proxy.failures), allSecrets);

              // Traffic routed back to healthy side A works immediately.
              const recovered = await sideA.get("/ok");
              expect(recovered.status).toBe(200);
              expect(await recovered.json()).toEqual({ ok: true });
            } finally {
              await peerA?.close().catch(() => {});
              await peerB?.close().catch(() => {});
              await pool.end().catch(() => {});
            }
          },
          { retainDatabase: false },
        );
      } finally {
        await proxy.close();
      }
    },
    { timeout: 240_000 },
  );

  // -------------------------------------------------------------------------
  // 7. Graceful worker shutdown / drain & zero abandoned DB connections
  // -------------------------------------------------------------------------

  it(
    "graceful worker shutdown reports /ready 503 while draining and leaves zero abandoned DB connections",
    async () => {
      const hosts = await ensureBloodHosts();
      await withDatabase(
        async (url) => {
          const pool = new Pool({ connectionString: url, max: 4 });
          pool.on("error", () => {});
          const applied = await runSchemaCli("apply", rollbackProfile, url);
          expect(applied.status, applied.stderr).toBe(0);

          await mkdir("/tmp/opencode", { recursive: true });
          const dir = await mkdtemp("/tmp/opencode/bloody-auth-rollback-drain-");
          const configPath = join(dir, "config.toml");
          const toml = [
            "[server]",
            'host = "127.0.0.1"',
            "port = 0",
            'ready_host = "127.0.0.1"',
            "ready_port = 0",
            "",
            "[server.pool]",
            "max_size = 2",
            "min_idle = 1",
            "acquire_timeout_ms = 2000",
            "connect_timeout_ms = 2000",
            "",
            "[auth]",
            'origin_env = "BETTER_AUTH_URL"',
            'secret_env = "BETTER_AUTH_SECRET"',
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
            "",
          ].join("\n");
          await writeFile(configPath, toml, { encoding: "utf8", mode: 0o600 });

          const secret = randomBytes(32).toString("base64url");
          const child = spawn(hosts.server, ["serve", configPath], {
            cwd: REPO_ROOT,
            env: {
              ...process.env,
              BETTER_AUTH_URL: "http://127.0.0.1:4317",
              BETTER_AUTH_SECRET: secret,
              DATABASE_URL: url,
            },
            stdio: ["ignore", "pipe", "pipe"],
          });
          let socket: ReturnType<typeof createConnection> | null = null;
          let stderr = "";
          child.stderr.on("data", (chunk: Buffer) => {
            stderr = `${stderr}${chunk.toString("utf8")}`.slice(-8192);
          });

          try {
            const ready = await new Promise<{ url: string; readyUrl: string }>(
              (resolveReady, rejectReady) => {
                let stdout = "";
                const timer = setTimeout(
                  () => rejectReady(new Error("Timed out waiting for standalone ready")),
                  15_000,
                );
                child.stdout.on("data", (chunk: Buffer) => {
                  stdout += chunk.toString("utf8");
                  const lines = stdout.split("\n");
                  stdout = lines.pop() ?? "";
                  for (const line of lines) {
                    const trimmed = line.trim();
                    if (!trimmed) continue;
                    try {
                      const parsed = JSON.parse(trimmed) as {
                        kind?: string;
                        url?: string;
                        readyUrl?: string;
                      };
                      if (
                        parsed.kind === "ready" &&
                        typeof parsed.url === "string" &&
                        typeof parsed.readyUrl === "string"
                      ) {
                        clearTimeout(timer);
                        resolveReady({
                          url: parsed.url,
                          readyUrl: parsed.readyUrl,
                        });
                      }
                    } catch {
                      // Ignore non-JSON stdout.
                    }
                  }
                });
                child.once("exit", (code) => {
                  clearTimeout(timer);
                  rejectReady(
                    new Error(`standalone exited early (${String(code)}): ${stderr}`),
                  );
                });
              },
            );

            // Confirm /ready 200 and live DB traffic.
            const readyRes = await fetch(ready.readyUrl);
            expect(readyRes.status).toBe(200);
            expect(await readyRes.json()).toEqual({ ready: true });

            const email = uniqueEmail("drain-user");
            const signup = await fetch(`${ready.url}/api/auth/sign-up/email`, {
              method: "POST",
              headers: {
                "content-type": "application/json",
                origin: "http://127.0.0.1:4317",
              },
              body: JSON.stringify({
                name: "Drain User",
                email,
                password: syntheticPassword("Drain"),
              }),
            });
            expect(signup.status, await signup.text()).toBe(200);

            const beforeConns = await countDatabaseConnections(pool, {
              applicationName: "bloody_auth_server",
            });
            expect(beforeConns).toBeGreaterThan(0);

            // Hold an incomplete HTTP request open so graceful drain stays active.
            const publicUrl = new URL(ready.url);
            socket = createConnection({
              host: "127.0.0.1",
              port: Number(publicUrl.port),
            });
            await once(socket, "connect");
            socket.write(
              "POST /api/auth/sign-up/email HTTP/1.1\r\n" +
                "Host: 127.0.0.1\r\n" +
                "Content-Type: application/json\r\n" +
                "Content-Length: 100\r\n\r\n{",
            );
            await new Promise((r) => setTimeout(r, 150));

            child.kill("SIGTERM");

            let sawNotReady = false;
            const deadline = Date.now() + 3_000;
            while (Date.now() < deadline) {
              try {
                const probe = await fetch(ready.readyUrl);
                if (probe.status === 503) {
                  expect(await probe.json()).toEqual({ ready: false });
                  sawNotReady = true;
                  break;
                }
                await probe.text();
              } catch {
                // Readiness socket may close once drain completes.
              }
              await new Promise((r) => setTimeout(r, 50));
            }
            expect(sawNotReady).toBe(true);

            socket.destroy();
            socket = null;

            const exitCode = await new Promise<number | null>(
              (resolveExit, rejectExit) => {
                if (child.exitCode !== null) {
                  resolveExit(child.exitCode);
                  return;
                }
                const timer = setTimeout(
                  () => rejectExit(new Error("Timed out waiting for graceful exit")),
                  8_000,
                );
                child.once("exit", (code) => {
                  clearTimeout(timer);
                  resolveExit(code);
                });
              },
            );
            expect(exitCode).toBe(0);

            // Verify zero abandoned DB connections remain from bloody_auth_server.
            let afterConns = -1;
            const connDeadline = Date.now() + 3_000;
            while (Date.now() < connDeadline) {
              afterConns = await countDatabaseConnections(pool, {
                applicationName: "bloody_auth_server",
              });
              if (afterConns === 0) break;
              await new Promise((r) => setTimeout(r, 50));
            }
            expect(afterConns).toBe(0);

            // Verify pre-shutdown committed user survived durably.
            const persisted = await pool.query<{ email: string }>(
              `SELECT "email" FROM "user" WHERE "email" = $1`,
              [email],
            );
            expect(persisted.rows).toHaveLength(1);
            expectNoSecretLeak(stderr, [url, secret, new URL(url).password]);
          } finally {
            if (socket) socket.destroy();
            if (child.exitCode === null && child.signalCode === null) {
              child.kill("SIGKILL");
            }
            await pool.end().catch(() => {});
            await rm(dir, { recursive: true, force: true });
          }
        },
        { retainDatabase: false },
      );
    },
    { timeout: 180_000 },
  );

  // -------------------------------------------------------------------------
  // 8. Pool exhaustion / acquire-timeout handling and clean recovery
  // -------------------------------------------------------------------------

  it(
    "pool exhaustion fails cleanly on acquire timeout without leaking secrets and recovers once connections free",
    async () => {
      const hosts = await ensureBloodHosts();
      await withDatabase(
        async (url) => {
          const adminPool = new Pool({ connectionString: url, max: 4 });
          adminPool.on("error", () => {});
          const applied = await runSchemaCli("apply", rollbackProfile, url);
          expect(applied.status, applied.stderr).toBe(0);

          // Create an isolated non-superuser PostgreSQL role capped at
          // CONNECTION LIMIT 1 so external contention genuinely exhausts the
          // database connection pool and exercises Blood's sql.pg pool
          // checkout/reconnect/recovery path deterministically.
          const roleName = `bloody_pool_${randomBytes(4).toString("hex")}`;
          const rolePassword = randomBytes(16).toString("hex");
          await adminPool.query(
            `CREATE ROLE "${roleName}" LOGIN PASSWORD '${rolePassword}' CONNECTION LIMIT 1`,
          );
          await adminPool.query(`GRANT USAGE ON SCHEMA public TO "${roleName}"`);
          await adminPool.query(
            `GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "${roleName}"`,
          );
          await adminPool.query(
            `GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO "${roleName}"`,
          );

          const parsedAdminUrl = new URL(url);
          const limitedUrl = `postgresql://${roleName}:${encodeURIComponent(rolePassword)}@${parsedAdminUrl.hostname}:${parsedAdminUrl.port}${parsedAdminUrl.pathname}`;

          await mkdir("/tmp/opencode", { recursive: true });
          const dir = await mkdtemp("/tmp/opencode/bloody-auth-rollback-pool-");
          const configPath = join(dir, "config.toml");
          const toml = [
            "[server]",
            'host = "127.0.0.1"',
            "port = 0",
            'ready_host = "127.0.0.1"',
            "ready_port = 0",
            "",
            "[server.pool]",
            "max_size = 1",
            "min_idle = 0",
            "acquire_timeout_ms = 300",
            "connect_timeout_ms = 500",
            "test_on_checkout = true",
            "",
            "[auth]",
            'origin_env = "BETTER_AUTH_URL"',
            'secret_env = "BETTER_AUTH_SECRET"',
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
            "",
          ].join("\n");
          await writeFile(configPath, toml, { encoding: "utf8", mode: 0o600 });

          const secret = randomBytes(32).toString("base64url");
          const poolSecrets = [
            url,
            limitedUrl,
            secret,
            rolePassword,
            parsedAdminUrl.password,
          ];
          const child = spawn(hosts.server, ["serve", configPath], {
            cwd: REPO_ROOT,
            env: {
              ...process.env,
              BETTER_AUTH_URL: "http://127.0.0.1:4317",
              BETTER_AUTH_SECRET: secret,
              DATABASE_URL: limitedUrl,
            },
            stdio: ["ignore", "pipe", "pipe"],
          });
          let stderr = "";
          child.stderr.on("data", (chunk: Buffer) => {
            stderr = `${stderr}${chunk.toString("utf8")}`.slice(-8192);
          });
          let hogPool: Pool | null = null;

          try {
            const ready = await new Promise<{ url: string; readyUrl: string }>(
              (resolveReady, rejectReady) => {
                let stdout = "";
                const timer = setTimeout(
                  () =>
                    rejectReady(
                      new Error("Timed out waiting for pool test server"),
                    ),
                  15_000,
                );
                child.stdout.on("data", (chunk: Buffer) => {
                  stdout += chunk.toString("utf8");
                  const lines = stdout.split("\n");
                  stdout = lines.pop() ?? "";
                  for (const line of lines) {
                    const trimmed = line.trim();
                    if (!trimmed) continue;
                    try {
                      const parsed = JSON.parse(trimmed) as {
                        kind?: string;
                        url?: string;
                        readyUrl?: string;
                      };
                      if (
                        parsed.kind === "ready" &&
                        typeof parsed.url === "string" &&
                        typeof parsed.readyUrl === "string"
                      ) {
                        clearTimeout(timer);
                        resolveReady({
                          url: parsed.url,
                          readyUrl: parsed.readyUrl,
                        });
                      }
                    } catch {
                      // Ignore non-JSON stdout.
                    }
                  }
                });
                child.once("exit", (code) => {
                  clearTimeout(timer);
                  rejectReady(
                    new Error(
                      `pool test server exited early (${String(code)}): ${stderr}`,
                    ),
                  );
                });
              },
            );

            // Seed a user and verify healthy session read.
            const email = uniqueEmail("pool-user");
            const signup = await fetch(`${ready.url}/api/auth/sign-up/email`, {
              method: "POST",
              headers: {
                "content-type": "application/json",
                origin: "http://127.0.0.1:4317",
              },
              body: JSON.stringify({
                name: "Pool User",
                email,
                password: syntheticPassword("Pool"),
              }),
            });
            expect(signup.status).toBe(200);
            const signupBody = (await signup.json()) as {
              user: { id: string };
            };
            const cookie = sessionCookieFrom(signup);

            // Terminate the idle pooled connection from bloody_auth_server and
            // immediately occupy the sole connection slot for roleName so the
            // next checkout hits real PostgreSQL connection exhaustion.
            await adminPool.query(
              `SELECT pg_terminate_backend(pid, 2000)
                 FROM pg_stat_activity
                WHERE datname = current_database()
                  AND usename = $1`,
              [roleName],
            );
            hogPool = new Pool({ connectionString: limitedUrl, max: 1 });
            hogPool.on("error", () => {});
            const hogClient = await hogPool.connect();
            try {
              await hogClient.query("SELECT 1");

              // Request under pool exhaustion must fail cleanly within bounded
              // time without crashing the server or leaking credentials.
              const started = Date.now();
              const exhausted = await fetch(
                `${ready.url}/api/auth/get-session`,
                {
                  headers: { origin: "http://127.0.0.1:4317", cookie },
                },
              );
              const elapsedMs = Date.now() - started;
              const exhaustedBody = await exhausted.text();
              expect(exhausted.status).toBeGreaterThanOrEqual(500);
              expect(elapsedMs).toBeLessThan(5_000);
              expectNoSecretLeak(exhaustedBody, poolSecrets);
              expectNoSecretLeak(stderr, poolSecrets);
            } finally {
              hogClient.release();
              await hogPool.end();
              hogPool = null;
            }

            // Once the external connection releases, the server pool recovers
            // cleanly on both reads and writes without a restart.
            const recoveredRead = await fetch(
              `${ready.url}/api/auth/get-session`,
              {
                headers: { origin: "http://127.0.0.1:4317", cookie },
              },
            );
            expect(recoveredRead.status).toBe(200);
            const recoveredBody = (await recoveredRead.json()) as {
              user: { id: string };
            };
            expect(recoveredBody.user.id).toBe(signupBody.user.id);

            const recoveredWrite = await fetch(
              `${ready.url}/api/auth/update-user`,
              {
                method: "POST",
                headers: {
                  "content-type": "application/json",
                  origin: "http://127.0.0.1:4317",
                  cookie,
                },
                body: JSON.stringify({ name: "Pool Recovered User" }),
              },
            );
            expect(recoveredWrite.status, await recoveredWrite.text()).toBe(
              200,
            );
          } finally {
            await hogPool?.end().catch(() => {});
            if (child.exitCode === null && child.signalCode === null) {
              child.kill("SIGTERM");
              await new Promise<void>((resolveWait) => {
                const t = setTimeout(() => {
                  child.kill("SIGKILL");
                  resolveWait();
                }, 4_000);
                child.once("exit", () => {
                  clearTimeout(t);
                  resolveWait();
                });
              });
            }
            await adminPool
              .query(`REASSIGN OWNED BY "${roleName}" TO postgres`)
              .catch(() => {});
            await adminPool
              .query(`DROP OWNED BY "${roleName}"`)
              .catch(() => {});
            await adminPool
              .query(`DROP ROLE IF EXISTS "${roleName}"`)
              .catch(() => {});
            await adminPool.end().catch(() => {});
            await rm(dir, { recursive: true, force: true });
          }
        },
        { retainDatabase: false },
      );
    },
    { timeout: 180_000 },
  );
});
