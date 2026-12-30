import { spawn } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "bun:test";
import { ensureBloodHosts } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import {
  parseI18nConfig,
  parseOpenApiConfig,
} from "../harness/profile.js";
import {
  publicMetadataCallbackFixedProfile,
  publicMetadataCallbackHeaderProfile,
  publicMetadataCallbackQueryProfile,
  publicMetadataCookieFirstProfile,
  publicMetadataDisabledProfile,
  publicMetadataPluginsSchemaProfile,
  publicMetadataSessionProfile,
} from "../profiles/public_metadata.js";

afterAll(async () => {
  await closeDatabaseFixture();
});

type OpenApiDocument = {
  openapi: string;
  info: { title: string; description: string; version: string };
  components: {
    schemas: Record<string, Record<string, unknown>>;
    securitySchemes: Record<string, Record<string, unknown>>;
  };
  security: Array<Record<string, unknown>>;
  servers: Array<{ url: string }>;
  tags: Array<{ name: string; description?: string }>;
  paths: Record<string, Record<string, Record<string, unknown>>>;
};

type ErrorResponse = {
  code?: string;
  message?: string;
  originalMessage?: string;
};

function cookiesFrom(response: Response): string {
  return response.headers
    .getSetCookie()
    .map((cookie) => cookie.split(";")[0] ?? "")
    .filter((pair) => pair.length > 0)
    .join("; ");
}

function postJson(
  s: Pair,
  side: Side,
  path: string,
  body: object,
  headers: Record<string, string> = {},
): Promise<Response> {
  return side.request(path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: s.profile.origin,
      ...headers,
    },
    body: JSON.stringify(body),
  });
}

function getWithHeaders(
  side: Side,
  path: string,
  headers: Record<string, string> = {},
): Promise<Response> {
  return side.request(path, { method: "GET", headers });
}

// ---------------------------------------------------------------------------
// Required Task 6.3 scenario
// ---------------------------------------------------------------------------

scenario("localized invalid login", async (s) => {
    const res = await postJson(
      s,
      s.b,
      "/sign-in/email",
      { email: "missing@example.test", password: "wrong-password-123" },
      { "Accept-Language": "fr" },
    );
    const body = (await res.json()) as ErrorResponse;
    expect([res.status, body.code, body.message]).toEqual([
      401,
      "INVALID_EMAIL_OR_PASSWORD",
      "Refusé",
    ]);
    expect(body.originalMessage).toBe("Invalid email or password");

    const schemaRes = await s.b.get("/open-api/generate-schema");
    expect(schemaRes.status).toBe(200);
    expect(schemaRes.headers.get("content-type")).toContain("application/json");
    const schema = (await schemaRes.json()) as OpenApiDocument;
    expect(schema.paths["/set-password"]).toBeUndefined();
    expect(schema.paths["/sign-in/email"]).toBeDefined();
    expect(schema.paths["/open-api/generate-schema"]).toBeUndefined();
    expect(schema.paths["/reference"]).toBeUndefined();
  },
);

// ---------------------------------------------------------------------------
// i18n Accept-Language weighting, fallbacks, status & code invariance
// ---------------------------------------------------------------------------

scenario(
  "i18n Accept-Language quality weights, base locale fallback, unmapped codes, and error invariance",
  async (s) => {
    // Base-language fallback + quality weights: fr-CA;q=0.9, en;q=0.5 -> fr
    const frCa = await postJson(
      s,
      s.b,
      "/sign-in/email",
      { email: "nobody@example.test", password: "wrong-password-123" },
      { "Accept-Language": "fr-CA;q=0.9, en;q=0.5" },
    );
    const frCaBody = (await frCa.json()) as ErrorResponse;
    expect([frCa.status, frCaBody.code, frCaBody.message]).toEqual([
      401,
      "INVALID_EMAIL_OR_PASSWORD",
      "Refusé",
    ]);

    // Quality ordering: de;q=0.2, fr;q=0.8 -> fr wins over de
    const weighted = await postJson(
      s,
      s.b,
      "/sign-in/email",
      { email: "nobody@example.test", password: "wrong-password-123" },
      { "Accept-Language": "de;q=0.2, fr;q=0.8" },
    );
    const weightedBody = (await weighted.json()) as ErrorResponse;
    expect([weighted.status, weightedBody.code, weightedBody.message]).toEqual([
      401,
      "INVALID_EMAIL_OR_PASSWORD",
      "Refusé",
    ]);

    // Unsupported high-q falls through to next supported locale: es;q=0.9, de;q=0.8, en;q=0.5 -> de
    const fallthrough = await postJson(
      s,
      s.b,
      "/sign-in/email",
      { email: "nobody@example.test", password: "wrong-password-123" },
      { "Accept-Language": "es;q=0.9, de;q=0.8, en;q=0.5" },
    );
    const fallthroughBody = (await fallthrough.json()) as ErrorResponse;
    expect([
      fallthrough.status,
      fallthroughBody.code,
      fallthroughBody.message,
    ]).toEqual([401, "INVALID_EMAIL_OR_PASSWORD", "Ungültige Anmeldedaten"]);

    // Unsupported locale -> defaultLocale ("en")
    const unsupported = await postJson(
      s,
      s.b,
      "/sign-in/email",
      { email: "nobody@example.test", password: "wrong-password-123" },
      { "Accept-Language": "ja, es;q=0.9" },
    );
    const unsupportedBody = (await unsupported.json()) as ErrorResponse;
    expect([
      unsupported.status,
      unsupportedBody.code,
      unsupportedBody.message,
    ]).toEqual([
      401,
      "INVALID_EMAIL_OR_PASSWORD",
      "Invalid email or password",
    ]);

    // Unmapped error code keeps original message & status (PASSWORD_TOO_SHORT is not in translations)
    const shortPw = await postJson(
      s,
      s.b,
      "/sign-up/email",
      { name: "Alice", email: "alice-short@example.test", password: "123" },
      { "Accept-Language": "fr" },
    );
    const shortPwBody = (await shortPw.json()) as ErrorResponse;
    expect(shortPw.status).toBe(400);
    expect(shortPwBody.code).toBe("PASSWORD_TOO_SHORT");
    expect(shortPwBody.message).toBe("Password too short");

    // Unauthorized 401 on /list-sessions (before any user signs in) preserves status & code under localization
    const unauth = await getWithHeaders(s.b, "/list-sessions", {
      "Accept-Language": "fr",
    });
    const unauthBody = (await unauth.json()) as ErrorResponse;
    expect([unauth.status, unauthBody.code, unauthBody.message]).toEqual([
      401,
      "UNAUTHORIZED",
      "Non autorisé",
    ]);

    // Invalid Origin 403 (without session cookie) preserves status & code under localization
    const badOrigin = await postJson(
      s,
      s.b,
      "/sign-in/email",
      { email: "bob-dup@example.test", password: "valid-password-1234" },
      {
        Origin: "https://evil.example.test",
        "Accept-Language": "fr",
      },
    );
    const badOriginBody = (await badOrigin.json()) as ErrorResponse;
    expect([badOrigin.status, badOriginBody.code, badOriginBody.message]).toEqual(
      [403, "INVALID_ORIGIN", "Origine invalide"],
    );

    // Duplicate signup 422 preserves status & code under French localization
    const created = await postJson(s, s.a, "/sign-up/email", {
      name: "Bob",
      email: "bob-dup@example.test",
      password: "valid-password-1234",
    });
    expect(created.status).toBe(200);
    const dup = await postJson(
      s,
      s.b,
      "/sign-up/email",
      {
        name: "Bob Two",
        email: "bob-dup@example.test",
        password: "valid-password-1234",
      },
      { "Accept-Language": "fr" },
    );
    const dupBody = (await dup.json()) as ErrorResponse;
    expect([dup.status, dupBody.code, dupBody.message]).toEqual([
      422,
      "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL",
      "Utilisateur déjà existant",
    ]);

    // Non-error responses remain completely unaltered
    const okRes = await getWithHeaders(s.b, "/ok", {
      "Accept-Language": "fr",
    });
    expect(okRes.status).toBe(200);
    expect(await okRes.json()).toEqual({ ok: true });

    // Precedence ["header", "cookie"]: header wins over cookie when header matches
    const headerOverCookie = await postJson(
      s,
      s.b,
      "/sign-in/email",
      { email: "nobody@example.test", password: "wrong-password-123" },
      { "Accept-Language": "fr", Cookie: "locale=de" },
    );
    const headerOverCookieBody = (await headerOverCookie.json()) as ErrorResponse;
    expect(headerOverCookieBody.message).toBe("Refusé");

    // Fallback from header to cookie when header is unsupported
    const cookieFallback = await postJson(
      s,
      s.b,
      "/sign-in/email",
      { email: "nobody@example.test", password: "wrong-password-123" },
      { "Accept-Language": "ja", Cookie: "locale=de" },
    );
    const cookieFallbackBody = (await cookieFallback.json()) as ErrorResponse;
    expect(cookieFallbackBody.message).toBe("Ungültige Anmeldedaten");
  },
);

// ---------------------------------------------------------------------------
// Cookie-first precedence + OpenAPI custom path, theme, and CSP nonce
// ---------------------------------------------------------------------------

it(
  "cookie-first i18n precedence and OpenAPI custom path, theme, and CSP nonce",
  async () => {
    await runPair(publicMetadataCookieFirstProfile, async (s) => {
    // Cookie ("lang=fr") wins over Accept-Language ("de")
    const res = await postJson(
      s,
      s.b,
      "/sign-in/email",
      { email: "nobody@example.test", password: "wrong-password-123" },
      { Cookie: "lang=fr", "Accept-Language": "de" },
    );
    const body = (await res.json()) as ErrorResponse;
    expect([res.status, body.code, body.message]).toEqual([
      401,
      "INVALID_EMAIL_OR_PASSWORD",
      "Refusé",
    ]);

    // Custom OpenAPI reference path "/docs" with theme "moon" and CSP nonce
    const docsRes = await s.b.get("/docs");
    expect(docsRes.status).toBe(200);
    expect(docsRes.headers.get("content-type")).toContain("text/html");
    const html = await docsRes.text();
    expect(html).toContain("<title>Scalar API Reference</title>");
    expect(html).toContain('id="api-reference"');
    expect(html).toContain('theme: "moon"');
    expect(html).toContain('nonce="csp-nonce-task63"');
    expect(html).toContain("https://cdn.jsdelivr.net/npm/@scalar/api-reference");
    expect(html).not.toContain('"/set-password"');

    // Default "/reference" is not mounted when custom path is configured
    const defaultRef = await s.b.get("/reference");
    expect(defaultRef.status).toBe(404);
    });
  },
  { timeout: 480_000 },
);

// ---------------------------------------------------------------------------
// Session userLocaleField detection + OpenAPI disableDefaultReference
// ---------------------------------------------------------------------------

it(
  "session userLocaleField detection and OpenAPI disableDefaultReference",
  async () => {
    await runPair(publicMetadataSessionProfile, async (s) => {
    const signUp = await postJson(s, s.a, "/sign-up/email", {
      name: "Claire",
      email: "claire-locale@example.test",
      password: "valid-password-1234",
      locale: "fr",
    });
    expect(signUp.status).toBe(200);
    const cookie = cookiesFrom(signUp);
    expect(cookie).toContain("better-auth.session_token=");

    // Calling /change-password with wrong currentPassword uses session user's locale ("fr")
    // even when Accept-Language requests "de" (because detection is ["session", "header"]).
    const changePw = await postJson(
      s,
      s.b,
      "/change-password",
      {
        currentPassword: "wrong-current-password",
        newPassword: "new-valid-password-5678",
      },
      { Cookie: cookie, "Accept-Language": "de" },
    );
    const changePwBody = (await changePw.json()) as ErrorResponse;
    expect([changePw.status, changePwBody.code, changePwBody.message]).toEqual([
      400,
      "INVALID_PASSWORD",
      "Mot de passe invalide",
    ]);

    // Session locale detection also works on Policy.Public routes that load
    // session context internally (e.g. GET /account-info?accountId=missing).
    const accountInfo = await getWithHeaders(
      s.b,
      "/account-info?accountId=nonexistent-account-id",
      { Cookie: cookie, "Accept-Language": "de" },
    );
    const accountInfoBody = (await accountInfo.json()) as ErrorResponse;
    expect([
      accountInfo.status,
      accountInfoBody.code,
      accountInfoBody.message,
    ]).toEqual([400, "ACCOUNT_NOT_FOUND", "Compte introuvable"]);

    // disableDefaultReference: true -> /reference returns 404 (HTTP + facade/direct), /open-api/generate-schema stays 200
    const refRes = await s.b.get("/reference");
    expect(refRes.status).toBe(404);

    const facadeDisabledRef = (await s.b.direct(
      "openApi.facade.openAPIReference",
      {},
    )) as { ok: boolean; status: number };
    expect(facadeDisabledRef.ok).toBe(false);
    expect(facadeDisabledRef.status).toBe(404);

    const directDisabledRef = (await s.b.direct(
      "openApi.direct.openAPIReference",
      {},
    )) as { ok: boolean; status: number };
    expect(directDisabledRef.ok).toBe(false);
    expect(directDisabledRef.status).toBe(404);

    const schemaRes = await s.b.get("/open-api/generate-schema");
    expect(schemaRes.status).toBe(200);
    const schema = (await schemaRes.json()) as OpenApiDocument;
    // User additionalField "locale" is reflected in User model and /sign-up/email requestBody
    const userProps = schema.components.schemas.User?.properties as Record<
      string,
      Record<string, unknown>
    >;
    expect(userProps?.locale).toEqual({ type: "string" });
    const signUpReq = schema.paths["/sign-up/email"]?.post?.requestBody as {
      content?: { "application/json"?: { schema?: { properties?: Record<string, unknown> } } };
    };
    expect(
      signUpReq?.content?.["application/json"]?.schema?.properties?.locale,
    ).toEqual({ type: "string" });
    });
  },
  { timeout: 480_000 },
);

// ---------------------------------------------------------------------------
// Typed callback locale detection (header and fixed)
// ---------------------------------------------------------------------------

it(
  "i18n declarative callback header detection",
  async () => {
    await runPair(publicMetadataCallbackHeaderProfile, async (s) => {
    const res = await postJson(
      s,
      s.b,
      "/sign-in/email",
      { email: "nobody@example.test", password: "wrong-password-123" },
      { "X-Custom-Locale": "fr", "Accept-Language": "de" },
    );
    const body = (await res.json()) as ErrorResponse;
    expect([res.status, body.code, body.message]).toEqual([
      401,
      "INVALID_EMAIL_OR_PASSWORD",
      "Refusé",
    ]);

    // Missing custom header falls back to Accept-Language ("de")
    const fallback = await postJson(
      s,
      s.b,
      "/sign-in/email",
      { email: "nobody@example.test", password: "wrong-password-123" },
      { "Accept-Language": "de" },
    );
    const fallbackBody = (await fallback.json()) as ErrorResponse;
    expect([fallback.status, fallbackBody.code, fallbackBody.message]).toEqual([
      401,
      "INVALID_EMAIL_OR_PASSWORD",
      "Ungültige Anmeldedaten",
    ]);
    });
  },
  { timeout: 480_000 },
);

it(
  "i18n declarative fixed callback detection",
  async () => {
    await runPair(publicMetadataCallbackFixedProfile, async (s) => {
    const res = await postJson(
      s,
      s.b,
      "/sign-in/email",
      { email: "nobody@example.test", password: "wrong-password-123" },
      { "Accept-Language": "de" },
    );
    const body = (await res.json()) as ErrorResponse;
    expect([res.status, body.code, body.message]).toEqual([
      401,
      "INVALID_EMAIL_OR_PASSWORD",
      "Refusé",
    ]);
    });
  },
  { timeout: 480_000 },
);

it(
  "i18n declarative query callback detection",
  async () => {
    await runPair(publicMetadataCallbackQueryProfile, async (s) => {
      const res = await postJson(
        s,
        s.b,
        "/sign-in/email?lang=fr",
        { email: "nobody@example.test", password: "wrong-password-123" },
        { "Accept-Language": "de" },
      );
      const body = (await res.json()) as ErrorResponse;
      expect([res.status, body.code, body.message]).toEqual([
        401,
        "INVALID_EMAIL_OR_PASSWORD",
        "Refusé",
      ]);

      // Missing query param falls back to Accept-Language ("de")
      const fallback = await postJson(
        s,
        s.b,
        "/sign-in/email",
        { email: "nobody@example.test", password: "wrong-password-123" },
        { "Accept-Language": "de" },
      );
      const fallbackBody = (await fallback.json()) as ErrorResponse;
      expect([fallback.status, fallbackBody.code, fallbackBody.message]).toEqual(
        [401, "INVALID_EMAIL_OR_PASSWORD", "Ungültige Anmeldedaten"],
      );
    });
  },
  { timeout: 480_000 },
);

// ---------------------------------------------------------------------------
// OpenAPI structure, enabled features reflection, server-only exclusion,
// default /reference HTML, and typed façade/direct probes
// ---------------------------------------------------------------------------

scenario(
  "OpenAPI schema structure, components, default reference HTML, and direct probes",
  async (s) => {
    const schemaRes = await s.b.get("/open-api/generate-schema");
    expect(schemaRes.status).toBe(200);
    const schema = (await schemaRes.json()) as OpenApiDocument;
    expect(schema.openapi).toMatch(/^3\.1\./);
    expect(schema.info.title).toBe("Better Auth");
    expect(schema.servers[0]?.url).toContain("/api/auth");
    expect(schema.components.schemas.User).toBeDefined();
    expect(schema.components.schemas.Session).toBeDefined();
    expect(schema.components.schemas.Account).toBeDefined();
    expect(schema.components.schemas.Verification).toBeDefined();
    expect(schema.components.securitySchemes.apiKeyCookie).toMatchObject({
      type: "apiKey",
      in: "cookie",
    });
    expect(schema.components.securitySchemes.bearerAuth).toMatchObject({
      type: "http",
      scheme: "bearer",
    });
    expect(schema.paths["/set-password"]).toBeUndefined();
    expect(schema.paths["/sign-in/username"]).toBeUndefined();
    expect(schema.paths["/sign-in/email"]?.post).toBeDefined();
    expect(schema.paths["/sign-up/email"]?.post).toBeDefined();
    expect(schema.paths["/get-session"]?.get).toBeDefined();
    expect(schema.paths["/get-session"]?.post).toBeDefined();
    expect(schema.paths["/callback/{id}"]?.get?.parameters).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ name: "id", in: "path", required: true }),
      ]),
    );
    expect(schema.paths["/reset-password/{token}"]?.get?.parameters).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ name: "token", in: "path", required: true }),
      ]),
    );

    // Default /reference HTML
    const refRes = await s.b.get("/reference");
    expect(refRes.status).toBe(200);
    expect(refRes.headers.get("content-type")).toContain("text/html");
    const html = await refRes.text();
    expect(html).toContain("<title>Scalar API Reference</title>");
    expect(html).toContain('theme: "default"');
    expect(html).toContain('id="api-reference"');
    expect(html).not.toContain('"/set-password"');

    // Typed façade / direct probes across all pairings & host modes
    const directSchema = (await s.b.direct(
      "openApi.facade.generateOpenAPISchema",
      {},
    )) as {
      ok: boolean;
      status: number;
      schema: OpenApiDocument;
    };
    expect(directSchema.ok).toBe(true);
    expect(directSchema.status).toBe(200);
    expect(directSchema.schema.openapi).toMatch(/^3\.1\./);
    expect(directSchema.schema.paths["/set-password"]).toBeUndefined();
    expect(directSchema.schema.paths["/sign-in/email"]).toBeDefined();

    const directRef = (await s.b.direct(
      "openApi.facade.openAPIReference",
      {},
    )) as {
      ok: boolean;
      status: number;
      contentType: string;
      html: string;
    };
    expect(directRef.ok).toBe(true);
    expect(directRef.status).toBe(200);
    expect(directRef.contentType).toContain("text/html");
    expect(directRef.html).toContain("<title>Scalar API Reference</title>");

    const rawSchema = (await s.b.direct(
      "openApi.direct.generateOpenAPISchema",
      {},
    )) as {
      ok: boolean;
      status: number;
      schema: OpenApiDocument;
    };
    expect(rawSchema.ok).toBe(true);
    expect(rawSchema.status).toBe(200);
    expect(rawSchema.schema.paths["/set-password"]).toBeUndefined();

    const rawRef = (await s.b.direct(
      "openApi.direct.openAPIReference",
      {},
    )) as {
      ok: boolean;
      status: number;
      html: string;
    };
    expect(rawRef.ok).toBe(true);
    expect(rawRef.status).toBe(200);
    expect(rawRef.html).toContain('id="api-reference"');

    // Public HTTP listener never mounts server-only or probe operations
    expect((await postJson(s, s.b, "/set-password", { newPassword: "password123" })).status).toBe(404);
    expect((await postJson(s, s.b, "/openApi.facade.generateOpenAPISchema", {})).status).toBe(404);
  },
);

it(
  "OpenAPI reflects enabled plugins and excludes all server-only plugin operations",
  async () => {
    await runPair(publicMetadataPluginsSchemaProfile, async (s) => {
    const schemaRes = await s.b.get("/open-api/generate-schema");
    expect(schemaRes.status).toBe(200);
    const schema = (await schemaRes.json()) as OpenApiDocument;

    // Enabled plugin public routes are present
    expect(schema.paths["/sign-in/username"]?.post).toBeDefined();
    expect(schema.paths["/two-factor/enable"]?.post).toBeDefined();
    expect(schema.paths["/organization/create"]?.post).toBeDefined();
    expect(schema.paths["/jwks"]?.get).toBeDefined();
    expect(schema.paths["/api-key/create"]?.post).toBeDefined();

    // Server-only / privileged routes are strictly absent
    expect(schema.paths["/set-password"]).toBeUndefined();
    expect(schema.paths["/two-factor/view-backup-codes"]).toBeUndefined();
    expect(schema.paths["/two-factor/generate-totp"]).toBeUndefined();
    expect(schema.paths["/organization/add-member"]).toBeUndefined();
    expect(schema.paths["/api-key/verify"]).toBeUndefined();
    expect(schema.paths["/api-key/delete-all-expired-api-keys"]).toBeUndefined();
    expect(schema.paths["/sign-jwt"]).toBeUndefined();
    expect(schema.paths["/verify-jwt"]).toBeUndefined();
    expect(schema.paths["/open-api/generate-schema"]).toBeUndefined();
    expect(schema.paths["/reference"]).toBeUndefined();
    });
  },
  { timeout: 480_000 },
);

// ---------------------------------------------------------------------------
// Disabled sibling absence
// ---------------------------------------------------------------------------

it(
  "disabled sibling absence for i18n and openApi",
  async () => {
    await runPair(publicMetadataDisabledProfile, async (s) => {
    const res = await postJson(
      s,
      s.b,
      "/sign-in/email",
      { email: "nobody@example.test", password: "wrong-password-123" },
      { "Accept-Language": "fr" },
    );
    const body = (await res.json()) as ErrorResponse;
    expect([res.status, body.code, body.message]).toEqual([
      401,
      "INVALID_EMAIL_OR_PASSWORD",
      "Invalid email or password",
    ]);
    expect(body.originalMessage).toBeUndefined();

    expect((await s.b.get("/open-api/generate-schema")).status).toBe(404);
    expect((await s.b.get("/reference")).status).toBe(404);
    });
  },
  { timeout: 480_000 },
);

// ---------------------------------------------------------------------------
// Profile validation and Blood standalone TOML startup validation / redaction
// ---------------------------------------------------------------------------

const SYNTHETIC_SECRET = "synthetic-public-metadata-secret-0123456789";
const SYNTHETIC_DB_PASSWORD = "synthetic-public-metadata-db-password";
const SYNTHETIC_DB_URL = `postgresql://postgres:${SYNTHETIC_DB_PASSWORD}@127.0.0.1:1/unused`;

function publicMetadataStartupToml(
  featuresExtra: string[],
  authExtra: string[],
): string {
  return [
    "[server]",
    'host = "127.0.0.1"',
    "port = 0",
    'ready_host = "127.0.0.1"',
    "ready_port = 0",
    "",
    "[server.pool]",
    "max_size = 2",
    "min_idle = 0",
    "acquire_timeout_ms = 1000",
    "connect_timeout_ms = 1000",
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
    ...authExtra,
    "",
    "[auth.features]",
    "email_and_password = true",
    "email_verification = false",
    "session_cache = false",
    ...featuresExtra,
    "",
  ].join("\n");
}

async function runStartup(configToml: string): Promise<{
  exitCode: number | null;
  stderr: string;
}> {
  const hosts = await ensureBloodHosts();
  await mkdir("/tmp/opencode", { recursive: true });
  const directory = await mkdtemp("/tmp/opencode/bloody-auth-pubmeta-");
  const configPath = join(directory, "config.toml");
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    BETTER_AUTH_URL: "http://127.0.0.1:4317",
    BETTER_AUTH_SECRET: SYNTHETIC_SECRET,
    DATABASE_URL: SYNTHETIC_DB_URL,
  };
  delete env.BETTER_AUTH_SECRETS;
  try {
    await writeFile(configPath, configToml, { encoding: "utf8", mode: 0o600 });
    return await new Promise((resolve, reject) => {
      const child = spawn(hosts.server, ["serve", configPath], {
        cwd: process.cwd(),
        env,
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stderr = "";
      child.stderr.on("data", (chunk: Buffer) => {
        stderr = `${stderr}${chunk.toString("utf8")}`.slice(-8192);
      });
      const timer = setTimeout(() => {
        child.kill("SIGKILL");
        reject(new Error("Timed out waiting for startup rejection"));
      }, 10_000);
      child.once("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });
      child.once("exit", (code) => {
        clearTimeout(timer);
        resolve({ exitCode: code, stderr });
      });
    });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

describe("public metadata config and profile validation", () => {
  it("rejects invalid i18n and openApi profile configurations", () => {
    expect(() => parseI18nConfig({ translations: {} })).toThrow(/empty/i);
    expect(() =>
      parseI18nConfig({
        translations: { fr: { INVALID_EMAIL_OR_PASSWORD: "Refusé" } },
        detection: ["unknown"],
      }),
    ).toThrow(/strategy/i);
    expect(() =>
      parseI18nConfig({
        translations: { fr: { INVALID_EMAIL_OR_PASSWORD: "Refusé" } },
        getLocale: () => "fr",
      }),
    ).toThrow();
    expect(() => parseOpenApiConfig({ theme: "not-a-theme" })).toThrow(
      /theme/i,
    );
    expect(() =>
      parseOpenApiConfig({ nonce: 'abc" onclick="alert(1)' }),
    ).toThrow(/nonce/i);
    expect(() =>
      parseOpenApiConfig({ path: "/open-api/generate-schema" }),
    ).toThrow(/path/i);
    expect(() => parseOpenApiConfig({ path: "no-leading-slash" })).toThrow(
      /path/i,
    );
  });

  it(
    "rejects invalid i18n and open_api TOML startup configs without leaking secrets",
    async () => {
      if (process.env.BLOODY_PAIR_MODE === "control") return;
      const cases: Array<[string[], string[]]> = [
        // Empty translations when i18n enabled
        [["i18n = true"], ["", "[auth.i18n]", "enabled = true"]],
        // Invalid detection strategy
        [
          ["i18n = true"],
          [
            "",
            "[auth.i18n]",
            "enabled = true",
            'detection = ["bogus"]',
            "",
            "[auth.i18n.translations.fr]",
            'INVALID_EMAIL_OR_PASSWORD = "Refusé"',
          ],
        ],
        // Invalid OpenAPI theme
        [
          ["open_api = true"],
          ["", "[auth.open_api]", "enabled = true", 'theme = "invalid"'],
        ],
        // Injection payload in OpenAPI nonce
        [
          ["open_api = true"],
          [
            "",
            "[auth.open_api]",
            "enabled = true",
            'nonce = "abc\\" onclick=\\"alert(1)"',
          ],
        ],
        // OpenAPI reference path colliding with schema path
        [
          ["open_api = true"],
          [
            "",
            "[auth.open_api]",
            "enabled = true",
            'path = "/open-api/generate-schema"',
          ],
        ],
      ];
      for (const [featuresExtra, authExtra] of cases) {
        const result = await runStartup(
          publicMetadataStartupToml(featuresExtra, authExtra),
        );
        expect(result.exitCode).not.toBe(0);
        expect(result.exitCode).not.toBeNull();
        expect(result.stderr).toContain("invalid_config");
        expect(result.stderr).not.toContain(SYNTHETIC_SECRET);
        expect(result.stderr).not.toContain(SYNTHETIC_DB_URL);
        expect(result.stderr).not.toContain(SYNTHETIC_DB_PASSWORD);
      }
    },
    { timeout: 120_000 },
  );
});
